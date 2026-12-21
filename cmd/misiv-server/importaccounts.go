// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"

	"github.com/gsid-nl/misiv-server/internal/address"
	"github.com/gsid-nl/misiv-server/internal/password"
	"github.com/gsid-nl/misiv-server/internal/store"
)

// lines reads a file of another mail server line by line, without comments and empty lines,
// and says which line a problem is on.
func lines(name string, each func(line string) error) error {
	f, err := os.Open(name)
	if err != nil {
		return readable(err)
	}
	defer f.Close()
	scanner := bufio.NewScanner(f)
	scanner.Buffer(nil, 1<<20)
	for n := 1; scanner.Scan(); n++ {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if err := each(line); err != nil {
			return fmt.Errorf("%s:%d: %w", name, n, err)
		}
	}
	return scanner.Err()
}

// importAccounts makes the accounts of a passwd-file of Dovecot, with their passwords and quotas:
// ADDRESS:{SCHEME}HASH:uid:gid:NAME:home:shell:EXTRA, where only the first two are needed. The
// domains are made when they are not there. Run again, it changes the hash of an account that
// still has the one of the other server, and the quota.
func importAccounts(ctx context.Context, s *store.Store, file string, out io.Writer) error {
	added, changed, kept := 0, 0, 0
	domains := map[string]bool{}
	err := lines(file, func(line string) error {
		fields := strings.Split(line, ":")
		if len(fields) < 2 {
			return errors.New("not ADDRESS:PASSWORD")
		}
		a, err := address.Parse(fields[0])
		if err != nil {
			return err
		}
		hash := ""
		if fields[1] != "" {
			if hash, err = password.Imported(fields[1]); err != nil {
				return fmt.Errorf("%s: %w", a, err)
			}
		}
		name := ""
		if len(fields) > 4 {
			name = strings.TrimSpace(fields[4])
		}
		var quota int64
		if len(fields) > 7 {
			if quota, err = quotaOf(strings.Join(fields[7:], ":")); err != nil {
				return fmt.Errorf("%s: %w", a, err)
			}
		}
		if !domains[a.Domain] {
			if err := s.AddDomain(ctx, a.Domain); err != nil && !errors.Is(err, store.ErrExists) {
				return fmt.Errorf("domain %s: %w", a.Domain, err)
			}
			domains[a.Domain] = true
		}
		found, err := s.Account(ctx, a)
		if errors.Is(err, store.ErrNotFound) {
			_, err = s.AddAccount(ctx, store.NewAccount{Address: a, Name: name, PasswordHash: hash, Quota: quota})
			if err == nil {
				added++
			}
			return err
		}
		if err != nil {
			return err
		}
		if found.Address != a {
			return fmt.Errorf("%s is an alias of %s", a, found.Address)
		}
		var u store.AccountUpdate
		c, err := s.Login(ctx, a.Local, a.Domain)
		if err != nil {
			return err
		}
		current := c.PasswordHash
		switch {
		case current == hash:
		case current != "" && !password.Outdated(current):
			// Somebody logged in here, or got a password of this server: it stays.
			kept++
		default:
			u.PasswordHash = &hash
		}
		if found.Quota != quota {
			u.Quota = &quota
		}
		if name != "" && found.Name != name {
			u.Name = &name
		}
		if u == (store.AccountUpdate{}) {
			return nil
		}
		changed++
		return s.UpdateAccount(ctx, found.ID, u)
	})
	fmt.Fprintf(out, "%d accounts added, %d changed", added, changed)
	if kept > 0 {
		fmt.Fprintf(out, ", %d kept the password they have here", kept)
	}
	fmt.Fprintln(out)
	return err
}

// quotaOf reads the quota in the fields of userdb: userdb_quota_rule=*:storage=1G, in kilobytes
// without a unit, or *:bytes=1073741824, in bytes; 0 is no limit.
func quotaOf(extra string) (int64, error) {
	for field := range strings.FieldsSeq(extra) {
		key, rule, ok := strings.Cut(field, "=")
		if !ok || (key != "userdb_quota_rule" && key != "quota_rule") {
			continue
		}
		mailbox, limits, ok := strings.Cut(rule, ":")
		if !ok || mailbox != "*" {
			continue
		}
		for limit := range strings.SplitSeq(limits, ":") {
			kind, value, _ := strings.Cut(limit, "=")
			unit := int64(1)
			switch kind {
			case "storage":
				unit = 1 << 10
			case "bytes":
			default:
				continue
			}
			return size(value, unit)
		}
	}
	return 0, nil
}

// size reads 10G, 500M, 1024k, 99b, or a number in unit.
func size(text string, unit int64) (int64, error) {
	if text == "" {
		return 0, errors.New("a quota without a size")
	}
	switch text[len(text)-1] {
	case 'b', 'B':
		unit, text = 1, text[:len(text)-1]
	case 'k', 'K':
		unit, text = 1<<10, text[:len(text)-1]
	case 'm', 'M':
		unit, text = 1<<20, text[:len(text)-1]
	case 'g', 'G':
		unit, text = 1<<30, text[:len(text)-1]
	case 't', 'T':
		unit, text = 1<<40, text[:len(text)-1]
	}
	n, err := strconv.ParseInt(text, 10, 64)
	if err != nil || n < 0 || n > (1<<62)/unit {
		return 0, fmt.Errorf("quota %q: not a size", text)
	}
	return n * unit, nil
}

// importAliases makes the aliases and forwards of a table of Postfix in the format of virtual(5):
// ADDRESS TARGET, TARGET... An address that goes to one account and is none itself becomes an
// alias of that account; an account that goes elsewhere as well forwards, and keeps its mail when
// it is one of the targets itself; any other address forwards to its targets. @DOMAIN ADDRESS is
// the account that gets the mail of addresses the domain does not have, and @DOMAIN @OTHER makes
// DOMAIN an alias of OTHER. Run again, it adds what is new; it never takes anything away.
func importAliases(ctx context.Context, s *store.Store, file string, out io.Writer) error {
	aliases, forwards, skipped, aliasDomains := 0, 0, 0, 0
	err := lines(file, func(line string) error {
		pattern, rest, ok := strings.Cut(strings.Join(strings.Fields(line), " "), " ")
		if !ok {
			return errors.New("not ADDRESS TARGET")
		}
		if domain, ok := strings.CutPrefix(pattern, "@"); ok && strings.HasPrefix(rest, "@") {
			name, err := address.Domain(domain)
			if err != nil {
				return err
			}
			to, err := address.Domain(rest[1:])
			if err != nil {
				return fmt.Errorf("target %q: %w", rest, err)
			}
			if d, err := s.Domain(ctx, name); err == nil && d.AliasOf == to {
				return nil // from an import before
			}
			if err := s.SetAliasDomain(ctx, name, to); errors.Is(err, store.ErrNotFound) || errors.Is(err, store.ErrAliasDomain) {
				fmt.Fprintf(out, "%s: skipped: %v\n", pattern, err)
				skipped++
				return nil
			} else if err != nil {
				return err
			}
			aliasDomains++
			return nil
		}
		var targets []address.Address
		for _, text := range strings.FieldsFunc(rest, func(r rune) bool { return r == ',' || r == ' ' }) {
			t, err := address.ParseRemote(text)
			if err != nil {
				return fmt.Errorf("target %q: %w", text, err)
			}
			targets = append(targets, t)
		}
		if len(targets) == 0 {
			return errors.New("no target")
		}
		if domain, ok := strings.CutPrefix(pattern, "@"); ok {
			if len(targets) != 1 {
				fmt.Fprintf(out, "%s: skipped: the mail of unknown addresses goes to one account here\n", pattern)
				skipped++
				return nil
			}
			name, err := address.Domain(domain)
			if err != nil {
				return err
			}
			account, err := s.FindAccount(ctx, targets[0])
			if errors.Is(err, store.ErrNotFound) {
				fmt.Fprintf(out, "%s: skipped: %s is no account here\n", pattern, targets[0])
				skipped++
				return nil
			}
			if err != nil {
				return err
			}
			return s.SetCatchAll(ctx, name, account)
		}
		a, err := address.Parse(pattern)
		if err != nil {
			return err
		}
		own, err := s.FindAccount(ctx, a)
		if err != nil && !errors.Is(err, store.ErrNotFound) {
			return err
		}
		if len(targets) == 1 {
			// An alias, when the target is an account here: from an import before, or new.
			account, err := s.FindAccount(ctx, targets[0])
			if err == nil && own == account {
				return nil
			}
			if err == nil && own == 0 {
				err = s.AddAddress(ctx, account, a)
				if errors.Is(err, store.ErrExists) {
					return nil
				}
				if err == nil {
					aliases++
				}
				return err
			}
			if err != nil && !errors.Is(err, store.ErrNotFound) {
				return err
			}
		}
		keep := own == 0
		for _, t := range targets {
			if strings.EqualFold(t.String(), a.String()) {
				keep = true
				continue
			}
			err := s.AddForward(ctx, a, t)
			if errors.Is(err, store.ErrExists) {
				continue
			}
			if err != nil {
				return fmt.Errorf("%s to %s: %w", a, t, err)
			}
			forwards++
		}
		if own != 0 && !keep {
			return s.KeepForwarded(ctx, a, false)
		}
		return nil
	})
	fmt.Fprintf(out, "%d aliases and %d forwards added", aliases, forwards)
	if aliasDomains > 0 {
		fmt.Fprintf(out, ", %d alias domains set", aliasDomains)
	}
	if skipped > 0 {
		fmt.Fprintf(out, ", %d lines skipped", skipped)
	}
	fmt.Fprintln(out)
	return err
}
