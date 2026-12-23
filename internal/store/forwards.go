// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/gsid-nl/misiv-server/internal/address"
)

const (
	// maxForwards is how many destinations one address has at most.
	maxForwards = 100
	// maxRoute is how many addresses of this server one message can go through.
	maxRoute = 1000
)

// ErrLoop: an address forwards its mail to itself, through others or not.
var ErrLoop = errors.New("the address forwards its mail to itself")

// Route is where the mail for an address goes.
type Route struct {
	// Accounts are those that get it in their mailbox, each of them once.
	Accounts []uint64
	// Taught are those of them who taught their spam filter enough. For the others it is the one that
	// learned from everybody.
	Taught []uint64
	// Trusted: somebody who logged in here wrote it, or this server did. No filter looks at it.
	Trusted bool
	// Author is who certainly wrote it, or nobody when that is not sure. No filter takes it for spam for an
	// account that wrote to them before.
	Author address.Address
	// Away are those of them that can have an answer for who writes to them.
	Away []uint64
	// Sieve are those of them that have an active Sieve script, with the address the message
	// came to.
	Sieve    []SieveRecipient `json:",omitempty"`
	Forwards []Forward
	// What the Sieve scripts of the accounts decided, see package sievefilter. Places are where
	// it goes in the accounts whose script said so; the others get it as without a script.
	Places  map[uint64]Placement `json:",omitempty"`
	Actions []SieveAction        `json:",omitempty"`
	Seen    []SieveSeen          `json:",omitempty"`
	// Skipped says which destinations get nothing, and why. Others do get it. It does not go in
	// the queue folder.
	Skipped []error `json:"-"`
	// Young: the domain of the sender was registered a short while ago, so a filter needs less
	// to take it for spam (bayes.Young). It does not go in the queue folder either.
	Young bool `json:"-"`
	// rules has what the accounts with a spam policy do with spam, for while it comes in.
	rules map[uint64]*spamRules
}

// setRules keeps the spam rules of an account, in a map of this route only.
func (r *Route) setRules(account uint64, rules *spamRules) {
	if rules == nil {
		return
	}
	m := make(map[uint64]*spamRules, len(r.rules)+1)
	for k, v := range r.rules {
		m[k] = v
	}
	m[account] = rules
	r.rules = m
}

// SieveRecipient is an account with an active Sieve script, and the address of the envelope.
type SieveRecipient struct {
	Account uint64
	To      address.Address
}

// Forward is an address here that sends its mail on to other servers.
type Forward struct {
	Address address.Address
	// Account is the one that gets it as well, or 0 when the address only forwards.
	Account uint64
	To      []address.Address
}

// Add adds another route to a route, for a message that takes both.
func (r *Route) Add(other Route) {
	for _, account := range other.Accounts {
		if !slices.Contains(r.Accounts, account) {
			r.Accounts = append(r.Accounts, account)
			r.setRules(account, other.rules[account])
		}
	}
	for _, account := range other.Taught {
		if !slices.Contains(r.Taught, account) {
			r.Taught = append(r.Taught, account)
		}
	}
	for _, account := range other.Away {
		if !slices.Contains(r.Away, account) {
			r.Away = append(r.Away, account)
		}
	}
	for _, sr := range other.Sieve {
		if !slices.ContainsFunc(r.Sieve, func(o SieveRecipient) bool { return o.Account == sr.Account }) {
			r.Sieve = append(r.Sieve, sr)
		}
	}
	for _, f := range other.Forwards {
		for _, to := range f.To {
			r.forward(f.Address, f.Account, to)
		}
	}
	r.Skipped = append(r.Skipped, other.Skipped...)
}

func (r *Route) forward(from address.Address, account uint64, to address.Address) {
	i := slices.IndexFunc(r.Forwards, func(f Forward) bool { return f.Address == from })
	if i < 0 {
		i = len(r.Forwards)
		r.Forwards = append(r.Forwards, Forward{Address: from, Account: account})
	}
	if f := &r.Forwards[i]; !slices.Contains(f.To, to) {
		// Never in an array that another route has too.
		f.To = append(slices.Clip(f.To), to)
	}
}

func (r *Route) empty() bool { return len(r.Accounts) == 0 && len(r.Forwards) == 0 }

// Drop takes an account out of a route, with what its Sieve script decided. The lists are new
// ones, so another route that had them keeps them.
func (r *Route) Drop(account uint64) {
	other := func(a uint64) bool { return a == account }
	r.Accounts = slices.DeleteFunc(slices.Clone(r.Accounts), other)
	r.Taught = slices.DeleteFunc(slices.Clone(r.Taught), other)
	r.Away = slices.DeleteFunc(slices.Clone(r.Away), other)
	r.Sieve = slices.DeleteFunc(slices.Clone(r.Sieve), func(sr SieveRecipient) bool { return sr.Account == account })
	r.Actions = slices.DeleteFunc(slices.Clone(r.Actions), func(a SieveAction) bool { return a.Account == account })
	r.Seen = slices.DeleteFunc(slices.Clone(r.Seen), func(seen SieveSeen) bool { return seen.Account == account })
	if _, ok := r.Places[account]; ok {
		places := maps.Clone(r.Places)
		delete(places, account)
		r.Places = places
	}
}

// RemovedAccounts gives the accounts of a list that are no more.
func (s *Store) RemovedAccounts(ctx context.Context, accounts []uint64) ([]uint64, error) {
	if len(accounts) == 0 {
		return nil, nil
	}
	args := make([]any, len(accounts))
	for i, a := range accounts {
		args[i] = a
	}
	rows, err := s.db.QueryContext(ctx, "SELECT id FROM accounts WHERE removed_at IS NULL AND id IN (?"+strings.Repeat(", ?", len(accounts)-1)+")", args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	live := map[uint64]bool{}
	for rows.Next() {
		var id uint64
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		live[id] = true
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	var removed []uint64
	for _, a := range accounts {
		if !live[a] && !slices.Contains(removed, a) {
			removed = append(removed, a)
		}
	}
	return removed, nil
}

// Route gives where mail for an address goes: to the account that has it, and to where that
// address forwards it. ada+shop@example.com is ada@example.com, unless that whole address
// exists. Mail for an address that does not exist goes to the account that the domain has for
// that, if it has one. size is the size of the message, 0 when it is not known. bounce tells that the
// message has no sender, so that it can be a bounce of a message that was forwarded.
//
// It returns ErrNoDomain for a domain that is not ours, ErrNotFound for an address that does
// not exist in one that is, ErrOverQuota when the account is full or has no room for the
// message, ErrNotReceiving when the account does not take mail now, and ErrLoop. When only a part of the destinations has such a problem, the others
// get the message.
func (s *Store) Route(ctx context.Context, a address.Address, size int64, bounce bool) (Route, error) {
	route, err := s.route(ctx, a, size, bounce)
	if (errors.Is(err, ErrNotFound) || errors.Is(err, ErrNoDomain)) && s.Refresh(ctx, a) {
		route, err = s.route(ctx, a, size, bounce)
	}
	return route, err
}

func (s *Store) route(ctx context.Context, a address.Address, size int64, bounce bool) (Route, error) {
	r := router{store: s, size: size, seen: map[address.Address]bool{}}
	err := r.add(ctx, a)
	if bounce && errors.Is(err, ErrNotFound) {
		var sender address.Address
		if sender, err = s.bouncesTo(ctx, a); err == nil {
			err = r.send(ctx, a, 0, sender)
		}
	}
	if err != nil {
		return Route{}, err
	}
	if r.route.empty() {
		if len(r.route.Skipped) > 0 {
			return Route{}, r.route.Skipped[0]
		}
		return Route{}, fmt.Errorf("%s: %w", a, ErrLoop)
	}
	return r.route, nil
}

// router finds out where the mail for an address goes.
type router struct {
	store *Store
	size  int64
	route Route
	seen  map[address.Address]bool
}

// add adds where the mail for an address of this server goes.
func (r *router) add(ctx context.Context, a address.Address) error {
	found, err := r.store.lookUp(ctx, a)
	if err != nil || r.seen[found.address] {
		return err
	}
	if len(r.seen) == maxRoute {
		return fmt.Errorf("%s: it goes through more than %d addresses", a, maxRoute)
	}
	r.seen[found.address] = true
	to := a
	a = found.address
	var account uint64
	if found.account != 0 && (found.keep || len(found.forwards) == 0) {
		if found.closed {
			r.route.Skipped = append(r.route.Skipped, fmt.Errorf("%s: %w", a, ErrNotReceiving))
		} else if found.full(r.size) {
			r.route.Skipped = append(r.route.Skipped, fmt.Errorf("%s: %w", a, ErrOverQuota))
		} else if account = found.account; !slices.Contains(r.route.Accounts, account) {
			r.route.Accounts = append(r.route.Accounts, account)
			if found.policy {
				rules, err := r.store.rulesFor(ctx, account, found.domain)
				if err != nil {
					return err
				}
				r.route.setRules(account, rules)
			}
			if found.filters {
				r.route.Taught = append(r.route.Taught, account)
			}
			if found.away {
				r.route.Away = append(r.route.Away, account)
			}
			if found.sieve {
				r.route.Sieve = append(r.route.Sieve, SieveRecipient{Account: account, To: to})
			}
		}
	}
	for _, f := range found.forwards {
		if !f.here {
			r.route.forward(a, account, f.to)
		} else if err := r.send(ctx, a, account, f.to); err != nil {
			return err
		}
	}
	return nil
}

// send adds a destination that an address forwards to, which may be one of this server.
func (r *router) send(ctx context.Context, from address.Address, account uint64, to address.Address) error {
	local, err := address.Parse(to.String())
	if err == nil {
		err = r.add(ctx, local)
	} else {
		err = ErrNoDomain // the quoted form, which nobody has here
	}
	switch {
	case errors.Is(err, ErrNoDomain):
		r.route.forward(from, account, to)
	case errors.Is(err, ErrNotFound):
		r.route.Skipped = append(r.route.Skipped, fmt.Errorf("%s forwards to %s: %w", from, to, err))
	default:
		return err
	}
	return nil
}

// found is what there is about an address.
type found struct {
	// address is the one that exists: without what comes after the plus, unless that is part of it.
	address address.Address
	// account is 0 for an address that only forwards.
	account     uint64
	used, quota sql.NullInt64
	keep        bool
	// filters: the account has a spam filter that learned enough.
	filters bool
	// away: it has an answer for who writes to it.
	away bool
	// sieve: it has an active Sieve script.
	sieve bool
	// domain is the one of the address, and policy tells that it or the account has a spam policy.
	domain uint64
	policy bool
	// closed: the account does not receive mail now.
	closed   bool
	forwards []destination
}

type destination struct {
	to address.Address
	// here: it is in a domain of this server.
	here bool
}

func (f found) full(size int64) bool {
	return f.quota.Valid && (f.used.Int64 >= f.quota.Int64 || f.used.Int64+size > f.quota.Int64)
}

// lookUp finds an address, or the one without what comes after the plus.
func (s *Store) lookUp(ctx context.Context, a address.Address) (found, error) {
	return s.look(ctx, a, true)
}

// look is lookUp. With ask, an address that would go to the catch-all is asked about in the
// directory first: it can be new there.
func (s *Store) look(ctx context.Context, a address.Address, ask bool) (found, error) {
	base, _, _ := strings.Cut(a.Local, "+")
	var domain uint64
	var local sql.NullString
	var forwards bool
	var f found
	var catchAll sql.NullInt64
	var aliasOf string
	err := s.db.QueryRowContext(ctx, `SELECT d.id, d.catch_all_account_id, COALESCE((SELECT t.name FROM domains t WHERE t.id = d.alias_of_domain_id), ''), a.local_part, COALESCE(a.keep_mail, 0), COALESCE(a.has_forwards, 0), COALESCE(c.id, 0), c.used_bytes, c.quota_bytes, COALESCE(c.filters_spam, 0), COALESCE(c.is_away, 0), COALESCE(c.has_sieve, 0), COALESCE(c.no_receiving = 1 OR c.directory_gone_at IS NOT NULL, FALSE),
		EXISTS (SELECT 1 FROM spam_policies p WHERE p.domain_id = d.id OR p.account_id = c.id)
		FROM domains d
		LEFT JOIN addresses a ON a.domain_id = d.id AND a.local_part IN (?, ?)
		LEFT JOIN accounts c ON c.id = a.account_id
		WHERE d.name = ? ORDER BY a.local_part = ? DESC LIMIT 1`, a.Local, base, a.Domain, a.Local).
		Scan(&domain, &catchAll, &aliasOf, &local, &f.keep, &forwards, &f.account, &f.used, &f.quota, &f.filters, &f.away, &f.sieve, &f.closed, &f.policy)
	if errors.Is(err, sql.ErrNoRows) {
		return found{}, ErrNoDomain
	}
	if err != nil {
		return found{}, err
	}
	if !local.Valid && aliasOf != "" && !catchAll.Valid {
		// The domain is an alias of another one, and the address is not one of its own.
		return s.look(ctx, address.Address{Local: a.Local, Domain: aliasOf}, ask)
	}
	if !local.Valid {
		// A bounce of a message that was forwarded goes to who sent it. When its address is not
		// good any more, nobody wants to have it.
		if !catchAll.Valid || strings.HasPrefix(a.Local, srsPrefix) {
			return found{}, ErrNotFound
		}
		if ask && s.Refresh(ctx, a) {
			return s.look(ctx, a, false)
		}
		return s.caught(ctx, a, domain, catchAll.Int64)
	}
	f.domain = domain
	f.address = address.Address{Local: local.String, Domain: a.Domain}
	if !forwards {
		return f, nil
	}
	rows, err := s.db.QueryContext(ctx, `SELECT f.destination, EXISTS (SELECT 1 FROM domains d WHERE d.name = f.destination_domain)
		FROM forwards f WHERE f.domain_id = ? AND f.local_part = ? ORDER BY f.created_at, f.destination`, domain, local.String)
	if err != nil {
		return found{}, err
	}
	err = scanAll(rows, func() error {
		var to string
		var here bool
		err := rows.Scan(&to, &here)
		if err == nil {
			f.forwards = append(f.forwards, destination{split(to), here})
		}
		return err
	})
	if err == nil && f.account == 0 && len(f.forwards) == 0 {
		err = ErrNotFound // it was removed just now
	}
	return f, err
}

// caught is for an address that nobody has, in a domain with an account that gets all such mail.
// It goes to the mailbox and nowhere else, also when that account forwards its own mail: much of
// it is spam, and other servers would blame this one for it. It gets no answer when the account is
// away, which would tell who sends spam that somebody reads it.
func (s *Store) caught(ctx context.Context, a address.Address, domain uint64, account int64) (found, error) {
	f := found{address: a, keep: true, domain: domain}
	err := s.db.QueryRowContext(ctx, `SELECT id, used_bytes, quota_bytes, filters_spam, has_sieve, no_receiving = 1 OR directory_gone_at IS NOT NULL,
		EXISTS (SELECT 1 FROM spam_policies p WHERE p.domain_id = ? OR p.account_id = accounts.id)
		FROM accounts WHERE id = ?`, domain, account).Scan(&f.account, &f.used, &f.quota, &f.filters, &f.sieve, &f.closed, &f.policy)
	return f, notFound(err)
}

// split reads an address from the database.
func split(s string) address.Address {
	at := strings.LastIndexByte(s, '@')
	return address.Address{Local: s[:at], Domain: s[at+1:]}
}

// Owner gives the account that an address belongs to, also for ada+shop@example.com. An address
// that nobody has belongs to the account that gets the mail for it, or else it is ErrNotFound.
func (s *Store) Owner(ctx context.Context, a address.Address) (uint64, error) {
	f, err := s.lookUp(ctx, a)
	if errors.Is(err, ErrNoDomain) || err == nil && f.account == 0 {
		err = ErrNotFound
	}
	return f.account, err
}

// AddForward makes an address send its mail on to another one. The address can be one of an
// account, which keeps its mail as well, or a new one in a domain of this server.
func (s *Store) AddForward(ctx context.Context, a, to address.Address) error {
	return s.transaction(ctx, func(tx *sql.Tx) error {
		domain, err := domainID(ctx, tx, a.Domain)
		if err != nil {
			return err
		}
		to, err := stored(ctx, tx, to)
		if err != nil {
			return err
		}
		if to == a {
			return fmt.Errorf("%s: %w", a, ErrLoop)
		}
		// This also locks the row, so the count stays right.
		if _, err := tx.ExecContext(ctx, `INSERT INTO addresses (domain_id, local_part, account_id, has_forwards, created_at) VALUES (?, ?, NULL, 1, ?)`+
			s.dialect.OnDuplicate("domain_id, local_part", "has_forwards = 1"), domain, a.Local, s.now()); err != nil {
			return err
		}
		var count int
		if err := tx.QueryRowContext(ctx, "SELECT COUNT(*) FROM forwards WHERE domain_id = ? AND local_part = ?", domain, a.Local).Scan(&count); err != nil {
			return err
		}
		if count >= maxForwards {
			return fmt.Errorf("%s forwards to %d addresses, which is the most one can have: %w", a, count, ErrInvalid)
		}
		if err := addRow(ctx, tx, "INSERT INTO forwards (domain_id, local_part, destination, destination_domain, created_at) VALUES (?, ?, ?, ?, ?)",
			domain, a.Local, to.String(), to.Domain, s.now()); err != nil {
			return fmt.Errorf("%s to %s: %w", a, to, err)
		}
		return nil
	})
}

// RemoveForward takes back AddForward. An address of an account keeps its mail again when
// this was the last one, and one that only forwards is gone then.
func (s *Store) RemoveForward(ctx context.Context, a, to address.Address) error {
	return s.transaction(ctx, func(tx *sql.Tx) error {
		domain, err := domainID(ctx, tx, a.Domain)
		if err != nil {
			return err
		}
		to, err := stored(ctx, tx, to)
		if err != nil {
			return err
		}
		// The lock keeps the count below right.
		var account sql.NullInt64
		if err := tx.QueryRowContext(ctx, "SELECT account_id FROM addresses WHERE domain_id = ? AND local_part = ? FOR UPDATE", domain, a.Local).Scan(&account); err != nil {
			return fmt.Errorf("address %s: %w", a, notFound(err))
		}
		result, err := tx.ExecContext(ctx, "DELETE FROM forwards WHERE domain_id = ? AND local_part = ? AND destination = ?", domain, a.Local, to.String())
		if err != nil {
			return err
		}
		if n, err := result.RowsAffected(); err != nil || n == 0 {
			return errors.Join(err, fmt.Errorf("%s to %s: %w", a, to, ErrNotFound))
		}
		change := "UPDATE addresses SET keep_mail = 1, has_forwards = 0"
		if !account.Valid {
			change = "DELETE FROM addresses"
		}
		_, err = tx.ExecContext(ctx, change+` WHERE domain_id = ? AND local_part = ?
			AND NOT EXISTS (SELECT 1 FROM forwards f WHERE f.domain_id = addresses.domain_id AND f.local_part = addresses.local_part)`, domain, a.Local)
		return err
	})
}

// KeepForwarded says whether an account gets a copy of the mail that one of its addresses
// forwards.
func (s *Store) KeepForwarded(ctx context.Context, a address.Address, keep bool) error {
	return s.transaction(ctx, func(tx *sql.Tx) error {
		var account sql.NullInt64
		var forwards bool
		if err := tx.QueryRowContext(ctx, `SELECT a.account_id, a.has_forwards FROM addresses a JOIN domains d ON d.id = a.domain_id
			WHERE d.name = ? AND a.local_part = ? FOR UPDATE`, a.Domain, a.Local).Scan(&account, &forwards); err != nil {
			return fmt.Errorf("address %s: %w", a, notFound(err))
		}
		if !account.Valid {
			return fmt.Errorf("%s only forwards, it has no mailbox: %w", a, ErrInvalid)
		}
		if !forwards {
			return fmt.Errorf("%s does not forward its mail: %w", a, ErrInvalid)
		}
		_, err := tx.ExecContext(ctx, "UPDATE addresses SET keep_mail = ? WHERE domain_id = (SELECT id FROM domains WHERE name = ?) AND local_part = ?",
			keep, a.Domain, a.Local)
		return err
	})
}

// Forwarding is an address that forwards its mail, and to where.
type Forwarding struct {
	Forward
	// Keep: the account that has the address gets a copy.
	Keep bool
}

// Forwards gives the addresses that forward their mail, of one domain or of all when that is
// empty.
func (s *Store) Forwards(ctx context.Context, domain string) ([]Forwarding, error) {
	return s.forwardings(ctx, "d.name = ? OR ? = ''", domain, domain)
}

// Forwarding gives to where one address forwards its mail, or ErrNotFound when it does not.
func (s *Store) Forwarding(ctx context.Context, a address.Address) (Forwarding, error) {
	list, err := s.forwardings(ctx, "d.name = ? AND a.local_part = ?", a.Domain, a.Local)
	if err == nil && len(list) == 0 {
		err = fmt.Errorf("forwards of %s: %w", a, ErrNotFound)
	}
	if err != nil {
		return Forwarding{}, err
	}
	return list[0], nil
}

func (s *Store) forwardings(ctx context.Context, where string, args ...any) ([]Forwarding, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT a.local_part, d.name, a.account_id IS NOT NULL AND a.keep_mail = 1, f.destination
		FROM forwards f JOIN addresses a ON a.domain_id = f.domain_id AND a.local_part = f.local_part JOIN domains d ON d.id = f.domain_id
		WHERE `+where+` ORDER BY d.name, a.local_part, f.created_at, f.destination`, args...)
	if err != nil {
		return nil, err
	}
	var list []Forwarding
	err = scanAll(rows, func() error {
		var f Forwarding
		var to string
		if err := rows.Scan(&f.Address.Local, &f.Address.Domain, &f.Keep, &to); err != nil {
			return err
		}
		if len(list) == 0 || list[len(list)-1].Address != f.Address {
			list = append(list, f)
		}
		last := &list[len(list)-1]
		last.To = append(last.To, split(to))
		return nil
	})
	return list, err
}

// stored gives a destination in the form it is stored in: in a domain of this server capitals
// make no difference, and elsewhere they can.
func stored(ctx context.Context, tx *sql.Tx, to address.Address) (address.Address, error) {
	local, err := address.Parse(to.String())
	if err != nil {
		return to, nil
	}
	if _, err := domainID(ctx, tx, to.Domain); errors.Is(err, ErrNotFound) {
		return to, nil
	} else if err != nil {
		return to, err
	}
	return local, nil
}

// domainID gives the number of a domain of this server.
func domainID(ctx context.Context, tx *sql.Tx, name string) (uint64, error) {
	var id uint64
	if err := tx.QueryRowContext(ctx, "SELECT id FROM domains WHERE name = ?", name).Scan(&id); err != nil {
		return 0, fmt.Errorf("domain %s: %w", name, notFound(err))
	}
	return id, nil
}
