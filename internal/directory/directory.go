// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

// Package directory takes over the domains, accounts and aliases of another database, such as
// that of a control panel, the way Postfix and Dovecot read them from there. The configuration
// says which tables and columns have what (docs/directory.md).
package directory

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"

	"golang.org/x/sync/singleflight"

	"github.com/gsid-nl/misiv-server/internal/address"
	"github.com/gsid-nl/misiv-server/internal/config"
	"github.com/gsid-nl/misiv-server/internal/db"
	"github.com/gsid-nl/misiv-server/internal/store"
)

const (
	// maxAsked is how many addresses are remembered that the directory did not have.
	maxAsked = 10_000
	// errorPause is how long the same error is not logged again.
	errorPause = time.Minute
	// skippedPause is how long a row that cannot be taken over is not logged again.
	skippedPause = 24 * time.Hour
	// maxName is the longest name of an account, in characters.
	maxName = 255
)

// Directory is safe for use by many connections at once.
type Directory struct {
	db      *sql.DB
	dialect db.Dialect
	config  config.Directory
	store   *store.Store
	log     *slog.Logger
	now     func() time.Time

	refresh singleflight.Group
	mu      sync.Mutex
	// asked are the addresses the directory was asked about and that changed nothing, until when
	// it is not asked again.
	asked map[address.Address]time.Time
	// logged is when an error was logged last, by its text.
	logged map[string]time.Time
}

// Open connects to the directory. When it cannot be reached now, that is logged, and it is tried
// again later: the server goes on with what it has.
func Open(ctx context.Context, c config.Directory, s *store.Store, log *slog.Logger) (*Directory, error) {
	database, dialect, err := db.OpenOther(c.URL)
	if err != nil {
		return nil, fmt.Errorf("MISIV_DIRECTORY_URL: %w", err)
	}
	d := &Directory{
		db: database, dialect: dialect, config: c, store: s, log: log.With("part", "directory"), now: time.Now,
		asked: map[address.Address]time.Time{}, logged: map[string]time.Time{},
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	if err := database.PingContext(ctx); err != nil {
		d.log.Error("the directory cannot be reached, the server goes on with what it has", "error", err)
	}
	return d, nil
}

// Close closes the connections.
func (d *Directory) Close() error { return d.db.Close() }

// Has tells what the directory has.
func (d *Directory) Has() store.DirectoryHas {
	a := d.config.Accounts
	return store.DirectoryHas{
		Domains: d.config.Domains.Table != "", Aliases: d.config.Aliases.Table != "",
		Password: a.Password != "", Name: a.Name != "", Quota: a.Quota != "", Suspended: a.Suspended != "",
		NoReceiving: a.NoReceiving != "", NoSending: a.NoSending != "", NoReading: a.NoReading != "", Forwards: a.Forward != "",
	}
}

// Run takes over all of the directory now and then, until the context is done.
func (d *Directory) Run(ctx context.Context) {
	timer := time.NewTimer(0)
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
		}
		if _, err := d.Sync(ctx, false); err != nil && ctx.Err() == nil {
			if errors.Is(err, store.ErrTooManyGone) {
				d.once("nothing was taken over from the directory: if that is right, run misiv-server directory:sync --force", "error", err)
			} else {
				d.once("taking over the directory failed", "error", err)
			}
		}
		timer.Reset(d.config.Interval)
	}
}

// once logs an error, unless the same was logged within errorPause.
func (d *Directory) once(message string, args ...any) {
	if d.fresh(fmt.Sprint(append([]any{message}, args...)...), errorPause) {
		d.log.Error(message, args...)
	}
}

// fresh tells whether a text was not logged within pause, and remembers that it is now.
func (d *Directory) fresh(text string, pause time.Duration) bool {
	now := d.now()
	d.mu.Lock()
	defer d.mu.Unlock()
	if last, ok := d.logged[text]; ok && now.Sub(last) < pause {
		return false
	}
	if len(d.logged) >= maxAsked {
		clear(d.logged)
	}
	d.logged[text] = now
	return true
}

// Sync takes over all of the directory: what came from there and is not there any more goes. force
// does that also when more than half of the accounts would go.
func (d *Directory) Sync(ctx context.Context, force bool) (store.DirectoryResult, error) {
	dir, skipped, err := d.read(ctx, nil)
	if err != nil {
		return store.DirectoryResult{}, err
	}
	result, err := d.store.ApplyDirectory(ctx, dir, true, force)
	result.Skipped = append(skipped, result.Skipped...)
	d.report(result)
	if err == nil {
		d.mu.Lock()
		clear(d.asked)
		d.mu.Unlock()
	}
	return result, err
}

// report logs what a sync did, and what it skipped that was not logged in skippedPause.
func (d *Directory) report(r store.DirectoryResult) {
	if r.Any() {
		d.log.Info("taken over from the directory", "added", r.Added, "changed", r.Changed, "gone", r.Gone, "removed", r.Removed)
	}
	for _, err := range r.Skipped {
		if d.fresh(err.Error(), skippedPause) {
			d.log.Warn("not taken over from the directory", "reason", err.Error())
		}
	}
}

// Refresh asks the directory about an address that the server does not have, or that somebody
// logged in to with a wrong password, and takes over what it has of it. It tells whether that
// changed something. An address that changed nothing is not asked about again until the next sync.
func (d *Directory) Refresh(ctx context.Context, a address.Address) bool {
	d.mu.Lock()
	until, asked := d.asked[a]
	d.mu.Unlock()
	if asked && d.now().Before(until) {
		return false
	}
	changed, _, _ := d.refresh.Do(a.String(), func() (any, error) {
		// Others can wait for this too.
		ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
		defer cancel()
		dir, skipped, err := d.read(ctx, &a)
		var result store.DirectoryResult
		if err == nil {
			result, err = d.store.ApplyDirectory(ctx, dir, false, false)
			result.Skipped = append(skipped, result.Skipped...)
			d.report(result)
		}
		if err != nil {
			d.once("asking the directory about an address failed", "error", err)
		}
		if !result.Any() {
			d.mu.Lock()
			if len(d.asked) >= maxAsked {
				clear(d.asked)
			}
			d.asked[a] = d.now().Add(d.config.Interval)
			d.mu.Unlock()
		}
		return result.Any(), nil
	})
	return changed.(bool)
}

// read reads the directory: all of it, or what is about one address.
func (d *Directory) read(ctx context.Context, one *address.Address) (store.Directory, []error, error) {
	dir := store.Directory{Has: d.Has()}
	var skipped []error
	var wanted []string
	if one != nil {
		wanted = []string{one.String()}
		if base, _, plus := strings.Cut(one.Local, "+"); plus {
			wanted = append(wanted, base+"@"+one.Domain)
		}
	}
	domains := func(names []string) error {
		c := d.config.Domains
		return d.query(ctx, c.Table, c.Where, c.Name, names, []string{c.Name}, func(row []any) error {
			name, err := address.Domain(text(row[0]))
			if err != nil {
				skipped = append(skipped, fmt.Errorf("domain %q: %w", text(row[0]), err))
				return nil
			}
			dir.Domains = append(dir.Domains, name)
			return nil
		})
	}
	if dir.Has.Domains {
		var names []string
		if one != nil {
			names = []string{one.Domain}
		}
		if err := domains(names); err != nil {
			return dir, nil, err
		}
		if one != nil && len(dir.Domains) == 0 {
			return dir, nil, nil
		}
	}
	accounts := func(addresses []string) error {
		c := d.config.Accounts
		return d.query(ctx, c.Table, c.Where, c.Address, addresses, []string{
			c.Address, or(c.Password, "''"), or(c.Name, "''"), or(c.Quota, "0"), or(c.Suspended, "0"), or(c.NoReceiving, "0"),
			or(c.NoSending, "0"), or(c.NoReading, "0"), or(c.Forward, "''"), or(c.Keep, "1"),
		}, func(row []any) error {
			account, problems := readAccount(row)
			skipped = append(skipped, problems...)
			if account != nil {
				dir.Accounts = append(dir.Accounts, *account)
			}
			return nil
		})
	}
	if err := accounts(wanted); err != nil {
		return dir, nil, err
	}
	if !dir.Has.Aliases {
		return dir, skipped, nil
	}
	c := d.config.Aliases
	if one != nil {
		wanted = append(wanted, "@"+one.Domain)
	}
	err := d.query(ctx, c.Table, c.Where, c.Address, wanted, []string{c.Address, c.Destination}, func(row []any) error {
		alias, aliasDomain, problems := readAlias(row)
		skipped = append(skipped, problems...)
		if alias != nil {
			dir.Aliases = append(dir.Aliases, *alias)
		}
		if aliasDomain != nil {
			dir.AliasDomains = append(dir.AliasDomains, *aliasDomain)
		}
		return nil
	})
	if err != nil || one == nil {
		return dir, skipped, err
	}
	// The accounts that the aliases go to, so that an alias of one becomes an alias of that, with
	// their domains when those are others.
	var to, other []string
	for _, alias := range dir.Aliases {
		if len(alias.To) == 1 && !slices.Contains(wanted, alias.To[0].String()) && !slices.Contains(to, alias.To[0].String()) {
			to = append(to, alias.To[0].String())
			if domain := alias.To[0].Domain; !slices.Contains(dir.Domains, domain) && !slices.Contains(other, domain) {
				other = append(other, domain)
			}
		}
	}
	if len(other) > 0 && dir.Has.Domains {
		err = domains(other)
	}
	if len(to) > 0 && err == nil {
		err = accounts(to)
	}
	return dir, skipped, err
}

// or gives the expression, or the value when there is none.
func or(expression, value string) string {
	if expression == "" {
		return value
	}
	return expression
}

// query reads the columns of the rows of a table, all of them or those where key is one of values.
func (d *Directory) query(ctx context.Context, table, where, key string, values []string, columns []string, row func([]any) error) error {
	var conditions []string
	if where != "" {
		conditions = append(conditions, "("+where+")")
	}
	args := make([]any, len(values))
	if values != nil {
		marks := make([]string, len(values))
		for i, v := range values {
			marks[i], args[i] = d.dialect.Mark(i+1), v
		}
		conditions = append(conditions, "("+key+") IN ("+strings.Join(marks, ", ")+")")
	}
	selected := make([]string, len(columns))
	for i, c := range columns {
		selected[i] = "(" + c + ")"
	}
	query := "SELECT " + strings.Join(selected, ", ") + " FROM " + table
	if len(conditions) > 0 {
		query += " WHERE " + strings.Join(conditions, " AND ")
	}
	rows, err := d.db.QueryContext(ctx, query, args...)
	if err != nil {
		return fmt.Errorf("%s: %w", table, err)
	}
	defer rows.Close()
	for rows.Next() {
		values := make([]any, len(columns))
		pointers := make([]any, len(columns))
		for i := range values {
			pointers[i] = &values[i]
		}
		if err := rows.Scan(pointers...); err != nil {
			return fmt.Errorf("%s: %w", table, err)
		}
		if err := row(values); err != nil {
			return err
		}
	}
	if err := rows.Err(); err != nil {
		return fmt.Errorf("%s: %w", table, err)
	}
	return nil
}

// readAccount reads a row of the accounts: address, password, name, quota, suspended, no
// receiving, no sending, no reading, forward and keep.
func readAccount(row []any) (*store.DirectoryAccount, []error) {
	a, err := address.Parse(strings.TrimSpace(text(row[0])))
	if err != nil {
		return nil, []error{fmt.Errorf("account: %w", err)}
	}
	account := store.DirectoryAccount{Address: a, Password: strings.TrimSpace(text(row[1])), Name: strings.TrimSpace(text(row[2]))}
	var problems []error
	if name := []rune(account.Name); len(name) > maxName {
		account.Name = string(name[:maxName])
		problems = append(problems, fmt.Errorf("name of %s: more than %d characters, the rest is left out", a, maxName))
	}
	if account.Quota, err = number(row[3]); err != nil {
		problems = append(problems, fmt.Errorf("quota of %s: %w", a, err))
	}
	for i, field := range []*bool{&account.Suspended, &account.NoReceiving, &account.NoSending, &account.NoReading, &account.Keep} {
		column := []int{4, 5, 6, 7, 9}[i]
		if *field, err = truth(row[column]); err != nil {
			problems = append(problems, fmt.Errorf("account %s: %w", a, err))
		}
	}
	var bad []error
	account.Forwards, bad = list(row[8])
	for _, err := range bad {
		problems = append(problems, fmt.Errorf("forward of %s: %w", a, err))
	}
	return &account, problems
}

// readAlias reads a row of the aliases: address and destination. @a.example to @b.example is an
// alias domain, as in ISPConfig and Postfix.
func readAlias(row []any) (*store.DirectoryAlias, *store.DirectoryAliasDomain, []error) {
	source := strings.TrimSpace(text(row[0]))
	var alias store.DirectoryAlias
	var err error
	if domain, ok := strings.CutPrefix(source, "@"); ok {
		alias.Address.Domain, err = address.Domain(domain)
	} else {
		alias.Address, err = address.Parse(source)
	}
	if err != nil {
		return nil, nil, []error{fmt.Errorf("alias: %w", err)}
	}
	if to, ok := strings.CutPrefix(strings.TrimSpace(text(row[1])), "@"); ok && alias.Address.Local == "" {
		name, err := address.Domain(to)
		if err != nil {
			return nil, nil, []error{fmt.Errorf("alias domain %s: %w", alias.Address.Domain, err)}
		}
		return nil, &store.DirectoryAliasDomain{Domain: alias.Address.Domain, To: name}, nil
	}
	var problems []error
	to, bad := list(row[1])
	for _, err := range bad {
		problems = append(problems, fmt.Errorf("alias %s: %w", source, err))
	}
	if len(to) == 0 {
		return nil, nil, append(problems, fmt.Errorf("alias %s goes nowhere", source))
	}
	alias.To = to
	return &alias, nil, problems
}

// text gives a value of the database as text.
func text(v any) string {
	switch v := v.(type) {
	case nil:
		return ""
	case string:
		return v
	case []byte:
		return string(v)
	case int64:
		return strconv.FormatInt(v, 10)
	case float64:
		return strconv.FormatFloat(v, 'f', -1, 64)
	case bool:
		return strconv.FormatBool(v)
	default:
		return fmt.Sprint(v)
	}
}

// truth reads true or false: as the database has it, a number, or y, yes, t, true or on and
// their opposites.
func truth(v any) (bool, error) {
	switch v := v.(type) {
	case nil:
		return false, nil
	case bool:
		return v, nil
	case int64:
		return v != 0, nil
	case float64:
		return v != 0, nil
	}
	s := strings.ToLower(strings.TrimSpace(text(v)))
	switch s {
	case "y", "yes", "t", "true", "on":
		return true, nil
	case "", "n", "no", "f", "false", "off":
		return false, nil
	}
	if n, err := strconv.ParseFloat(s, 64); err == nil {
		return n != 0, nil
	}
	return false, fmt.Errorf("%q is not true or false", s)
}

// number reads a number of bytes; less than 0 is 0.
func number(v any) (int64, error) {
	var n int64
	switch v := v.(type) {
	case nil:
		return 0, nil
	case int64:
		n = v
	case float64:
		n = int64(v)
	default:
		s := strings.TrimSpace(text(v))
		if s == "" {
			return 0, nil
		}
		var err error
		if n, err = strconv.ParseInt(s, 10, 64); err != nil {
			f, ferr := strconv.ParseFloat(s, 64)
			if ferr != nil {
				return 0, fmt.Errorf("%q is not a number", s)
			}
			n = int64(f)
		}
	}
	return max(n, 0), nil
}

// list reads addresses with commas, semicolons, spaces or lines between them.
func list(v any) ([]address.Address, []error) {
	var out []address.Address
	var bad []error
	for _, field := range strings.FieldsFunc(text(v), func(r rune) bool { return r == ',' || r == ';' || unicode.IsSpace(r) }) {
		// As this server keeps them, so that they compare; the quoted form as it is.
		a, err := address.Parse(field)
		if err != nil {
			a, err = address.ParseRemote(field)
		}
		if err != nil {
			bad = append(bad, err)
			continue
		}
		out = append(out, a)
	}
	return out, bad
}
