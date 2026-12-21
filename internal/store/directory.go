// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

package store

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/gsid-nl/misiv-server/internal/address"
	"github.com/gsid-nl/misiv-server/internal/arc"
	"github.com/gsid-nl/misiv-server/internal/password"
)

// goneFor is how long the mail of an account stays after the directory no longer has it. When it
// comes back within that time, everything is still there.
const goneFor = 30 * 24 * time.Hour

// tooManyGone is how many accounts can go in one sync, whatever part of all of them that is.
const tooManyGone = 5

// ErrTooManyGone: a sync would make more than half of the accounts of the directory go at once.
// That is more likely a mistake in the directory or in its configuration than the truth, so
// nothing is done.
var ErrTooManyGone = errors.New("more than half of the accounts would go at once")

// Directory is what another database has of the domains, accounts and aliases of this server,
// such as the database of a control panel (MISIV_DIRECTORY_URL). ApplyDirectory takes it over.
type Directory struct {
	// Has tells what the directory has. What it does not have stays as it is here, and can be
	// changed here.
	Has DirectoryHas
	// Domains are those the server receives mail for. Without Has.Domains they are those of the
	// addresses.
	Domains  []string
	Accounts []DirectoryAccount
	Aliases  []DirectoryAlias
	// AliasDomains come with the aliases (Has.Aliases): @a.example to @b.example.
	AliasDomains []DirectoryAliasDomain
}

// DirectoryAliasDomain is a domain that is an alias of another one: every address in Domain is
// that address in To, unless Domain has it itself.
type DirectoryAliasDomain struct {
	Domain, To string
}

// DirectoryHas tells which parts the directory has.
type DirectoryHas struct {
	Domains, Aliases bool
	// The fields of an account besides its address.
	Password, Name, Quota, Suspended, NoReceiving, NoSending, NoReading, Forwards bool
}

// ownsForwards tells whether the forwards of the accounts come from the directory: from a field of
// the account, or from aliases with the address of an account.
func (h DirectoryHas) ownsForwards() bool { return h.Forwards || h.Aliases }

// DirectoryAccount is an account as the directory has it.
type DirectoryAccount struct {
	Address address.Address
	// Password is what the directory has: a hash that password.Imported reads. Empty is none.
	Password string
	Name     string
	// Quota is in bytes; 0 is no limit.
	Quota                                        int64
	Suspended, NoReceiving, NoSending, NoReading bool
	// Forwards are where its mail goes as well. Keep tells whether the account keeps a copy then.
	Forwards []address.Address
	Keep     bool
}

// DirectoryAlias is an address that gets mail for others. With an empty Local part it is the
// catch-all of its domain.
type DirectoryAlias struct {
	Address address.Address
	To      []address.Address
}

// DirectoryResult tells what ApplyDirectory did.
type DirectoryResult struct {
	// Added and Changed count domains, accounts and addresses. Gone counts the accounts that the
	// directory no longer has; Removed those that it had not had for 30 days, and the addresses and
	// domains that went.
	Added, Changed, Gone, Removed int
	// Skipped is what could not be taken over, and why.
	Skipped []error
}

// Any tells whether something changed.
func (r DirectoryResult) Any() bool { return r.Added+r.Changed+r.Gone+r.Removed > 0 }

func (r *DirectoryResult) skip(format string, args ...any) {
	r.Skipped = append(r.Skipped, fmt.Errorf(format, args...))
}

// SetDirectory gives the store a function that asks the directory about an address it does not
// have, or that somebody logged in to with a wrong password, and tells whether that changed
// something. So a new account or a new password in the directory counts at once.
func (s *Store) SetDirectory(refresh func(context.Context, address.Address) bool) {
	s.refresh = refresh
}

// Refresh asks the directory about an address again, if there is one, and tells whether that
// changed something. When the domain of the address is an alias of another one, it asks about the
// address in that one as well: an account or a password can be new there.
func (s *Store) Refresh(ctx context.Context, a address.Address) bool {
	if s.refresh == nil {
		return false
	}
	changed := s.refresh(ctx, a)
	if to, err := s.aliasOf(ctx, a.Domain); err == nil && to != "" {
		changed = s.refresh(ctx, address.Address{Local: a.Local, Domain: to}) || changed
	}
	return changed
}

// AddressFromDirectory tells whether an address comes from the directory. One that does not exist
// does not.
func (s *Store) AddressFromDirectory(ctx context.Context, a address.Address) (bool, error) {
	var from bool
	err := s.db.QueryRowContext(ctx, "SELECT a.from_directory FROM addresses a JOIN domains d ON d.id = a.domain_id WHERE d.name = ? AND a.local_part = ?",
		a.Domain, a.Local).Scan(&from)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	return from, err
}

// ApplyDirectory takes over what the directory has. Domains, accounts and addresses that are here
// already, with the same names, are taken over as they are, with their mail. With full, d is all
// of the directory: what came from there before and is no longer in it goes. Otherwise d is a
// part, and only what is in it is added or changed. force does it also when more than half of the
// accounts would go.
func (s *Store) ApplyDirectory(ctx context.Context, d Directory, full, force bool) (DirectoryResult, error) {
	var r DirectoryResult
	want := wanted(d, &r)
	var only []address.Address
	if !full {
		// Not nil, which would be everything.
		only = append([]address.Address{}, want.addresses()...)
		if len(only) == 0 && len(want.domains) == 0 {
			return r, nil
		}
	}
	have, err := s.loadLocal(ctx, only, want.domainList())
	if err != nil {
		return r, err
	}
	if full && !force {
		var live, gone int
		for a, la := range have.accounts {
			if la.fromDirectory && !la.gone.Valid {
				live++
				if _, ok := want.accounts[a]; !ok {
					gone++
				}
			}
		}
		if gone > tooManyGone && gone*2 > live {
			return r, fmt.Errorf("%w: %d of %d", ErrTooManyGone, gone, live)
		}
	}
	a := applier{store: s, has: d.Has, want: want, have: have, result: &r, added: map[address.Address]uint64{}}
	for _, step := range []func(context.Context) error{a.domains, a.accounts, a.aliases, a.catchAlls, a.aliasDomains} {
		if err := step(ctx); err != nil {
			return r, err
		}
	}
	if full {
		if err := a.remove(ctx); err != nil {
			return r, err
		}
	}
	return r, nil
}

// want is what the directory has, checked and in order.
type want struct {
	domains  map[string]bool
	accounts map[address.Address]*DirectoryAccount
	// aliases are those that are not the address of an account, by their address; catchAlls by
	// their domain.
	aliases   map[address.Address][]address.Address
	catchAlls map[string][]address.Address
	// aliasDomains are the domains that are an alias of another one, by their name.
	aliasDomains map[string]string
}

func wanted(d Directory, r *DirectoryResult) want {
	w := want{domains: map[string]bool{}, accounts: map[address.Address]*DirectoryAccount{}, aliases: map[address.Address][]address.Address{}, catchAlls: map[string][]address.Address{},
		aliasDomains: map[string]string{}}
	for _, name := range d.Domains {
		w.domains[name] = true
	}
	known := func(domain string) bool {
		if !d.Has.Domains {
			w.domains[domain] = true
		}
		return w.domains[domain]
	}
	for i := range d.Accounts {
		account := d.Accounts[i]
		account.Forwards = slices.Clone(account.Forwards) // changed below
		switch {
		case !known(account.Address.Domain):
			r.skip("account %s: the directory does not have its domain", account.Address)
		case w.accounts[account.Address] != nil:
			r.skip("account %s: the directory has it twice", account.Address)
		default:
			if !d.Has.Forwards {
				account.Forwards, account.Keep = nil, false
			}
			w.accounts[account.Address] = &account
		}
	}
	for _, alias := range d.Aliases {
		switch {
		case !known(alias.Address.Domain):
			r.skip("alias %s: the directory does not have its domain", alias.Address)
		case alias.Address.Local == "":
			w.catchAlls[alias.Address.Domain] = add(w.catchAlls[alias.Address.Domain], alias.To...)
		case w.accounts[alias.Address] != nil:
			// The account forwards its mail, and keeps a copy when it is one of the destinations.
			account := w.accounts[alias.Address]
			for _, to := range alias.To {
				if to == alias.Address {
					account.Keep = true
				} else {
					account.Forwards = add(account.Forwards, to)
				}
			}
		default:
			w.aliases[alias.Address] = add(w.aliases[alias.Address], alias.To...)
		}
	}
	twice := map[string]bool{}
	for _, ad := range d.AliasDomains {
		switch {
		case !known(ad.Domain):
			r.skip("alias domain %s: the directory does not have it", ad.Domain)
		case w.aliasDomains[ad.Domain] != "" && w.aliasDomains[ad.Domain] != ad.To:
			r.skip("alias domain %s: the directory has it as an alias of %s and of %s", ad.Domain, w.aliasDomains[ad.Domain], ad.To)
			twice[ad.Domain] = true
		default:
			w.aliasDomains[ad.Domain] = ad.To
		}
	}
	for name := range twice {
		delete(w.aliasDomains, name)
	}
	for _, account := range w.accounts {
		account.Forwards = slices.DeleteFunc(account.Forwards, func(to address.Address) bool {
			if to == account.Address {
				account.Keep = true
				return true
			}
			return false
		})
		if len(account.Forwards) == 0 {
			account.Keep = false
		}
	}
	return w
}

func add(list []address.Address, more ...address.Address) []address.Address {
	for _, a := range more {
		if !slices.Contains(list, a) {
			list = append(list, a)
		}
	}
	return list
}

// addresses gives every address that w is about, also those that the aliases send to.
func (w want) addresses() []address.Address {
	var list []address.Address
	for a := range w.accounts {
		list = add(list, a)
	}
	for a, to := range w.aliases {
		list = add(add(list, a), to...)
	}
	for _, to := range w.catchAlls {
		list = add(list, to...)
	}
	return list
}

func (w want) domainList() []string { return slices.Sorted(maps.Keys(w.domains)) }

// local is what this server has of what a directory is about.
type local struct {
	domains   map[string]*localDomain
	accounts  map[address.Address]*localAccount // by their first address
	addresses map[address.Address]*localAddress
}

type localDomain struct {
	fromDirectory bool
	catchAll      uint64
	// aliasOf is the name of the domain it is an alias of, or empty.
	aliasOf string
}

type localAccount struct {
	id                                           uint64
	name                                         string
	password                                     []byte
	quota                                        int64
	suspended, noReceiving, noSending, noReading bool
	fromDirectory                                bool
	gone                                         sql.NullTime
}

type localAddress struct {
	// account is 0 for an address that only forwards.
	account                                 uint64
	primary, fromDirectory, keep, forwarded bool
	to                                      []address.Address
}

// loadLocal reads what there is here: of the addresses in only and the domains in domains, or of
// everything when only is nil.
func (s *Store) loadLocal(ctx context.Context, only []address.Address, domains []string) (local, error) {
	l := local{domains: map[string]*localDomain{}, accounts: map[address.Address]*localAccount{}, addresses: map[address.Address]*localAddress{}}
	for _, a := range only {
		domains = append(domains, a.Domain)
	}
	slices.Sort(domains)
	domains = slices.Compact(domains)
	query := "SELECT d.name, d.from_directory, COALESCE(d.catch_all_account_id, 0), COALESCE(t.name, '') FROM domains d LEFT JOIN domains t ON t.id = d.alias_of_domain_id"
	var args []any
	if only != nil {
		if len(domains) == 0 {
			return l, nil
		}
		query += " WHERE d.name IN (" + marks(len(domains), "?") + ")"
		args = values(domains)
	}
	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return l, err
	}
	if err := scanAll(rows, func() error {
		var name string
		var d localDomain
		err := rows.Scan(&name, &d.fromDirectory, &d.catchAll, &d.aliasOf)
		l.domains[name] = &d
		return err
	}); err != nil {
		return l, err
	}
	for part := range chunks(only) {
		filter, args := "", []any(nil)
		if only != nil {
			if len(part) == 0 {
				break
			}
			var or []string
			for _, a := range part {
				or, args = append(or, "(d.name = ? AND a.local_part = ?)"), append(args, a.Domain, a.Local)
			}
			filter = " AND (" + strings.Join(or, " OR ") + ")"
		}
		if err := s.loadAccounts(ctx, l, filter, args); err != nil {
			return l, err
		}
		if err := s.loadAddresses(ctx, l, filter, args); err != nil {
			return l, err
		}
	}
	return l, nil
}

// chunks gives the list in parts that fit in a statement, or once nil for everything.
func chunks(list []address.Address) func(func([]address.Address) bool) {
	if list == nil {
		return func(yield func([]address.Address) bool) { yield(nil) }
	}
	return slices.Chunk(list, chunk/2)
}

func (s *Store) loadAccounts(ctx context.Context, l local, filter string, args []any) error {
	rows, err := s.db.QueryContext(ctx, `SELECT c.id, a.local_part, d.name, c.name, c.directory_password, COALESCE(c.quota_bytes, 0), c.is_suspended, c.no_receiving, c.no_sending, c.no_reading,
			c.from_directory, c.directory_gone_at
		FROM accounts c JOIN addresses a ON a.account_id = c.id AND a.is_primary = 1 JOIN domains d ON d.id = a.domain_id
		WHERE c.removed_at IS NULL`+filter, args...)
	if err != nil {
		return err
	}
	return scanAll(rows, func() error {
		var la localAccount
		var a address.Address
		err := rows.Scan(&la.id, &a.Local, &a.Domain, &la.name, &la.password, &la.quota, &la.suspended, &la.noReceiving, &la.noSending, &la.noReading, &la.fromDirectory, &la.gone)
		l.accounts[a] = &la
		return err
	})
}

func (s *Store) loadAddresses(ctx context.Context, l local, filter string, args []any) error {
	rows, err := s.db.QueryContext(ctx, `SELECT d.name, a.local_part, COALESCE(a.account_id, 0), a.is_primary, a.from_directory, a.keep_mail, a.has_forwards
		FROM addresses a JOIN domains d ON d.id = a.domain_id WHERE 1 = 1`+filter, args...)
	if err != nil {
		return err
	}
	if err := scanAll(rows, func() error {
		var la localAddress
		var a address.Address
		err := rows.Scan(&a.Domain, &a.Local, &la.account, &la.primary, &la.fromDirectory, &la.keep, &la.forwarded)
		l.addresses[a] = &la
		return err
	}); err != nil {
		return err
	}
	rows, err = s.db.QueryContext(ctx, `SELECT d.name, a.local_part, f.destination FROM forwards f JOIN domains d ON d.id = f.domain_id
		JOIN addresses a ON a.domain_id = f.domain_id AND a.local_part = f.local_part WHERE 1 = 1`+filter+" ORDER BY f.created_at, f.destination", args...)
	if err != nil {
		return err
	}
	return scanAll(rows, func() error {
		var a address.Address
		var to string
		err := rows.Scan(&a.Domain, &a.Local, &to)
		if la := l.addresses[a]; la != nil && err == nil {
			la.to = append(la.to, split(to))
		}
		return err
	})
}

// applier makes this server have what the directory has, in steps.
type applier struct {
	store  *Store
	has    DirectoryHas
	want   want
	have   local
	result *DirectoryResult
	// added are the accounts that were made now, by their address.
	added map[address.Address]uint64
}

// mark says that an address comes from the directory.
func (a *applier) mark(ctx context.Context, addr address.Address) error {
	_, err := a.store.exec(ctx, "UPDATE addresses SET from_directory = 1 WHERE domain_id = (SELECT id FROM domains WHERE name = ?) AND local_part = ?", addr.Domain, addr.Local)
	return err
}

func (a *applier) domains(ctx context.Context) error {
	for _, name := range a.want.domainList() {
		d := a.have.domains[name]
		switch {
		case d == nil:
			// With a platform key it signs with that one.
			var keys []arc.Key
			if _, ok := a.store.PlatformKey(name); !ok {
				var err error
				if keys, err = arc.GenerateKeys(name, a.store.now()); err != nil {
					return err
				}
			}
			if err := a.store.AddDomain(ctx, name, keys...); errors.Is(err, ErrExists) {
				continue // another server was first
			} else if err != nil {
				return err
			}
			a.have.domains[name] = &localDomain{fromDirectory: true}
			a.result.Added++
		case !d.fromDirectory:
			d.fromDirectory = true
			a.result.Changed++
		default:
			continue
		}
		if _, err := a.store.exec(ctx, "UPDATE domains SET from_directory = 1 WHERE name = ?", name); err != nil {
			return err
		}
	}
	return nil
}

// digest is what the database keeps of the password of the directory, to see when it changes.
func digest(pw string) []byte {
	if pw == "" {
		return nil
	}
	sum := sha256.Sum256([]byte(pw))
	return sum[:]
}

// hashOf gives the hash this server keeps for a password of the directory.
func (a *applier) hashOf(account *DirectoryAccount) (string, bool) {
	if account.Password == "" {
		return "", true
	}
	hash, err := password.Imported(account.Password)
	if err != nil {
		a.result.skip("password of %s: %w", account.Address, err)
		return "", false
	}
	return hash, true
}

func (a *applier) accounts(ctx context.Context) error {
	for _, addr := range slices.SortedFunc(maps.Keys(a.want.accounts), compare) {
		account := a.want.accounts[addr]
		here := true
		var err error
		if la := a.have.accounts[addr]; la == nil {
			here, err = a.addAccount(ctx, account)
		} else {
			err = a.changeAccount(ctx, account, la)
		}
		if err != nil {
			return err
		}
		if here && a.has.ownsForwards() {
			if err := a.forwards(ctx, addr, account.Forwards, account.Keep); err != nil {
				return err
			}
		}
	}
	return nil
}

func compare(x, y address.Address) int {
	if c := strings.Compare(x.Domain, y.Domain); c != 0 {
		return c
	}
	return strings.Compare(x.Local, y.Local)
}

// addAccount makes an account, and tells whether it is here now.
func (a *applier) addAccount(ctx context.Context, account *DirectoryAccount) (bool, error) {
	if la := a.have.addresses[account.Address]; la != nil && la.account != 0 {
		a.result.skip("account %s: it is an alias of another account here", account.Address)
		return false, nil
	}
	hash, _ := a.hashOf(account)
	id, err := a.store.AddAccount(ctx, NewAccount{Address: account.Address, Name: account.Name, PasswordHash: hash, Quota: account.Quota})
	if errors.Is(err, ErrExists) {
		return false, nil // another server was first
	}
	if err != nil {
		return false, err
	}
	a.added[account.Address] = id
	a.result.Added++
	if account.Suspended || account.NoReceiving || account.NoSending || account.NoReading {
		if err := a.store.UpdateAccount(ctx, id, AccountUpdate{
			Suspended: &account.Suspended, NoReceiving: &account.NoReceiving, NoSending: &account.NoSending, NoReading: &account.NoReading,
		}); err != nil {
			return true, err
		}
	}
	if _, err := a.store.exec(ctx, "UPDATE accounts SET from_directory = 1, directory_password = ? WHERE id = ?", digest(account.Password), id); err != nil {
		return true, err
	}
	return true, a.mark(ctx, account.Address)
}

func (a *applier) changeAccount(ctx context.Context, account *DirectoryAccount, la *localAccount) error {
	var u AccountUpdate
	changed := false
	set := func(has bool, now, then any, field func()) {
		if has && now != then {
			field()
			changed = true
		}
	}
	set(a.has.Name, la.name, account.Name, func() { u.Name = &account.Name })
	set(a.has.Quota, la.quota, account.Quota, func() { u.Quota = &account.Quota })
	set(a.has.Suspended, la.suspended, account.Suspended, func() { u.Suspended = &account.Suspended })
	set(a.has.NoReceiving, la.noReceiving, account.NoReceiving, func() { u.NoReceiving = &account.NoReceiving })
	set(a.has.NoSending, la.noSending, account.NoSending, func() { u.NoSending = &account.NoSending })
	set(a.has.NoReading, la.noReading, account.NoReading, func() { u.NoReading = &account.NoReading })
	adopted := !la.fromDirectory
	newPassword := a.has.Password && !bytes.Equal(la.password, digest(account.Password))
	if newPassword {
		hash, ok := a.hashOf(account)
		switch {
		case !ok:
			newPassword = false
		case adopted:
			// Most likely the same password as the one that came from there before, maybe with
			// another hash: who is logged in stays so.
			if _, err := a.store.exec(ctx, "UPDATE accounts SET password_hash = ? WHERE id = ?", optional(hash), la.id); err != nil {
				return err
			}
		default:
			u.PasswordHash = &hash
			changed = true
		}
	}
	if changed {
		if err := a.store.UpdateAccount(ctx, la.id, u); err != nil {
			return err
		}
	}
	if adopted || newPassword || la.gone.Valid {
		password := la.password
		if newPassword {
			password = digest(account.Password)
		}
		if _, err := a.store.exec(ctx, "UPDATE accounts SET from_directory = 1, directory_password = ?, directory_gone_at = NULL WHERE id = ?", password, la.id); err != nil {
			return err
		}
		changed = true
	}
	if adopted {
		if err := a.mark(ctx, account.Address); err != nil {
			return err
		}
	}
	if changed {
		a.result.Changed++
	}
	return nil
}

// forwards makes an address forward its mail to a list, and keep a copy or not.
func (a *applier) forwards(ctx context.Context, addr address.Address, to []address.Address, keep bool) error {
	la := a.have.addresses[addr]
	has := la != nil && la.forwarded
	var err error
	switch {
	case len(to) == 0 && !has:
		return nil
	case len(to) == 0:
		err = a.store.RemoveForwards(ctx, addr)
	case has && sameList(la.to, to) && (la.account == 0 || la.keep == keep):
		return nil
	default:
		err = a.store.SetForwards(ctx, addr, to, &keep)
	}
	if errors.Is(err, ErrInvalid) || errors.Is(err, ErrLoop) || errors.Is(err, ErrNotFound) {
		a.result.skip("forwards of %s: %w", addr, err)
		return nil
	}
	if err == nil {
		a.result.Changed++
	}
	return err
}

func sameList(x, y []address.Address) bool {
	return len(x) == len(y) && !slices.ContainsFunc(x, func(a address.Address) bool { return !slices.Contains(y, a) })
}

// accountOf gives the account that an address belongs to here, or 0. An alias of the directory
// goes by what the directory has for it now, also when that is another alias: a catch-all to an
// alias of an account, as Vantage CP has, is complete in one round.
func (a *applier) accountOf(addr address.Address) uint64 {
	for range 10 {
		if to, ok := a.want.aliases[addr]; ok {
			if len(to) != 1 {
				return 0
			}
			addr = to[0]
			continue
		}
		if id := a.added[addr]; id != 0 {
			return id
		}
		if la := a.have.addresses[addr]; la != nil {
			return la.account
		}
		return 0
	}
	return 0
}

func (a *applier) aliases(ctx context.Context) error {
	if !a.has.Aliases {
		return nil
	}
	for _, addr := range slices.SortedFunc(maps.Keys(a.want.aliases), compare) {
		to := a.want.aliases[addr]
		la := a.have.addresses[addr]
		owner := uint64(0)
		if len(to) == 1 {
			owner = a.accountOf(to[0])
		}
		if la != nil && la.account != 0 && la.account != owner && (la.primary || !la.fromDirectory) {
			a.result.skip("alias %s: it is an address of an account here that does not come from the directory", addr)
			continue
		}
		var err error
		if owner != 0 {
			err = a.alias(ctx, addr, owner, la)
		} else {
			err = a.forwardOnly(ctx, addr, to, la)
		}
		if err != nil {
			return err
		}
	}
	return nil
}

// alias makes an address an alias of an account, and only that.
func (a *applier) alias(ctx context.Context, addr address.Address, owner uint64, la *localAddress) error {
	switch {
	case la == nil || la.account == 0:
		if err := a.store.AddAddress(ctx, owner, addr); err != nil {
			return err
		}
		if la != nil && la.forwarded {
			if err := a.store.RemoveForwards(ctx, addr); err != nil {
				return err
			}
		}
		a.result.Added++
	case la.account != owner:
		// It goes to another account of the directory now.
		if err := a.store.RemoveAddress(ctx, la.account, addr); err != nil {
			return err
		}
		if err := a.store.AddAddress(ctx, owner, addr); err != nil {
			return err
		}
		a.result.Changed++
	case la.forwarded:
		if err := a.store.RemoveForwards(ctx, addr); err != nil {
			return err
		}
		a.result.Changed++
	case la.fromDirectory:
		return nil
	default:
		a.result.Changed++
	}
	return a.mark(ctx, addr)
}

// forwardOnly makes an address forward its mail to others, without a mailbox of its own.
func (a *applier) forwardOnly(ctx context.Context, addr address.Address, to []address.Address, la *localAddress) error {
	if la != nil && la.account != 0 {
		// An alias of an account of the directory before.
		if err := a.store.RemoveAddress(ctx, la.account, addr); err != nil {
			return err
		}
		la = &localAddress{forwarded: la.forwarded, to: la.to}
		a.have.addresses[addr] = la
	}
	if la != nil && la.forwarded && sameList(la.to, to) {
		if la.fromDirectory {
			return nil
		}
		a.result.Changed++
		return a.mark(ctx, addr)
	}
	err := a.store.SetForwards(ctx, addr, to, nil)
	if errors.Is(err, ErrInvalid) || errors.Is(err, ErrLoop) || errors.Is(err, ErrNotFound) {
		a.result.skip("alias %s: %w", addr, err)
		return nil
	}
	if err != nil {
		return err
	}
	if la == nil {
		a.result.Added++
	} else {
		a.result.Changed++
	}
	return a.mark(ctx, addr)
}

// catchAlls gives every domain of the directory the account that the directory has for the mail
// of addresses that do not exist, or none.
func (a *applier) catchAlls(ctx context.Context) error {
	if !a.has.Aliases {
		return nil
	}
	for _, name := range a.want.domainList() {
		d := a.have.domains[name]
		if d == nil || !d.fromDirectory {
			continue
		}
		owner := uint64(0)
		if to := a.want.catchAlls[name]; len(to) == 1 {
			owner = a.accountOf(to[0])
		}
		if to := a.want.catchAlls[name]; len(to) > 0 && owner == 0 {
			a.result.skip("catch-all of %s: it can only go to one account here, not to %v", name, to)
		}
		if owner == d.catchAll {
			continue
		}
		if err := a.store.SetCatchAll(ctx, name, owner); errors.Is(err, ErrNotFound) {
			continue // the account was removed meanwhile
		} else if err != nil {
			return err
		}
		a.result.Changed++
	}
	return nil
}

// aliasDomains makes the domains of the directory an alias of the domain that the directory has
// for them, or of none. First those that are no alias any more: one can be the domain of another.
func (a *applier) aliasDomains(ctx context.Context) error {
	if !a.has.Aliases {
		return nil
	}
	for _, first := range []bool{true, false} {
		for _, name := range a.want.domainList() {
			d := a.have.domains[name]
			if d == nil || !d.fromDirectory {
				continue
			}
			to := a.want.aliasDomains[name]
			if to == d.aliasOf || first != (to == "") {
				continue
			}
			err := a.store.SetAliasDomain(ctx, name, to)
			if errors.Is(err, ErrNotFound) || errors.Is(err, ErrAliasDomain) {
				a.result.skip("alias domain %s: %v", name, err)
				continue
			}
			if err != nil {
				return err
			}
			d.aliasOf = to
			a.result.Changed++
		}
	}
	return nil
}

// remove takes away what came from the directory and is no longer there. An account only stops
// working at first; its mail goes after goneFor.
func (a *applier) remove(ctx context.Context) error {
	s := a.store
	for _, addr := range slices.SortedFunc(maps.Keys(a.have.addresses), compare) {
		la := a.have.addresses[addr]
		if !la.fromDirectory || la.primary {
			continue
		}
		if _, ok := a.want.aliases[addr]; ok {
			continue
		}
		var err error
		if la.account != 0 {
			err = s.RemoveAddress(ctx, la.account, addr)
			if err == nil && la.forwarded {
				err = s.RemoveForwards(ctx, addr)
			}
		} else if _, account := a.want.accounts[addr]; !account {
			err = s.RemoveForwards(ctx, addr)
		}
		if errors.Is(err, ErrNotFound) {
			continue // removed meanwhile, with its account
		}
		if err != nil {
			return err
		}
		a.result.Removed++
	}
	now := s.now()
	for _, addr := range slices.SortedFunc(maps.Keys(a.have.accounts), compare) {
		la := a.have.accounts[addr]
		if _, ok := a.want.accounts[addr]; ok || !la.fromDirectory {
			continue
		}
		switch {
		case !la.gone.Valid:
			err := s.transaction(ctx, func(tx *sql.Tx) error {
				if _, err := tx.ExecContext(ctx, "UPDATE accounts SET directory_gone_at = ? WHERE id = ?", now, la.id); err != nil {
					return err
				}
				_, err := tx.ExecContext(ctx, "DELETE FROM push_subscriptions WHERE account_id = ?", la.id)
				return err
			})
			if err != nil {
				return err
			}
			s.hub.Changed(la.id)
			a.result.Gone++
		case now.Sub(la.gone.Time) >= goneFor:
			if err := s.RemoveAccount(ctx, la.id); err != nil && !errors.Is(err, ErrNotFound) {
				return err
			}
			a.result.Removed++
		}
	}
	for _, name := range slices.Sorted(maps.Keys(a.have.domains)) {
		if d := a.have.domains[name]; !d.fromDirectory || a.want.domains[name] {
			continue
		}
		if err := s.RemoveDomain(ctx, name); errors.Is(err, ErrInUse) || errors.Is(err, ErrNotFound) {
			continue // until its accounts are gone
		} else if err != nil {
			return err
		}
		a.result.Removed++
	}
	return nil
}
