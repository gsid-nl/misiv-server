// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

package store

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/gsid-nl/misiv-server/internal/address"
)

// ErrInUse: there are still addresses in the domain.
var ErrInUse = errors.New("still in use")

// Domain is a domain of this server, and what is in it.
type Domain struct {
	Name      string
	CreatedAt time.Time
	// Accounts are those that have their first address in it.
	Accounts int
	// Addresses are all of them: also aliases, and those that only forward.
	Addresses int
	// Used is what the messages of the accounts take, in bytes.
	Used int64
	// CatchAll is the first address of the account that gets the mail for addresses that do not
	// exist, or empty when that is refused.
	CatchAll string
	// FromDirectory: it comes from the directory (MISIV_DIRECTORY_URL), which says what it has.
	FromDirectory bool
	// AliasOf is the domain it is an alias of, or empty: x@ this domain is x@ that one, unless
	// this one has x itself.
	AliasOf string
}

// Domains gives at most limit domains that come after a name, in the order of their names.
func (s *Store) Domains(ctx context.Context, after string, limit int) ([]Domain, error) {
	return s.domains(ctx, "name > ? ORDER BY name LIMIT ?", after, limit)
}

// Domain gives one domain, or ErrNotFound.
func (s *Store) Domain(ctx context.Context, name string) (Domain, error) {
	list, err := s.domains(ctx, "name = ?", name)
	if err == nil && len(list) == 0 {
		err = fmt.Errorf("domain %s: %w", name, ErrNotFound)
	}
	if err != nil {
		return Domain{}, err
	}
	return list[0], nil
}

// HasDomain tells whether mail for a domain comes here, or for one below it.
func (s *Store) HasDomain(ctx context.Context, name string) (has bool, err error) {
	err = s.db.QueryRowContext(ctx, "SELECT EXISTS (SELECT 1 FROM domains WHERE name = ? OR name LIKE ?)", name, "%."+name).Scan(&has)
	return has, err
}

func (s *Store) domains(ctx context.Context, where string, args ...any) ([]Domain, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT d.name, d.created_at, COALESCE(SUM(a.is_primary), 0), COUNT(a.local_part), COALESCE(SUM(CASE WHEN a.is_primary = 1 THEN c.used_bytes ELSE 0 END), 0),
			COALESCE((SELECT CONCAT(p.local_part, '@', n.name) FROM addresses p JOIN domains n ON n.id = p.domain_id WHERE p.account_id = d.catch_all_account_id AND p.is_primary = 1 LIMIT 1), ''),
			d.from_directory, COALESCE((SELECT t.name FROM domains t WHERE t.id = d.alias_of_domain_id), '')
		FROM (SELECT id, name, created_at, catch_all_account_id, from_directory, alias_of_domain_id FROM domains WHERE `+where+`) d
		LEFT JOIN addresses a ON a.domain_id = d.id LEFT JOIN accounts c ON c.id = a.account_id
		GROUP BY d.id, d.name, d.created_at, d.catch_all_account_id, d.from_directory, d.alias_of_domain_id ORDER BY d.name`, args...)
	if err != nil {
		return nil, err
	}
	var list []Domain
	err = scanAll(rows, func() error {
		var d Domain
		err := rows.Scan(&d.Name, &d.CreatedAt, &d.Accounts, &d.Addresses, &d.Used, &d.CatchAll, &d.FromDirectory, &d.AliasOf)
		list = append(list, d)
		return err
	})
	return list, err
}

// SetCatchAll says which account gets the mail for addresses that a domain does not have. 0 is
// none, so such mail is refused.
func (s *Store) SetCatchAll(ctx context.Context, domain string, account uint64) error {
	return s.transaction(ctx, func(tx *sql.Tx) error {
		if account != 0 {
			// The lock is for when it is being removed.
			if err := lockAccount(ctx, tx, account); err != nil {
				return err
			}
		}
		id, err := domainID(ctx, tx, domain)
		if err != nil {
			return err
		}
		_, err = tx.ExecContext(ctx, "UPDATE domains SET catch_all_account_id = ? WHERE id = ?", sql.NullInt64{Int64: int64(account), Valid: account != 0}, id)
		return err
	})
}

// ErrAliasDomain: a domain cannot be an alias of that one. Of itself, of one that is an alias, or
// while other domains are an alias of it: an alias goes to a domain with addresses.
var ErrAliasDomain = errors.New("cannot be an alias of it")

// SetAliasDomain makes a domain an alias of another one, or of none when to is empty. It returns
// ErrNotFound when one of them is not a domain here, and ErrAliasDomain when that cannot be.
func (s *Store) SetAliasDomain(ctx context.Context, name, to string) error {
	return s.transaction(ctx, func(tx *sql.Tx) error {
		// In the order of their names, so that two of these at once wait for each other.
		names := []string{name}
		if to != "" {
			names = append(names, to)
		}
		slices.Sort(names)
		rows, err := tx.QueryContext(ctx, "SELECT id, name, COALESCE(alias_of_domain_id, 0) FROM domains WHERE name IN ("+marks(len(names), "?")+") ORDER BY name FOR UPDATE", values(names)...)
		if err != nil {
			return err
		}
		ids, aliasOf := map[string]uint64{}, map[string]uint64{}
		if err := scanAll(rows, func() error {
			var id, of uint64
			var n string
			err := rows.Scan(&id, &n, &of)
			ids[n], aliasOf[n] = id, of
			return err
		}); err != nil {
			return err
		}
		for _, n := range names {
			if ids[n] == 0 {
				return fmt.Errorf("domain %s: %w", n, ErrNotFound)
			}
		}
		target := sql.NullInt64{}
		if to != "" {
			if to == name || aliasOf[to] != 0 {
				return fmt.Errorf("domain %s: %w: %s is an alias itself", name, ErrAliasDomain, to)
			}
			var aliases int
			if err := tx.QueryRowContext(ctx, "SELECT COUNT(*) FROM domains WHERE alias_of_domain_id = ?", ids[name]).Scan(&aliases); err != nil {
				return err
			}
			if aliases > 0 {
				return fmt.Errorf("domain %s: %w: %d domains are an alias of %s", name, ErrAliasDomain, aliases, name)
			}
			target = sql.NullInt64{Int64: int64(ids[to]), Valid: true}
		}
		_, err = tx.ExecContext(ctx, "UPDATE domains SET alias_of_domain_id = ? WHERE id = ?", target, ids[name])
		return err
	})
}

// aliasOf gives the domain that a domain is an alias of, or empty.
func (s *Store) aliasOf(ctx context.Context, domain string) (string, error) {
	var to string
	err := s.db.QueryRowContext(ctx, "SELECT t.name FROM domains d JOIN domains t ON t.id = d.alias_of_domain_id WHERE d.name = ?", domain).Scan(&to)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	return to, err
}

// RemoveDomain removes a domain that has no addresses any more, with its DKIM keys. It returns
// ErrInUse when it has, or when other domains are an alias of it.
func (s *Store) RemoveDomain(ctx context.Context, name string) error {
	return s.transaction(ctx, func(tx *sql.Tx) error {
		// The lock keeps new addresses out.
		var id uint64
		if err := tx.QueryRowContext(ctx, "SELECT id FROM domains WHERE name = ? FOR UPDATE", name).Scan(&id); err != nil {
			return fmt.Errorf("domain %s: %w", name, notFound(err))
		}
		var addresses int
		if err := tx.QueryRowContext(ctx, "SELECT COUNT(*) FROM addresses WHERE domain_id = ?", id).Scan(&addresses); err != nil {
			return err
		}
		if addresses > 0 {
			return fmt.Errorf("domain %s: %w by %d of its addresses", name, ErrInUse, addresses)
		}
		var aliases int
		if err := tx.QueryRowContext(ctx, "SELECT COUNT(*) FROM domains WHERE alias_of_domain_id = ?", id).Scan(&aliases); err != nil {
			return err
		}
		if aliases > 0 {
			return fmt.Errorf("domain %s: %w by %d domains that are an alias of it", name, ErrInUse, aliases)
		}
		_, err := tx.ExecContext(ctx, "DELETE FROM domains WHERE id = ?", id)
		return err
	})
}

// Account is somebody with a mailbox here.
type Account struct {
	ID uint64
	// Address is the one the account was made with, Aliases are the others.
	Address address.Address
	Aliases []address.Address
	Name    string
	// Used and Quota are in bytes; a Quota of 0 is no limit.
	Used, Quota int64
	// HasPassword: without one nobody can log in.
	HasPassword bool
	// Suspended: nobody can log in for now, while mail still comes in.
	Suspended bool
	// NoReceiving: mail for the account is refused. NoSending: it cannot send mail, also not by
	// JMAP. NoReading: nobody can get at its mail, by IMAP, JMAP or ManageSieve. Each is for now,
	// while the account can do the rest.
	NoReceiving, NoSending, NoReading bool
	CreatedAt                         time.Time
	// FromDirectory: it comes from the directory (MISIV_DIRECTORY_URL). GoneSince is when the
	// directory no longer had it, or zero: nobody can log in and no mail comes in, and 30 days later
	// it is removed.
	FromDirectory bool
	GoneSince     time.Time
	// SendsAs are the domains it can send every address of, besides its own addresses; AnyDomain
	// is all of them.
	SendsAs []string
	// RecipientsPerHour is how many it can send to in an hour, 0 for no limit; nil is what the
	// server says (MISIV_RECIPIENTS_PER_HOUR).
	RecipientsPerHour *int
}

// Accounts gives at most limit accounts with an ID above after, in that order: those that have
// their first address in a domain, or all when that is empty.
func (s *Store) Accounts(ctx context.Context, domain string, after uint64, limit int) ([]Account, error) {
	if domain == "" {
		return s.accounts(ctx, "c.id > ? ORDER BY c.id LIMIT ?", after, limit)
	}
	return s.accounts(ctx, "d.name = ? AND c.id > ? ORDER BY c.id LIMIT ?", domain, after, limit)
}

// Account gives the account that has an address, or ErrNotFound.
func (s *Store) Account(ctx context.Context, a address.Address) (Account, error) {
	id, err := s.FindAccount(ctx, a)
	var list []Account
	if err == nil {
		list, err = s.accounts(ctx, "c.id = ?", id)
	}
	if err == nil && len(list) == 0 {
		err = ErrNotFound // it was removed just now
	}
	if err != nil {
		return Account{}, fmt.Errorf("account %s: %w", a, err)
	}
	return list[0], nil
}

func (s *Store) accounts(ctx context.Context, where string, args ...any) ([]Account, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT c.id, a.local_part, d.name, c.name, c.used_bytes, COALESCE(c.quota_bytes, 0), c.password_hash IS NOT NULL, c.is_suspended,
			c.no_receiving, c.no_sending, c.no_reading, c.created_at, c.from_directory, c.directory_gone_at, c.recipients_per_hour
		FROM accounts c JOIN addresses a ON a.account_id = c.id AND a.is_primary = 1 JOIN domains d ON d.id = a.domain_id WHERE `+where, args...)
	if err != nil {
		return nil, err
	}
	var list []Account
	index := map[uint64]int{}
	var ids []uint64
	if err := scanAll(rows, func() error {
		var a Account
		var gone sql.NullTime
		var limit sql.NullInt64
		err := rows.Scan(&a.ID, &a.Address.Local, &a.Address.Domain, &a.Name, &a.Used, &a.Quota, &a.HasPassword, &a.Suspended, &a.NoReceiving, &a.NoSending, &a.NoReading, &a.CreatedAt,
			&a.FromDirectory, &gone, &limit)
		a.GoneSince = gone.Time
		if limit.Valid {
			a.RecipientsPerHour = new(int(limit.Int64))
		}
		index[a.ID] = len(list)
		list, ids = append(list, a), append(ids, a.ID)
		return err
	}); err != nil {
		return nil, err
	}
	for part := range slices.Chunk(ids, chunk) {
		rows, err := s.db.QueryContext(ctx, `SELECT a.account_id, a.local_part, d.name FROM addresses a JOIN domains d ON d.id = a.domain_id
			WHERE a.is_primary = 0 AND a.account_id IN (`+marks(len(part), "?")+") ORDER BY d.name, a.local_part", values(part)...)
		if err != nil {
			return nil, err
		}
		if err := scanAll(rows, func() error {
			var id uint64
			var alias address.Address
			err := rows.Scan(&id, &alias.Local, &alias.Domain)
			account := &list[index[id]]
			account.Aliases = append(account.Aliases, alias)
			return err
		}); err != nil {
			return nil, err
		}
		rows, err = s.db.QueryContext(ctx, "SELECT account_id, domain FROM send_as WHERE account_id IN ("+marks(len(part), "?")+") ORDER BY domain", values(part)...)
		if err != nil {
			return nil, err
		}
		if err := scanAll(rows, func() error {
			var id uint64
			var domain string
			err := rows.Scan(&id, &domain)
			account := &list[index[id]]
			account.SendsAs = append(account.SendsAs, domain)
			return err
		}); err != nil {
			return nil, err
		}
	}
	return list, nil
}

// AccountUpdate is a change of an account. What is nil stays as it is.
type AccountUpdate struct {
	Name *string
	// PasswordHash comes from password.Hash; empty is an account without a password.
	PasswordHash *string
	// Quota is in bytes; 0 is no limit.
	Quota                             *int64
	Suspended                         *bool
	NoReceiving, NoSending, NoReading *bool
	// SendsAs takes the place of the domains it can send as: AnyDomain, or domains as
	// address.Domain gives them.
	SendsAs *[]string
	// RecipientsPerHour is how many it can send to in an hour, 0 for no limit, or DefaultLimit
	// for what the server says.
	RecipientsPerHour *int
}

// DefaultLimit is the RecipientsPerHour of an account that has what the server says.
const DefaultLimit = -1

// UpdateAccount changes an account. Who is logged in with the old password, or to an account
// that is suspended now, is out within minutes.
func (s *Store) UpdateAccount(ctx context.Context, account uint64, u AccountUpdate) error {
	var set []string
	var args []any
	add := func(column string, value any) {
		set, args = append(set, column+" = ?"), append(args, value)
	}
	if u.Name != nil {
		add("name", *u.Name)
	}
	if u.PasswordHash != nil {
		add("password_hash", optional(*u.PasswordHash))
	}
	if u.Quota != nil {
		add("quota_bytes", sql.NullInt64{Int64: *u.Quota, Valid: *u.Quota != 0})
	}
	if u.Suspended != nil {
		add("is_suspended", *u.Suspended)
	}
	for column, value := range map[string]*bool{"no_receiving": u.NoReceiving, "no_sending": u.NoSending, "no_reading": u.NoReading} {
		if value != nil {
			add(column, *value)
		}
	}
	if n := u.RecipientsPerHour; n != nil {
		if *n < DefaultLimit || *n > maxLimit {
			return fmt.Errorf("%d recipients per hour: %w", *n, ErrInvalid)
		}
		add("recipients_per_hour", sql.NullInt64{Int64: int64(*n), Valid: *n != DefaultLimit})
	}
	var domains []string
	if u.SendsAs != nil {
		for _, d := range *u.SendsAs {
			if name, err := address.Domain(d); d != AnyDomain && (err != nil || name != d) {
				return fmt.Errorf("domain %q: %w", d, ErrInvalid)
			}
		}
		domains = slices.Compact(slices.Sorted(slices.Values(*u.SendsAs)))
	}
	return s.transaction(ctx, func(tx *sql.Tx) error {
		if err := lockAccount(ctx, tx, account); err != nil {
			return err
		}
		if u.SendsAs != nil {
			if err := setSendsAs(ctx, tx, account, domains); err != nil {
				return err
			}
		}
		if len(set) == 0 {
			return nil
		}
		if _, err := tx.ExecContext(ctx, "UPDATE accounts SET "+strings.Join(set, ", ")+" WHERE id = ?", append(args, account)...); err != nil {
			return err
		}
		// The devices that hear about changes do so with the login that ends here.
		if u.PasswordHash == nil && (u.Suspended == nil || !*u.Suspended) && (u.NoReading == nil || !*u.NoReading) {
			return nil
		}
		_, err := tx.ExecContext(ctx, "DELETE FROM push_subscriptions WHERE account_id = ?", account)
		return err
	})
}

// UpgradePassword gives an account a new hash of the same password, when it still has the old
// one, and tells whether it did. Unlike a new password, devices that hear about changes go on.
func (s *Store) UpgradePassword(ctx context.Context, account uint64, old, hash string) (bool, error) {
	result, err := s.exec(ctx, "UPDATE accounts SET password_hash = ? WHERE id = ? AND password_hash = ?", hash, account, old)
	if err != nil {
		return false, err
	}
	n, err := result.RowsAffected()
	return n == 1, err
}

// lockAccount locks the row of an account, or returns ErrNotFound when that was removed.
func lockAccount(ctx context.Context, tx *sql.Tx, account uint64) error {
	var id uint64
	return notFound(tx.QueryRowContext(ctx, "SELECT id FROM accounts WHERE id = ? AND removed_at IS NULL FOR UPDATE", account).Scan(&id))
}

// RemoveAddress takes an alias from an account, which can no longer send as that. When the
// address forwards its mail it goes on with that, and then it only forwards.
func (s *Store) RemoveAddress(ctx context.Context, account uint64, a address.Address) error {
	return s.change(ctx, account, func(tx *sql.Tx, modseq uint64) error {
		domain, err := domainID(ctx, tx, a.Domain)
		if err != nil {
			return err
		}
		var primary, forwards bool
		if err := tx.QueryRowContext(ctx, "SELECT is_primary, has_forwards FROM addresses WHERE domain_id = ? AND local_part = ? AND account_id = ? FOR UPDATE",
			domain, a.Local, account).Scan(&primary, &forwards); err != nil {
			return fmt.Errorf("address %s: %w", a, notFound(err))
		}
		if primary {
			return fmt.Errorf("%s is the first address of the account, not an alias: %w", a, ErrInvalid)
		}
		change := "DELETE FROM addresses"
		if forwards {
			change = "UPDATE addresses SET account_id = NULL, keep_mail = 1"
			// Otherwise it goes with the address.
			if _, err := tx.ExecContext(ctx, "DELETE FROM openpgp_keys WHERE domain_id = ? AND local_part = ?", domain, a.Local); err != nil {
				return err
			}
		}
		if _, err := tx.ExecContext(ctx, change+" WHERE domain_id = ? AND local_part = ?", domain, a.Local); err != nil {
			return err
		}
		return removeIdentities(ctx, tx, account, modseq, a)
	})
}

// removeIdentities removes what an account has to send as an address.
func removeIdentities(ctx context.Context, tx *sql.Tx, account, modseq uint64, a address.Address) error {
	rows, err := tx.QueryContext(ctx, "SELECT id, email FROM identities WHERE account_id = ?", account)
	if err != nil {
		return err
	}
	var ids []uint64
	if err := scanAll(rows, func() error {
		var id uint64
		var email string
		err := rows.Scan(&id, &email)
		if of, parseErr := address.Parse(email); parseErr == nil && of == a {
			ids = append(ids, id)
		}
		return err
	}); err != nil {
		return err
	}
	for _, id := range ids {
		if err := destroyOne(ctx, tx, "DELETE FROM identities WHERE id = ? AND account_id = ?", account, id, modseq, KindIdentity); err != nil {
			return err
		}
	}
	return nil
}

// RemoveAccount removes an account with all its addresses and mail. From then on nobody can log
// in and no mail comes in; what it already sent still goes out. The messages can be many, so
// EmptyRemovedAccount does the rest of the work.
func (s *Store) RemoveAccount(ctx context.Context, account uint64) error {
	err := s.transaction(ctx, func(tx *sql.Tx) error {
		if err := lockAccount(ctx, tx, account); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, "UPDATE accounts SET removed_at = ? WHERE id = ?", s.now(), account); err != nil {
			return err
		}
		for _, query := range []string{
			"DELETE FROM addresses WHERE account_id = ?",
			"DELETE FROM push_subscriptions WHERE account_id = ?",
			"UPDATE domains SET catch_all_account_id = NULL WHERE catch_all_account_id = ?",
		} {
			if _, err := tx.ExecContext(ctx, query, account); err != nil {
				return err
			}
		}
		return nil
	})
	if err == nil {
		s.hub.Changed(account)
	}
	return err
}

// EmptyRemovedAccount removes a part of what is left of an account that was removed, and tells
// whether there was one. Several servers can run it at the same time.
func (s *Store) EmptyRemovedAccount(ctx context.Context) (worked bool, err error) {
	err = s.transaction(ctx, func(tx *sql.Tx) error {
		worked = false
		var account uint64
		// The lock keeps out a message that was on its way when the account was removed.
		err := tx.QueryRowContext(ctx, "SELECT id FROM accounts WHERE removed_at IS NOT NULL ORDER BY removed_at LIMIT 1 FOR UPDATE").Scan(&account)
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		worked = true
		if more, err := s.emptyAccount(ctx, tx, account); err != nil || more {
			return err
		}
		// Its maildir goes from the disk after this, with MISIV_MAIL_STORE maildir.
		if _, err := tx.ExecContext(ctx, "INSERT INTO maildir_removals (path, removed_at) SELECT path, ? FROM maildirs WHERE account_id = ? AND path <> ''",
			s.now(), account); err != nil {
			return err
		}
		_, err = tx.ExecContext(ctx, "DELETE FROM accounts WHERE id = ?", account)
		return err
	})
	return worked && err == nil, err
}

// emptyAccount removes some of the rows of an account, and tells whether there can be more.
func (s *Store) emptyAccount(ctx context.Context, tx *sql.Tx, account uint64) (more bool, err error) {
	for _, from := range []struct{ list, remove string }{
		{"SELECT id, blob_hash FROM messages WHERE account_id = ? LIMIT ?", "DELETE FROM messages WHERE id IN (%s)"},
		{"SELECT DISTINCT message_id, blob_hash FROM deleted_messages WHERE account_id = ? LIMIT ?", "DELETE FROM deleted_messages WHERE message_id IN (%s)"},
	} {
		rows, err := tx.QueryContext(ctx, from.list, account, chunk)
		if err != nil {
			return false, err
		}
		var ids, hashes []any
		if err := scanAll(rows, func() error {
			var id uint64
			var hash []byte
			err := rows.Scan(&id, &hash)
			ids, hashes = append(ids, id), append(hashes, hash)
			return err
		}); err != nil {
			return false, err
		}
		if len(ids) == 0 {
			continue
		}
		in := marks(len(ids), "?")
		for _, query := range []string{"DELETE FROM mailbox_messages WHERE message_id IN (%s)", from.remove} {
			if _, err := tx.ExecContext(ctx, fmt.Sprintf(query, in), ids...); err != nil {
				return false, err
			}
		}
		return true, s.checkLater(ctx, tx, hashes)
	}
	// Before written_to, which gets what is removed from here.
	if _, err := tx.ExecContext(ctx, "UPDATE outgoing SET account_id = NULL WHERE account_id = ?", account); err != nil {
		return false, err
	}
	// These can have many rows for each message.
	const most = 10_000
	for _, table := range []string{"word_segments", "spam_lessons", "spam_learned", "spam_words", "spam_shares", "written_to", "thread_refs", "destroyed"} {
		result, err := tx.ExecContext(ctx, s.dialect.DeleteSome(table, "account_id = ?", "?"), account, most)
		if err != nil {
			return false, err
		}
		if n, err := result.RowsAffected(); err != nil || n == most {
			return true, err
		}
	}
	for _, query := range []string{
		"DELETE FROM submissions WHERE account_id = ?",
		"DELETE FROM mailboxes WHERE account_id = ?",
	} {
		if _, err := tx.ExecContext(ctx, query, account); err != nil {
			return false, err
		}
	}
	return false, nil
}

// SetForwards makes an address forward its mail to a list of others, and to nothing else. The
// address can be one of an account, or a new one in a domain of this server. keep says whether
// the account gets a copy; nil is yes.
func (s *Store) SetForwards(ctx context.Context, a address.Address, to []address.Address, keep *bool) error {
	return s.transaction(ctx, func(tx *sql.Tx) error {
		domain, err := domainID(ctx, tx, a.Domain)
		if err != nil {
			return err
		}
		var list []address.Address
		for _, one := range to {
			if one, err = stored(ctx, tx, one); err != nil {
				return err
			}
			if one == a {
				return fmt.Errorf("%s: %w", a, ErrLoop)
			}
			if !slices.Contains(list, one) {
				list = append(list, one)
			}
		}
		if len(list) == 0 || len(list) > maxForwards {
			return fmt.Errorf("%s forwards to %d addresses, and it has to be 1 to %d: %w", a, len(list), maxForwards, ErrInvalid)
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO addresses (domain_id, local_part, account_id, has_forwards, created_at) VALUES (?, ?, NULL, 1, ?)`+
			s.dialect.OnDuplicate("domain_id, local_part", "has_forwards = 1"), domain, a.Local, s.now()); err != nil {
			return err
		}
		var account sql.NullInt64
		if err := tx.QueryRowContext(ctx, "SELECT account_id FROM addresses WHERE domain_id = ? AND local_part = ?", domain, a.Local).Scan(&account); err != nil {
			return err
		}
		if !account.Valid && keep != nil && *keep {
			return fmt.Errorf("%s only forwards, it has no mailbox to keep a copy in: %w", a, ErrInvalid)
		}
		if _, err := tx.ExecContext(ctx, "UPDATE addresses SET keep_mail = ? WHERE domain_id = ? AND local_part = ?",
			!account.Valid || keep == nil || *keep, domain, a.Local); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, "DELETE FROM forwards WHERE domain_id = ? AND local_part = ?", domain, a.Local); err != nil {
			return err
		}
		var args []any
		for _, one := range list {
			args = append(args, domain, a.Local, one.String(), one.Domain, s.now())
		}
		_, err = tx.ExecContext(ctx, "INSERT INTO forwards (domain_id, local_part, destination, destination_domain, created_at) VALUES "+
			marks(len(list), "(?, ?, ?, ?, ?)"), args...)
		return err
	})
}

// RemoveForwards makes an address forward nothing any more. One of an account keeps its mail
// from then on, and one that only forwards is gone.
func (s *Store) RemoveForwards(ctx context.Context, a address.Address) error {
	return s.transaction(ctx, func(tx *sql.Tx) error {
		domain, err := domainID(ctx, tx, a.Domain)
		if err != nil {
			return err
		}
		var account sql.NullInt64
		if err := tx.QueryRowContext(ctx, "SELECT account_id FROM addresses WHERE domain_id = ? AND local_part = ? AND has_forwards = 1 FOR UPDATE",
			domain, a.Local).Scan(&account); err != nil {
			return fmt.Errorf("forwards of %s: %w", a, notFound(err))
		}
		if _, err := tx.ExecContext(ctx, "DELETE FROM forwards WHERE domain_id = ? AND local_part = ?", domain, a.Local); err != nil {
			return err
		}
		change := "UPDATE addresses SET keep_mail = 1, has_forwards = 0"
		if !account.Valid {
			change = "DELETE FROM addresses"
		}
		_, err = tx.ExecContext(ctx, change+" WHERE domain_id = ? AND local_part = ?", domain, a.Local)
		return err
	})
}

// APIKey is a key of the administration API.
type APIKey struct {
	Name      string
	CreatedAt time.Time
	// LastUsedAt is right to about an hour, and zero for one that was never used.
	LastUsedAt time.Time
}

// apiKeyPrefix makes a key recognisable, for those who look for secrets in places where they
// should not be.
const apiKeyPrefix = "misiv_"

// AddAPIKey makes a key and gives it. It cannot be read again.
func (s *Store) AddAPIKey(ctx context.Context, name string) (string, error) {
	if name == "" || len(name) > 64 || strings.ContainsFunc(name, func(r rune) bool { return r < ' ' }) {
		return "", fmt.Errorf("the name of a key has 1 to 64 bytes: %w", ErrInvalid)
	}
	key := apiKeyPrefix + strings.ToLower(rand.Text()+rand.Text())
	hash := sha256.Sum256([]byte(key))
	return key, s.transaction(ctx, func(tx *sql.Tx) error {
		if _, err := s.insert(ctx, tx, "INSERT INTO api_keys (name, hash, created_at) VALUES (?, ?, ?)", name, hash[:], s.now()); err != nil {
			return fmt.Errorf("key %s: %w", name, err)
		}
		return nil
	})
}

// CheckAPIKey gives the name of a key, or ErrNotFound for what is not one.
func (s *Store) CheckAPIKey(ctx context.Context, key string) (string, error) {
	hash := sha256.Sum256([]byte(key))
	var name string
	var used sql.NullTime
	if err := s.db.QueryRowContext(ctx, "SELECT name, last_used_at FROM api_keys WHERE hash = ?", hash[:]).Scan(&name, &used); err != nil {
		return "", notFound(err)
	}
	if now := s.now(); !used.Valid || now.Sub(used.Time) > time.Hour {
		if _, err := s.exec(ctx, "UPDATE api_keys SET last_used_at = ? WHERE hash = ?", now, hash[:]); err != nil {
			return "", err
		}
	}
	return name, nil
}

// APIKeys gives all keys, in the order of their names.
func (s *Store) APIKeys(ctx context.Context) ([]APIKey, error) {
	rows, err := s.db.QueryContext(ctx, "SELECT name, created_at, last_used_at FROM api_keys ORDER BY name")
	if err != nil {
		return nil, err
	}
	var list []APIKey
	err = scanAll(rows, func() error {
		var k APIKey
		var used sql.NullTime
		err := rows.Scan(&k.Name, &k.CreatedAt, &used)
		k.LastUsedAt = used.Time
		list = append(list, k)
		return err
	})
	return list, err
}

// RemoveAPIKey removes a key, which is useless at once.
func (s *Store) RemoveAPIKey(ctx context.Context, name string) error {
	if err := one(s.exec(ctx, "DELETE FROM api_keys WHERE name = ?", name)); err != nil {
		return fmt.Errorf("key %s: %w", name, err)
	}
	return nil
}
