// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

package store

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/gsid-nl/misiv-server/internal/blob"
	"github.com/gsid-nl/misiv-server/internal/db"
)

// SieveScript is a Sieve script of an account (RFC 5228).
type SieveScript struct {
	ID   uint64
	Name string
	// Hash is the SHA-256 of the content, which is its blob ID.
	Hash   blob.ID
	Active bool
	// Content is only there when it is asked for.
	Content []byte
}

const (
	// MaxSieveScripts is how many scripts an account can have, and MaxSieveName how many
	// characters the name of one has at most.
	MaxSieveScripts = 100
	MaxSieveName    = 512
)

var (
	// ErrActive: a script that is active cannot be removed.
	ErrActive = errors.New("the script is active")
	// ErrTooManyScripts: the account has MaxSieveScripts already. It is an ErrInvalid as well.
	ErrTooManyScripts = fmt.Errorf("an account has at most %d scripts: %w", MaxSieveScripts, ErrInvalid)
)

const sieveColumns = "id, name, hash, is_active"

func (sc *SieveScript) scan(row interface{ Scan(...any) error }, more ...any) error {
	var hash []byte
	err := row.Scan(append([]any{&sc.ID, &sc.Name, &hash, &sc.Active}, more...)...)
	copy(sc.Hash[:], hash)
	return err
}

// SieveScripts gives the scripts of an account, without their content, oldest first.
func (s *Store) SieveScripts(ctx context.Context, account uint64) ([]SieveScript, error) {
	rows, err := s.db.QueryContext(ctx, "SELECT "+sieveColumns+" FROM sieve_scripts WHERE account_id = ? ORDER BY id", account)
	if err != nil {
		return nil, err
	}
	var list []SieveScript
	return list, scanAll(rows, func() error {
		var sc SieveScript
		err := sc.scan(rows)
		list = append(list, sc)
		return err
	})
}

// SieveScript gives a script of an account with its content, or ErrNotFound.
func (s *Store) SieveScript(ctx context.Context, account, id uint64) (SieveScript, error) {
	var sc SieveScript
	err := sc.scan(s.db.QueryRowContext(ctx, "SELECT "+sieveColumns+", content FROM sieve_scripts WHERE id = ? AND account_id = ?", id, account), &sc.Content)
	return sc, notFound(err)
}

// SieveScriptNamed gives a script of an account by its name, with its content, or ErrNotFound.
func (s *Store) SieveScriptNamed(ctx context.Context, account uint64, name string) (SieveScript, error) {
	var sc SieveScript
	err := sc.scan(s.db.QueryRowContext(ctx, "SELECT "+sieveColumns+", content FROM sieve_scripts WHERE account_id = ? AND name = ?", account, name), &sc.Content)
	return sc, notFound(err)
}

// ActiveSieveScript gives the active script of an account with its content, or ErrNotFound.
func (s *Store) ActiveSieveScript(ctx context.Context, account uint64) (SieveScript, error) {
	var sc SieveScript
	err := sc.scan(s.db.QueryRowContext(ctx, "SELECT "+sieveColumns+", content FROM sieve_scripts WHERE account_id = ? AND is_active = 1", account), &sc.Content)
	return sc, notFound(err)
}

func checkSieveName(name string) error {
	if name == "" || len([]rune(name)) > MaxSieveName {
		return fmt.Errorf("a script needs a name of at most %d characters: %w", MaxSieveName, ErrInvalid)
	}
	return nil
}

// AddSieveScript adds a script that is not active. It returns ErrExists when the name is
// taken, and ErrInvalid when the account has too many scripts.
func (s *Store) AddSieveScript(ctx context.Context, account uint64, name string, content []byte) (id uint64, err error) {
	if err := checkSieveName(name); err != nil {
		return 0, err
	}
	hash := sha256.Sum256(content)
	err = s.change(ctx, account, func(tx *sql.Tx, modseq uint64) error {
		var count int
		if err := tx.QueryRowContext(ctx, "SELECT COUNT(*) FROM sieve_scripts WHERE account_id = ?", account).Scan(&count); err != nil {
			return err
		}
		if count >= MaxSieveScripts {
			return ErrTooManyScripts
		}
		id, err = s.insert(ctx, tx, "INSERT INTO sieve_scripts (account_id, name, hash, content, created_modseq, modseq) VALUES (?, ?, ?, ?, ?, ?)",
			account, name, hash[:], content, modseq, modseq)
		return err
	})
	return id, err
}

// UpdateSieveScript renames a script when name is not empty, and changes its content when
// content is not nil.
func (s *Store) UpdateSieveScript(ctx context.Context, account, id uint64, name string, content []byte) error {
	columns, args := "modseq = ?", []any{}
	if name != "" {
		if err := checkSieveName(name); err != nil {
			return err
		}
		columns, args = columns+", name = ?", append(args, name)
	}
	if content != nil {
		hash := sha256.Sum256(content)
		columns, args = columns+", hash = ?, content = ?", append(args, hash[:], content)
	}
	return s.change(ctx, account, func(tx *sql.Tx, modseq uint64) error {
		err := one(tx.ExecContext(ctx, "UPDATE sieve_scripts SET "+columns+" WHERE id = ? AND account_id = ?", append(append([]any{modseq}, args...), id, account)...))
		if db.IsDuplicate(err) {
			return ErrExists
		}
		return err
	})
}

// DestroySieveScript removes a script. It returns ErrActive when it is the active one.
func (s *Store) DestroySieveScript(ctx context.Context, account, id uint64) error {
	return s.change(ctx, account, func(tx *sql.Tx, modseq uint64) error {
		var active bool
		err := tx.QueryRowContext(ctx, "SELECT is_active FROM sieve_scripts WHERE id = ? AND account_id = ? FOR UPDATE", id, account).Scan(&active)
		if err != nil {
			return notFound(err)
		}
		if active {
			return ErrActive
		}
		return destroyOne(ctx, tx, "DELETE FROM sieve_scripts WHERE id = ? AND account_id = ?", account, id, modseq, KindSieve)
	})
}

// ActivateSieveScript makes a script the active one, or none when id is 0.
func (s *Store) ActivateSieveScript(ctx context.Context, account, id uint64) error {
	return s.change(ctx, account, func(tx *sql.Tx, modseq uint64) error {
		if id != 0 {
			var active bool
			if err := tx.QueryRowContext(ctx, "SELECT is_active FROM sieve_scripts WHERE id = ? AND account_id = ? FOR UPDATE", id, account).Scan(&active); err != nil {
				return notFound(err)
			}
			if active {
				return errUnchanged
			}
		}
		result, err := tx.ExecContext(ctx, "UPDATE sieve_scripts SET is_active = CASE WHEN id = ? THEN 1 ELSE 0 END, modseq = ? WHERE account_id = ? AND (is_active = 1 OR id = ?)", id, modseq, account, id)
		if err != nil {
			return err
		}
		if n, err := result.RowsAffected(); err != nil || n == 0 {
			if err == nil {
				err = errUnchanged
			}
			return err
		}
		_, err = tx.ExecContext(ctx, "UPDATE accounts SET has_sieve = ? WHERE id = ?", id != 0, account)
		return err
	})
}

// Placement is where a message goes in an account, as its Sieve script decided.
type Placement struct {
	// Discard: it goes nowhere.
	Discard bool `json:",omitempty"`
	// Keep: it goes where it goes without a script, the inbox or Junk.
	Keep bool `json:",omitempty"`
	// Mailboxes are others it goes in. One that is not there any more is the inbox.
	Mailboxes []uint64 `json:",omitempty"`
	Flags     Flags    `json:",omitempty"`
	Keywords  []string `json:",omitempty"`
}

// SieveAction is something a script wants sent about a message: the worker does it. Action is
// for the worker alone.
type SieveAction struct {
	Account uint64
	Action  json.RawMessage
}

// SieveSeen is a key that a script remembers for an account, by its hash, until a time.
// Refresh: it starts again when it was there already.
type SieveSeen struct {
	Account uint64
	Hash    blob.ID
	Until   time.Time
	Refresh bool `json:",omitempty"`
}

// SieveSeenBefore tells whether a script of an account remembers a key.
func (s *Store) SieveSeenBefore(ctx context.Context, account uint64, hash blob.ID) (bool, error) {
	var one int
	err := s.db.QueryRowContext(ctx, "SELECT 1 FROM sieve_seen WHERE account_id = ? AND hash = ? AND expires_at > ?", account, hash[:], s.now().UTC()).Scan(&one)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	return err == nil, err
}

// FirstSieve remembers a key for an account until a time, and tells whether it was not there
// yet: a sender who had an answer while away does not get another one.
func (s *Store) FirstSieve(ctx context.Context, account uint64, hash blob.ID, until time.Time) (bool, error) {
	now := s.now().UTC()
	result, err := s.exec(ctx, "INSERT INTO sieve_seen (account_id, hash, expires_at) VALUES (?, ?, ?)"+
		s.dialect.OnDuplicateIf("account_id, hash", "sieve_seen", "expires_at", "sieve_seen.expires_at <= ?"), account, hash[:], until.UTC(), now)
	if err != nil {
		return false, err
	}
	n, err := result.RowsAffected()
	return n > 0, err
}

// ForgetSieve forgets a key, for an answer that could not be sent after FirstSieve.
func (s *Store) ForgetSieve(ctx context.Context, account uint64, hash blob.ID) error {
	_, err := s.exec(ctx, "DELETE FROM sieve_seen WHERE account_id = ? AND hash = ?", account, hash[:])
	return err
}

// RemoveOldSieveSeen removes the keys that are not remembered any more.
func (s *Store) RemoveOldSieveSeen(ctx context.Context) error {
	_, err := s.exec(ctx, "DELETE FROM sieve_seen WHERE expires_at <= ?", s.now().UTC())
	return err
}

// addSieved stores what the scripts want sent and remember, with a message.
func (s *Store) addSieved(ctx context.Context, tx *sql.Tx, to Route, hash blob.ID) error {
	now := s.now().UTC()
	for _, a := range to.Actions {
		if _, err := tx.ExecContext(ctx, "INSERT INTO sieve_actions (account_id, blob_hash, action, created_at) VALUES (?, ?, ?, ?)",
			a.Account, hash[:], string(a.Action), now); err != nil {
			return err
		}
	}
	for _, seen := range to.Seen {
		if _, err := tx.ExecContext(ctx, `INSERT INTO sieve_seen (account_id, hash, expires_at) VALUES (?, ?, ?)`+
			s.dialect.OnDuplicateIf("account_id, hash", "sieve_seen", "expires_at", "? = 1 OR sieve_seen.expires_at <= ?"),
			seen.Account, seen.Hash[:], seen.Until.UTC(), seen.Refresh, now); err != nil {
			return err
		}
	}
	return nil
}

// placeFor adds a message to an account where its script wants it. role is the mailbox for Keep.
func (s *Store) placeFor(ctx context.Context, tx *sql.Tx, account uint64, p Placement, m *incoming, receivedAt time.Time, role string) error {
	modseq, err := s.next(ctx, tx, "UPDATE accounts SET modseq = LAST_INSERT_ID(modseq + 1), used_bytes = used_bytes + ? WHERE id = ? AND removed_at IS NULL", m.ref.Size, account)
	if err != nil {
		return fmt.Errorf("account %d: %w", account, err)
	}
	rows, err := tx.QueryContext(ctx, "SELECT id, COALESCE(role, '') FROM mailboxes WHERE account_id = ? AND (role IN (?, 'inbox') OR id IN ("+marks(len(p.Mailboxes)+1, "?")+"))",
		append([]any{account, role, 0}, values(p.Mailboxes)...)...)
	if err != nil {
		return err
	}
	found := map[uint64]bool{}
	var inbox, wanted uint64
	if err := scanAll(rows, func() error {
		var id uint64
		var r string
		err := rows.Scan(&id, &r)
		found[id] = true
		if r == RoleInbox {
			inbox = id
		}
		if r == role {
			wanted = id
		}
		return err
	}); err != nil {
		return err
	}
	if inbox == 0 {
		return fmt.Errorf("account %d: mailbox %s: %w", account, RoleInbox, ErrNotFound)
	}
	if wanted == 0 {
		wanted = inbox
	}
	var mailboxes []uint64
	add := func(id uint64) {
		if !slices.Contains(mailboxes, id) {
			mailboxes = append(mailboxes, id)
		}
	}
	if p.Keep {
		add(wanted)
	}
	for _, id := range p.Mailboxes {
		if found[id] {
			add(id)
		} else {
			add(inbox)
		}
	}
	if len(mailboxes) == 0 {
		add(wanted)
	}
	keywords, err := joinKeywords(p.Keywords)
	if err != nil {
		keywords = ""
	}
	expression, args := threadExpression(account, m.refs)
	var thread uint64
	if err := tx.QueryRowContext(ctx, "SELECT COALESCE("+expression+", ?)", append(args, modseq)...).Scan(&thread); err != nil {
		return err
	}
	if _, _, err := s.insertMessage(ctx, tx, account, modseq, thread, m, receivedAt, p.Flags&allFlags, keywords, mailboxes); err != nil {
		return fmt.Errorf("account %d: %w", account, err)
	}
	return nil
}

// SieveActionDue is something a script wants sent about a message, with the message.
type SieveActionDue struct {
	Account   uint64
	Action    json.RawMessage
	CreatedAt time.Time
	Content   blob.File
}

// SieveActionOne gives one thing that a script wants sent to do, and tells whether there was
// one. When do fails it stays for later.
func (s *Store) SieveActionOne(ctx context.Context, do func(SieveActionDue) error) (worked bool, err error) {
	// Not again after a deadlock: do was called.
	err = s.try(ctx, func(tx *sql.Tx) error {
		var id uint64
		var a SieveActionDue
		var hash []byte
		var action string
		err := tx.QueryRowContext(ctx, "SELECT id, account_id, blob_hash, action, created_at FROM sieve_actions ORDER BY id LIMIT 1 FOR UPDATE SKIP LOCKED").
			Scan(&id, &a.Account, &hash, &action, &a.CreatedAt)
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		worked, a.Action = true, json.RawMessage(action)
		if a.Content, err = s.OpenKnownBlob(ctx, blob.ID(hash)); err == nil {
			err = do(a)
			err = errors.Join(err, a.Content.Close())
		} else if errors.Is(err, blob.ErrNotFound) {
			err = nil // it is gone: nothing to say about it
		}
		if err != nil {
			return err
		}
		_, err = tx.ExecContext(ctx, "DELETE FROM sieve_actions WHERE id = ?", id)
		return err
	})
	return worked && err == nil, err
}
