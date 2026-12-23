// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"

	"github.com/gsid-nl/misiv-server/internal/address"
)

// State is a point in the history of an account: after the change with this MODSEQ. When
// there are too many changes to give at once, they are given in the order of their IDs: then
// Until is the MODSEQ at the start of that, and After the last ID that was given.
type State struct{ ModSeq, Until, After uint64 }

func (s State) String() string {
	if s.Until == 0 {
		return strconv.FormatUint(s.ModSeq, 10)
	}
	return fmt.Sprintf("%d-%d-%d", s.ModSeq, s.Until, s.After)
}

// ParseState reads what String wrote.
func ParseState(text string) (State, error) {
	var s State
	parts := strings.Split(text, "-")
	for i, part := range parts {
		n, err := strconv.ParseUint(part, 10, 64)
		if err != nil || len(parts) != 1 && len(parts) != 3 || i == 1 && n == 0 {
			return State{}, fmt.Errorf("state %q: %w", text, ErrInvalid)
		}
		*[]*uint64{&s.ModSeq, &s.Until, &s.After}[i] = n
	}
	return s, nil
}

// State gives the state of an account now. Read it before anything it is the state of:
// what changes in between is then given once more, and never missed.
func (s *Store) State(ctx context.Context, account uint64) (State, error) {
	now, _, err := s.history(ctx, account)
	return now, err
}

// history gives the state of an account now, and the MODSEQ from which it is known what was
// destroyed. See ForgetOldHistory.
func (s *Store) history(ctx context.Context, account uint64) (now State, from uint64, err error) {
	statement, err := s.often(ctx, "SELECT modseq, history_from FROM accounts WHERE id = ?")
	if err != nil {
		return now, 0, err
	}
	return now, from, notFound(statement.QueryRowContext(ctx, account).Scan(&now.ModSeq, &from))
}

// errTooOld is for a state of before the history that is kept.
var errTooOld = fmt.Errorf("a state of long ago: %w", ErrInvalid)

// Changes is what changed after a State.
type Changes struct {
	Created, Updated, Destroyed []uint64
	// State is the one after these changes. With More there are others after it.
	State State
	More  bool
	// CountsOnly tells, for mailboxes, that of the updated ones only the counts changed.
	CountsOnly bool
}

// Kind is a kind of object that has changes.
type Kind string

// The kinds of objects.
const (
	KindMessage Kind = "message"
	KindMailbox Kind = "mailbox"
	KindThread  Kind = "thread"
	// KindIdentity is as whom an account sends, and KindSubmission what it sent.
	KindIdentity   Kind = "identity"
	KindSubmission Kind = "submission"
	// KindVacation is the answer of who is away. There is one, so it has no Changes.
	KindVacation Kind = "vacation"
	// KindDelivery changes when there is a new message. It has no Changes.
	KindDelivery Kind = "delivery"
	// KindSieve are the Sieve scripts.
	KindSieve Kind = "sieve"

	// kindReturned are messages that were destroyed and came back with the same ID. To a client
	// they are new, but who still has an old result of a query can have them in it.
	kindReturned Kind = "returned"
)

// The queries give an ID, the MODSEQ of its last change, the one it was made with (0 when it
// is gone), and for a mailbox the one of its own last change.
var changeQueries = map[Kind]string{
	KindMessage: `SELECT id, modseq AS changed, created_modseq AS created, 0 AS own FROM messages WHERE account_id = ? AND modseq > ?
		UNION ALL SELECT object_id, modseq, 0, 0 FROM destroyed WHERE account_id = ? AND modseq > ? AND kind = 'message'`,
	KindMailbox: `SELECT id, GREATEST(modseq, counts_modseq) AS changed, created_modseq AS created, modseq AS own FROM mailboxes
			WHERE account_id = ? AND GREATEST(modseq, counts_modseq) > ?
		UNION ALL SELECT object_id, modseq, 0, 0 FROM destroyed WHERE account_id = ? AND modseq > ? AND kind = 'mailbox'`,
	// A thread changes when a message is added to it or goes from it. Its ID is the MODSEQ it
	// was made with.
	KindThread: `SELECT c.thread_id AS id, MAX(c.changed) AS changed,
			CASE WHEN EXISTS (SELECT 1 FROM messages m WHERE m.account_id = c.account_id AND m.thread_id = c.thread_id) THEN c.thread_id ELSE 0 END AS created, 0 AS own
		FROM (SELECT account_id, thread_id, created_modseq AS changed FROM messages WHERE account_id = ? AND modseq > ?
			UNION ALL SELECT account_id, thread_id, modseq FROM destroyed WHERE account_id = ? AND modseq > ? AND kind = 'message') c
		GROUP BY c.account_id, c.thread_id`,
	KindIdentity: `SELECT id, modseq AS changed, created_modseq AS created, 0 AS own FROM identities WHERE account_id = ? AND modseq > ?
		UNION ALL SELECT object_id, modseq, 0, 0 FROM destroyed WHERE account_id = ? AND modseq > ? AND kind = 'identity'`,
	KindSubmission: `SELECT outgoing_id AS id, modseq AS changed, created_modseq AS created, 0 AS own FROM submissions WHERE account_id = ? AND modseq > ?
		UNION ALL SELECT object_id, modseq, 0, 0 FROM destroyed WHERE account_id = ? AND modseq > ? AND kind = 'submission'`,
	KindSieve: `SELECT id, modseq AS changed, created_modseq AS created, 0 AS own FROM sieve_scripts WHERE account_id = ? AND modseq > ?
		UNION ALL SELECT object_id, modseq, 0, 0 FROM destroyed WHERE account_id = ? AND modseq > ? AND kind = 'sieve'`,
}

// Changes gives what changed of a kind after a state: at most limit objects, in the order of
// their IDs. It returns ErrInvalid for a state that is too old, or not one of the account.
func (s *Store) Changes(ctx context.Context, account uint64, kind Kind, since State, limit int) (Changes, error) {
	// What changes from here on is left for the next time, except for an object that was
	// there already: it is given now and then once more.
	now, from, err := s.history(ctx, account)
	if err != nil {
		return Changes{}, err
	}
	if since.ModSeq < from {
		return Changes{}, errTooOld
	}
	until := since.Until
	if until == 0 {
		until = now.ModSeq
	}
	if since.ModSeq > until || until > now.ModSeq {
		return Changes{}, fmt.Errorf("a state in the future: %w", ErrInvalid)
	}
	if since.ModSeq == now.ModSeq {
		return Changes{State: now}, nil
	}
	rows, err := s.find(ctx, true, "SELECT id, created, own FROM ("+changeQueries[kind]+
		") x WHERE changed > ? AND id > ? AND created <= ? AND (created > 0 OR changed <= ?) ORDER BY id LIMIT ?",
		account, since.ModSeq, account, since.ModSeq, since.ModSeq, since.After, until, until, limit+1)
	if err != nil {
		return Changes{}, err
	}
	result := Changes{State: State{ModSeq: until}, CountsOnly: true}
	count, last := 0, uint64(0)
	err = scanAll(rows, func() error {
		var id, created, own uint64
		if err := rows.Scan(&id, &created, &own); err != nil {
			return err
		}
		if count == limit {
			result.More = true
			return nil
		}
		count, last = count+1, id
		switch {
		case created == 0:
			result.Destroyed = append(result.Destroyed, id)
		case created > since.ModSeq:
			result.Created = append(result.Created, id)
		default:
			result.Updated = append(result.Updated, id)
			result.CountsOnly = result.CountsOnly && own <= since.ModSeq
		}
		return nil
	})
	if result.More {
		result.State = State{ModSeq: since.ModSeq, Until: until, After: last}
	}
	result.CountsOnly = result.CountsOnly && kind == KindMailbox && len(result.Updated) > 0
	return result, err
}

// ChangedSince gives the state of an account now, and of which kinds something changed since
// another one.
func (s *Store) ChangedSince(ctx context.Context, account uint64, since State) (now State, kinds []Kind, err error) {
	if now, err = s.State(ctx, account); err != nil || now.ModSeq <= since.ModSeq {
		return now, nil, err
	}
	var message, mailbox, thread, delivery, identity, submission, vacation, sieve bool
	var from uint64
	err = s.db.QueryRowContext(ctx, `SELECT
		EXISTS (SELECT 1 FROM messages WHERE account_id = a.id AND modseq > ?),
		EXISTS (SELECT 1 FROM mailboxes WHERE account_id = a.id AND GREATEST(modseq, counts_modseq) > ?)
			OR EXISTS (SELECT 1 FROM destroyed WHERE account_id = a.id AND modseq > ? AND kind = 'mailbox'),
		EXISTS (SELECT 1 FROM destroyed WHERE account_id = a.id AND modseq > ? AND kind = 'message'),
		EXISTS (SELECT 1 FROM messages WHERE account_id = a.id AND modseq > ? AND created_modseq > ?),
		EXISTS (SELECT 1 FROM identities WHERE account_id = a.id AND modseq > ?)
			OR EXISTS (SELECT 1 FROM destroyed WHERE account_id = a.id AND modseq > ? AND kind = 'identity'),
		EXISTS (SELECT 1 FROM submissions WHERE account_id = a.id AND modseq > ?)
			OR EXISTS (SELECT 1 FROM destroyed WHERE account_id = a.id AND modseq > ? AND kind = 'submission'),
		EXISTS (SELECT 1 FROM vacations WHERE account_id = a.id AND modseq > ?),
		EXISTS (SELECT 1 FROM sieve_scripts WHERE account_id = a.id AND modseq > ?)
			OR EXISTS (SELECT 1 FROM destroyed WHERE account_id = a.id AND modseq > ? AND kind = 'sieve'), a.history_from
		FROM accounts a WHERE a.id = ?`, append(slices.Repeat([]any{since.ModSeq}, 13), account)...).
		Scan(&message, &mailbox, &thread, &delivery, &identity, &submission, &vacation, &sieve, &from)
	if since.ModSeq < from {
		// Something can have been destroyed that nobody remembers.
		message, mailbox, thread, identity, submission, sieve = true, true, true, true, true, true
	}
	for _, k := range []struct {
		kind    Kind
		changed bool
	}{{KindMessage, message || thread}, {KindMailbox, mailbox}, {KindThread, thread || delivery}, {KindDelivery, delivery}, {KindIdentity, identity}, {KindSubmission, submission}, {KindVacation, vacation}, {KindSieve, sieve}} {
		if k.changed {
			kinds = append(kinds, k.kind)
		}
	}
	return now, kinds, err
}

// Credentials are what it takes to log in to an account.
type Credentials struct {
	Account uint64
	// PasswordHash is empty when it has none, or when the account is suspended.
	PasswordHash string
	// NoSending and NoReading are as in Account.
	NoSending, NoReading bool
}

// Login gives what it takes to log in to the account of an address.
func (s *Store) Login(ctx context.Context, local, domain string) (Credentials, error) {
	c, err := s.login(ctx, local, domain)
	if errors.Is(err, ErrNotFound) && s.Refresh(ctx, address.Address{Local: local, Domain: domain}) {
		c, err = s.login(ctx, local, domain)
	}
	return c, err
}

// login is Login, also with the address in the domain that this one is an alias of.
func (s *Store) login(ctx context.Context, local, domain string) (Credentials, error) {
	c, err := s.loginAs(ctx, local, domain)
	if !errors.Is(err, ErrNotFound) {
		return c, err
	}
	to, aliasErr := s.aliasOf(ctx, domain)
	if aliasErr != nil {
		return c, aliasErr
	}
	if to == "" {
		return c, err
	}
	return s.loginAs(ctx, local, to)
}

func (s *Store) loginAs(ctx context.Context, local, domain string) (Credentials, error) {
	var c Credentials
	var hash sql.NullString
	err := s.db.QueryRowContext(ctx, `SELECT c.id, CASE WHEN c.is_suspended = 1 OR c.directory_gone_at IS NOT NULL THEN NULL ELSE c.password_hash END, c.no_sending, c.no_reading
		FROM domains d JOIN addresses a ON a.domain_id = d.id JOIN accounts c ON c.id = a.account_id
		WHERE d.name = ? AND a.local_part = ?`, domain, local).Scan(&c.Account, &hash, &c.NoSending, &c.NoReading)
	c.PasswordHash = hash.String
	return c, notFound(err)
}
