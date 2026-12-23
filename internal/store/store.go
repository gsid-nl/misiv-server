// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

// Package store holds the accounts, mailboxes and messages: rows in the database and the
// messages themselves in a blob store. Every protocol reads and writes through it.
package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"math/rand/v2"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/gsid-nl/misiv-server/internal/address"
	"github.com/gsid-nl/misiv-server/internal/arc"
	"github.com/gsid-nl/misiv-server/internal/blob"
	"github.com/gsid-nl/misiv-server/internal/changes"
	"github.com/gsid-nl/misiv-server/internal/db"
)

var (
	// ErrNotFound: there is no such domain, account, address, mailbox or message, or not in
	// this account.
	ErrNotFound = errors.New("not found")
	// ErrExists: the name is taken.
	ErrExists = errors.New("already exists")
	// ErrNoDomain: the address is in a domain the server does not receive mail for.
	ErrNoDomain = errors.New("not a domain of this server")
	// ErrOverQuota: the message does not fit in the account.
	ErrOverQuota = errors.New("account is over quota")
	// ErrNotReceiving: the account does not get mail now.
	ErrNotReceiving = errors.New("account does not receive mail")
	// ErrInvalid: a value that is not allowed.
	ErrInvalid = errors.New("not valid")
	// ErrTooLate: a message was sent already, or will be in a moment.
	ErrTooLate = errors.New("too late")
	// ErrTooManyKeywords: the keywords of a message do not fit. It is an ErrInvalid as well.
	ErrTooManyKeywords = fmt.Errorf("the keywords of a message have more than %d characters together: %w", maxKeywords, ErrInvalid)
)

// Store is safe for use by many connections at once.
type Store struct {
	db *sql.DB
	// dialect is that of db. The statements are those of MariaDB; one that is not the same in
	// PostgreSQL asks it, or goes through next, insert or mayFail.
	dialect db.Dialect
	blobs   blob.Store
	hub     *changes.Hub
	now     func() time.Time

	mu sync.Mutex
	// secrets are those of secret that were read, by their name.
	secrets map[string][]byte
	// statements are those of often, by their text.
	statements map[string]*sql.Stmt
	// shared is what sharedFilter found, until sharedUntil.
	shared      bool
	sharedUntil time.Time
	// synced are the rows for ForgetSynced.
	synced []synced

	// boot is bootID, see placeBlob.
	boot string

	// refresh asks the directory about an address, or is nil; see SetDirectory.
	refresh func(context.Context, address.Address) bool
	// platform is the key for domains without one of their own, or nil; see SetPlatformKey.
	platform atomic.Pointer[arc.Key]

	// ids is the block of numbers for outgoing that this store has, see OutgoingID.
	ids struct {
		sync.Mutex
		next, end uint64
	}
}

// New makes a store. Every change is signalled on hub after it is committed.
func New(database *sql.DB, blobs blob.Store, hub *changes.Hub) *Store {
	return &Store{
		db: database, dialect: db.DialectOf(database), blobs: blobs, hub: hub, now: func() time.Time { return time.Now().UTC() },
		secrets: map[string][]byte{}, statements: map[string]*sql.Stmt{}, boot: bootID(),
	}
}

// often gives a query that comes all the time as a prepared statement. Every connection sends
// its text to the database once, and after that only the values: the database does not read
// the text again, which is a third of the work for a query that finds one row. Its text must
// be one of a few, because the database keeps every one of them for every connection.
func (s *Store) often(ctx context.Context, query string) (*sql.Stmt, error) {
	s.mu.Lock()
	statement := s.statements[query]
	s.mu.Unlock()
	if statement != nil {
		return statement, nil
	}
	statement, err := s.db.PrepareContext(ctx, query)
	if err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if other := s.statements[query]; other != nil {
		// Somebody else was first.
		statement.Close()
		return other, nil
	}
	s.statements[query] = statement
	return statement, nil
}

// find runs a query; often tells whether it is one for often.
func (s *Store) find(ctx context.Context, often bool, query string, args ...any) (*sql.Rows, error) {
	if !often {
		return s.db.QueryContext(ctx, query, args...)
	}
	statement, err := s.often(ctx, query)
	if err != nil {
		return nil, err
	}
	return statement.QueryContext(ctx, args...)
}

// Check tells whether the store can accept a message now.
func (s *Store) Check(ctx context.Context) error {
	return errors.Join(s.db.PingContext(ctx), s.blobs.Check(ctx))
}

// errUnchanged makes change roll back without an error: there was nothing to do.
var errUnchanged = errors.New("unchanged")

// change runs fn as one change of an account. It gives fn the MODSEQ of the change, which
// every row that fn changes must get. The account's row stays locked until the commit, so
// the changes of one account happen one after the other, in the order of their MODSEQ.
// fn may run more than once and must not keep anything from a run before.
func (s *Store) change(ctx context.Context, account uint64, fn func(tx *sql.Tx, modseq uint64) error) error {
	var modseq uint64
	err := s.transaction(ctx, func(tx *sql.Tx) (err error) {
		modseq, err = s.next(ctx, tx, "UPDATE accounts SET modseq = LAST_INSERT_ID(modseq + 1) WHERE id = ? AND removed_at IS NULL", account)
		if err != nil {
			return err
		}
		return fn(tx, modseq)
	})
	if errors.Is(err, errUnchanged) {
		return nil
	}
	if err == nil {
		s.changed(ctx, account, modseq)
	}
	return err
}

// changed tells everybody who wants to know that changes were committed.
func (s *Store) changed(ctx context.Context, account uint64, modseqs ...uint64) {
	own, _ := ctx.Value(ownKey{}).(*Own)
	for ; own != nil; own = own.outer {
		own.modseqs = append(own.modseqs, modseqs...)
	}
	s.hub.Changed(account)
}

// Own keeps which changes were made with its context, all of one account. Others change that
// account at the same time, and this tells the difference. It is not for use by more than
// one goroutine.
type Own struct {
	modseqs []uint64
	// outer is the one that its context was made with: that has the changes of this one too.
	outer *Own
}

type ownKey struct{}

// Context gives a context to make changes with.
func (o *Own) Context(ctx context.Context) context.Context {
	o.outer, _ = ctx.Value(ownKey{}).(*Own)
	return context.WithValue(ctx, ownKey{}, o)
}

// Any tells whether there are changes.
func (o *Own) Any() bool { return len(o.modseqs) > 0 }

// After gives the last state after an older one with nothing but these changes in between:
// who knows the older one and made these changes knows everything up to there.
func (o *Own) After(state State) State {
	for _, modseq := range o.modseqs {
		if modseq == state.ModSeq+1 {
			state.ModSeq++
		}
	}
	return state
}

// transaction runs fn in a transaction, and again when the database broke it off for another
// one: two accounts can lock the rows of the same blobs in another order.
func (s *Store) transaction(ctx context.Context, fn func(tx *sql.Tx) error) error {
	return again(func() error { return s.try(ctx, fn) })
}

// exec runs one statement that is a transaction by itself. Those are broken off as well.
func (s *Store) exec(ctx context.Context, query string, args ...any) (result sql.Result, err error) {
	err = again(func() error {
		result, err = s.db.ExecContext(ctx, query, args...)
		return err
	})
	return result, err
}

func again(try func() error) error {
	for attempt := 1; ; attempt++ {
		if err := try(); !db.IsConflict(err) || attempt == 5 {
			return err
		}
		// Those who try again at once meet again.
		time.Sleep(rand.N(time.Duration(attempt) * 2 * time.Millisecond))
	}
}

func (s *Store) try(ctx context.Context, fn func(tx *sql.Tx) error) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err := fn(tx); err != nil {
		return err
	}
	return tx.Commit()
}

// next runs an UPDATE of one row that sets a column to LAST_INSERT_ID(value), and returns
// that value. It returns ErrNotFound when there is no such row. PostgreSQL gets the column
// back with RETURNING instead, see returning.
func (s *Store) next(ctx context.Context, tx *sql.Tx, query string, args ...any) (uint64, error) {
	if s.dialect.Postgres() {
		query, column, err := returning(query)
		if err != nil {
			return 0, err
		}
		var n uint64
		err = tx.QueryRowContext(ctx, query+" RETURNING "+column, args...).Scan(&n)
		return n, notFound(err)
	}
	res, err := tx.ExecContext(ctx, query, args...)
	if err != nil {
		return 0, err
	}
	if n, err := res.RowsAffected(); err != nil {
		return 0, err
	} else if n == 0 {
		return 0, ErrNotFound
	}
	id, err := res.LastInsertId()
	return uint64(id), err
}

// returning makes "column = LAST_INSERT_ID(value)" of an UPDATE "column = value" and gives
// the column, which then has the value. LAST_INSERT_ID has to be all that is set.
func returning(query string) (string, string, error) {
	const call = "LAST_INSERT_ID("
	at := strings.Index(query, call)
	if at < 0 || strings.Count(query, call) != 1 {
		return "", "", fmt.Errorf("next: one %s expected in %q", call, query)
	}
	before := strings.TrimRight(query[:at], " ")
	if !strings.HasSuffix(before, "=") {
		return "", "", fmt.Errorf("next: no column = %s in %q", call, query)
	}
	before = strings.TrimRight(before[:len(before)-1], " ")
	column := before[strings.LastIndexAny(before, " ,\n\t")+1:]
	depth, end := 1, at+len(call)
	for ; end < len(query) && depth > 0; end++ {
		switch query[end] {
		case '(':
			depth++
		case ')':
			depth--
		}
	}
	rest := strings.TrimLeft(query[end:], " ")
	if depth != 0 || rest != "" && !strings.HasPrefix(rest, ",") && !strings.HasPrefix(rest, "WHERE") && !strings.HasPrefix(rest, "\n") {
		return "", "", fmt.Errorf("next: %s is not all that %s is set to in %q", call, column, query)
	}
	return query[:at] + query[at+len(call):end-1] + query[end:], column, nil
}

// mayFail runs a statement in a transaction that goes on when it fails. PostgreSQL ends the
// transaction at an error, so there it goes back to a savepoint instead.
func (s *Store) mayFail(ctx context.Context, tx *sql.Tx, query string, args ...any) (sql.Result, error) {
	if !s.dialect.Postgres() {
		return tx.ExecContext(ctx, query, args...)
	}
	if _, err := tx.ExecContext(ctx, "SAVEPOINT may_fail"); err != nil {
		return nil, err
	}
	result, err := tx.ExecContext(ctx, query, args...)
	if err != nil {
		if _, back := tx.ExecContext(ctx, "ROLLBACK TO SAVEPOINT may_fail"); back != nil {
			return nil, errors.Join(err, back)
		}
		return nil, err
	}
	_, err = tx.ExecContext(ctx, "RELEASE SAVEPOINT may_fail")
	return result, err
}

// addRow runs an INSERT of a row without an id. It returns ErrExists when the key is taken.
func addRow(ctx context.Context, tx *sql.Tx, query string, args ...any) error {
	_, err := tx.ExecContext(ctx, query, args...)
	if db.IsDuplicate(err) {
		return ErrExists
	}
	return err
}

// insert runs an INSERT and returns the id of the row.
func (s *Store) insert(ctx context.Context, tx *sql.Tx, query string, args ...any) (uint64, error) {
	id, err := s.dialect.Insert(ctx, tx, query, args...)
	if db.IsDuplicate(err) {
		return 0, ErrExists
	}
	return id, err
}

func notFound(err error) error {
	if errors.Is(err, sql.ErrNoRows) {
		return ErrNotFound
	}
	return err
}
