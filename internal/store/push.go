// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/gsid-nl/misiv-server/internal/webpush"
)

const (
	// MaxPushSubscriptions is how many devices and programs an account can have that hear about
	// changes. Each is a message to a server that the client chose.
	MaxPushSubscriptions = 30
	// verifyTime is how long a device has to give its code back.
	verifyTime = 24 * time.Hour
)

// ErrTooManyPushSubscriptions: the account has MaxPushSubscriptions.
var ErrTooManyPushSubscriptions = errors.New("too many push subscriptions")

// PushSubscription is a device that wants to hear when something changes in an account.
type PushSubscription struct {
	ID, Account    uint64
	DeviceClientID string
	// URL and Keys are for the server only.
	URL  string
	Keys webpush.Keys
	// Types are the names of the types it wants to hear about. Nil is all.
	Types []string
	// Code is what the device has to give back before it gets more than that. Then it is Verified.
	Code      string
	Verified  bool
	ExpiresAt time.Time

	// Told is the MODSEQ of the account that the device knows of.
	Told uint64
	// Failures is how many times in a row it could not be told.
	Failures int
}

const pushColumns = "id, account_id, device_client_id, url, public_key, secret, types, code, is_verified, expires_at, told_modseq, failures"

func scanPushSubscriptions(rows *sql.Rows) (list []PushSubscription, err error) {
	err = scanAll(rows, func() error {
		var p PushSubscription
		var types sql.NullString
		if err := rows.Scan(&p.ID, &p.Account, &p.DeviceClientID, &p.URL, &p.Keys.Public, &p.Keys.Secret, &types, &p.Code, &p.Verified, &p.ExpiresAt, &p.Told, &p.Failures); err != nil {
			return err
		}
		list = append(list, p)
		if !types.Valid {
			return nil
		}
		if err := json.Unmarshal([]byte(types.String), &list[len(list)-1].Types); err != nil {
			return fmt.Errorf("types of push subscription %d: %w", p.ID, err)
		}
		return nil
	})
	return list, err
}

// formatTypes gives the column for Types.
func formatTypes(types []string) sql.NullString {
	if types == nil {
		return sql.NullString{}
	}
	b, _ := json.Marshal(types) // it is only text
	return sql.NullString{String: string(b), Valid: true}
}

// AddPushSubscription adds a device, for somebody who logged in with the password that has this
// hash. When the account has another one by now it returns ErrNotFound: these subscriptions end with
// the password.
func (s *Store) AddPushSubscription(ctx context.Context, p PushSubscription, passwordHash string) (id uint64, err error) {
	err = s.transaction(ctx, func(tx *sql.Tx) error {
		// The lock keeps the password and the number of devices as they are.
		var modseq uint64
		if err := tx.QueryRowContext(ctx, "SELECT modseq FROM accounts WHERE id = ? AND password_hash = ? AND is_suspended = 0 AND removed_at IS NULL FOR UPDATE",
			p.Account, passwordHash).Scan(&modseq); err != nil {
			return notFound(err)
		}
		now := s.now()
		var count int
		if err := tx.QueryRowContext(ctx, "SELECT COUNT(*) FROM push_subscriptions WHERE account_id = ? AND expires_at > ?", p.Account, now).Scan(&count); err != nil {
			return err
		}
		if count >= MaxPushSubscriptions {
			return ErrTooManyPushSubscriptions
		}
		// It hears of everything from now on, also what changes before it gave its code back.
		id, err = s.insert(ctx, tx, `INSERT INTO push_subscriptions (account_id, device_client_id, url, public_key, secret, types, code, told_modseq, next_at, expires_at, created_at)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`, p.Account, p.DeviceClientID, p.URL, p.Keys.Public, p.Keys.Secret, formatTypes(p.Types), p.Code, modseq, now, p.ExpiresAt, now)
		return err
	})
	return id, err
}

// PushSubscriptions gives the devices of an account.
func (s *Store) PushSubscriptions(ctx context.Context, account uint64) ([]PushSubscription, error) {
	rows, err := s.db.QueryContext(ctx, "SELECT "+pushColumns+" FROM push_subscriptions WHERE account_id = ? AND expires_at > ? ORDER BY id", account, s.now())
	if err != nil {
		return nil, err
	}
	return scanPushSubscriptions(rows)
}

// UpdatePushSubscription changes the types and the time, and makes it verified when p is. It returns
// ErrNotFound when it is not there.
func (s *Store) UpdatePushSubscription(ctx context.Context, p PushSubscription) error {
	// Who just gave the code back hears at once what changed meanwhile: the first assignment sees
	// is_verified as it was.
	result, err := s.exec(ctx, "UPDATE push_subscriptions SET next_at = CASE WHEN is_verified = 1 THEN next_at ELSE ? END, is_verified = CASE WHEN ? = 1 THEN 1 ELSE is_verified END, types = ?, expires_at = ? WHERE id = ? AND account_id = ?",
		s.now(), p.Verified, formatTypes(p.Types), p.ExpiresAt, p.ID, p.Account)
	if err != nil {
		return err
	}
	if n, err := result.RowsAffected(); err != nil || n > 0 {
		return err
	}
	// Nothing changed, or it is not there.
	var id uint64
	return notFound(s.db.QueryRowContext(ctx, "SELECT id FROM push_subscriptions WHERE id = ? AND account_id = ?", p.ID, p.Account).Scan(&id))
}

// DestroyPushSubscription removes a device, with its URL and keys, or returns ErrNotFound.
func (s *Store) DestroyPushSubscription(ctx context.Context, account, id uint64) error {
	result, err := s.exec(ctx, "DELETE FROM push_subscriptions WHERE id = ? AND account_id = ?", id, account)
	if err != nil {
		return err
	}
	if n, err := result.RowsAffected(); err != nil || n > 0 {
		return err
	}
	return ErrNotFound
}

// TakePushSubscriptions gives at most limit devices that have to get something now: those that do
// not have their code yet, once, and those that do not know of the last change of their account. No
// other server gets them for the time of lease, or until PushSent or PushFailed.
func (s *Store) TakePushSubscriptions(ctx context.Context, limit int, lease time.Duration) ([]PushSubscription, error) {
	now := s.now()
	rows, err := s.db.QueryContext(ctx, `SELECT p.id FROM push_subscriptions p JOIN accounts a ON a.id = p.account_id
		WHERE p.next_at <= ? AND p.expires_at > ? AND CASE WHEN p.is_verified = 1 THEN a.modseq > p.told_modseq ELSE p.is_code_sent = 0 END ORDER BY p.next_at LIMIT ?`, now, now, limit)
	if err != nil {
		return nil, err
	}
	var ids []any
	if err := scanAll(rows, func() error {
		var id uint64
		err := rows.Scan(&id)
		ids = append(ids, id)
		return err
	}); err != nil || len(ids) == 0 {
		return nil, err
	}
	var list []PushSubscription
	err = s.transaction(ctx, func(tx *sql.Tx) error {
		list = nil
		// Not those that another server took since.
		rows, err := tx.QueryContext(ctx, "SELECT "+pushColumns+" FROM push_subscriptions WHERE id IN ("+marks(len(ids), "?")+") AND next_at <= ? FOR UPDATE SKIP LOCKED",
			append(ids[:len(ids):len(ids)], now)...)
		if err != nil {
			return err
		}
		if list, err = scanPushSubscriptions(rows); err != nil || len(list) == 0 {
			return err
		}
		args := []any{now.Add(lease)}
		for _, p := range list {
			args = append(args, p.ID)
		}
		_, err = tx.ExecContext(ctx, "UPDATE push_subscriptions SET next_at = ?, is_code_sent = 1 WHERE id IN ("+marks(len(list), "?")+")", args...)
		return err
	})
	return list, err
}

// PushSent remembers that a device knows of the changes until a MODSEQ. It gets nothing more for
// the time of pause.
func (s *Store) PushSent(ctx context.Context, id, told uint64, pause time.Duration) error {
	_, err := s.exec(ctx, "UPDATE push_subscriptions SET told_modseq = ?, next_at = ?, failures = 0 WHERE id = ?", told, s.now().Add(pause), id)
	return err
}

// PushFailed remembers that a device could not be told, and when to try again.
func (s *Store) PushFailed(ctx context.Context, id uint64, pause time.Duration) error {
	_, err := s.exec(ctx, "UPDATE push_subscriptions SET next_at = ?, failures = failures + 1 WHERE id = ?", s.now().Add(pause), id)
	return err
}

// RemoveOldPushSubscriptions removes the devices whose time is over, and those that never gave
// their code back.
func (s *Store) RemoveOldPushSubscriptions(ctx context.Context) error {
	_, err := s.exec(ctx, "DELETE FROM push_subscriptions WHERE expires_at <= ? OR is_verified = 0 AND created_at <= ?", s.now(), s.now().Add(-verifyTime))
	return err
}

// PushKey gives the key that push services know this installation by, in the form of webpush.NewKey.
func (s *Store) PushKey(ctx context.Context) ([]byte, error) {
	return s.secret(ctx, "push", webpush.NewKey)
}
