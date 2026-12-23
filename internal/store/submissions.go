// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"
)

// Identity is as whom an account sends: what a mail client fills in for a new message.
type Identity struct {
	ID          uint64
	Name, Email string
	// ReplyTo and Bcc are JSON; empty is none.
	ReplyTo, Bcc                 string
	TextSignature, HTMLSignature string
}

func (s *Store) addIdentity(ctx context.Context, tx *sql.Tx, account, modseq uint64, i Identity) (uint64, error) {
	return s.insert(ctx, tx, `INSERT INTO identities (account_id, name, email, reply_to, bcc, text_signature, html_signature, created_modseq, modseq)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`, account, i.Name, i.Email, optional(i.ReplyTo), optional(i.Bcc), i.TextSignature, i.HTMLSignature, modseq, modseq)
}

func optional(s string) sql.NullString { return sql.NullString{String: s, Valid: s != ""} }

// Identities gives those of an account, the one of its first address first.
func (s *Store) Identities(ctx context.Context, account uint64) ([]Identity, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id, name, email, COALESCE(reply_to, ''), COALESCE(bcc, ''), text_signature, html_signature
		FROM identities WHERE account_id = ? ORDER BY id`, account)
	if err != nil {
		return nil, err
	}
	var list []Identity
	err = scanAll(rows, func() error {
		var i Identity
		err := rows.Scan(&i.ID, &i.Name, &i.Email, &i.ReplyTo, &i.Bcc, &i.TextSignature, &i.HTMLSignature)
		list = append(list, i)
		return err
	})
	return list, err
}

// AddIdentity adds one and gives its ID.
func (s *Store) AddIdentity(ctx context.Context, account uint64, i Identity) (id uint64, err error) {
	err = s.change(ctx, account, func(tx *sql.Tx, modseq uint64) (err error) {
		id, err = s.addIdentity(ctx, tx, account, modseq, i)
		return err
	})
	return id, err
}

// UpdateIdentity changes all of an identity but its address.
func (s *Store) UpdateIdentity(ctx context.Context, account uint64, i Identity) error {
	return s.change(ctx, account, func(tx *sql.Tx, modseq uint64) error {
		return one(tx.ExecContext(ctx, `UPDATE identities SET name = ?, reply_to = ?, bcc = ?, text_signature = ?, html_signature = ?, modseq = ?
			WHERE id = ? AND account_id = ?`, i.Name, optional(i.ReplyTo), optional(i.Bcc), i.TextSignature, i.HTMLSignature, modseq, i.ID, account))
	})
}

// DestroyIdentity removes an identity. The address stays.
func (s *Store) DestroyIdentity(ctx context.Context, account, id uint64) error {
	return s.change(ctx, account, func(tx *sql.Tx, modseq uint64) error {
		return destroyOne(ctx, tx, "DELETE FROM identities WHERE id = ? AND account_id = ?", account, id, modseq, KindIdentity)
	})
}

func destroyOne(ctx context.Context, tx *sql.Tx, query string, account, id, modseq uint64, kind Kind) error {
	if err := one(tx.ExecContext(ctx, query, id, account)); err != nil {
		return err
	}
	_, err := tx.ExecContext(ctx, "INSERT INTO destroyed (account_id, kind, object_id, modseq) VALUES (?, ?, ?, ?)", account, kind, id, modseq)
	return err
}

// one gives ErrNotFound when a statement changed nothing.
func one(result sql.Result, err error) error {
	if err != nil {
		return err
	}
	if n, err := result.RowsAffected(); err != nil || n > 0 {
		return err
	}
	return ErrNotFound
}

// NewSubmission is what a JMAP client wants to know later of a message it sends.
type NewSubmission struct {
	Identity, Message, Thread uint64
	// Envelope is JSON, for the client.
	Envelope string
}

func addSubmission(ctx context.Context, tx *sql.Tx, outgoing, account, modseq uint64, n NewSubmission) error {
	_, err := tx.ExecContext(ctx, `INSERT INTO submissions (outgoing_id, account_id, identity_id, message_id, thread_id, envelope, created_modseq, modseq)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?)`, outgoing, account, n.Identity, n.Message, n.Thread, n.Envelope, modseq, modseq)
	return err
}

// submissionsChanged gives the submissions of some messages a new MODSEQ. It gives that for
// each account.
func (s *Store) submissionsChanged(ctx context.Context, tx *sql.Tx, outgoing []uint64) (map[uint64]uint64, error) {
	if len(outgoing) == 0 {
		return nil, nil
	}
	rows, err := tx.QueryContext(ctx, "SELECT account_id, outgoing_id FROM submissions WHERE outgoing_id IN ("+marks(len(outgoing), "?")+") ORDER BY account_id",
		values(outgoing)...)
	if err != nil {
		return nil, err
	}
	byAccount := map[uint64][]uint64{}
	var accounts []uint64
	if err := scanAll(rows, func() error {
		var account, id uint64
		err := rows.Scan(&account, &id)
		if byAccount[account] == nil {
			accounts = append(accounts, account)
		}
		byAccount[account] = append(byAccount[account], id)
		return err
	}); err != nil {
		return nil, err
	}
	changed := map[uint64]uint64{}
	for _, account := range accounts {
		modseq, err := s.next(ctx, tx, "UPDATE accounts SET modseq = LAST_INSERT_ID(modseq + 1) WHERE id = ?", account)
		if err != nil {
			return nil, err
		}
		ids := byAccount[account]
		if _, err := tx.ExecContext(ctx, "UPDATE submissions SET modseq = ? WHERE outgoing_id IN ("+marks(len(ids), "?")+")",
			append([]any{modseq}, values(ids)...)...); err != nil {
			return nil, err
		}
		changed[account] = modseq
	}
	return changed, nil
}

// Submission is a message that a JMAP client sent.
type Submission struct {
	ID uint64
	NewSubmission
	SendAt   time.Time
	Canceled bool
	// Final: it is too late to take it back.
	Final      bool
	Recipients []SubmissionRecipient
}

// SubmissionRecipient is how far a recipient is.
type SubmissionRecipient struct {
	Address string
	State   RecipientState
	// Reply is the last answer; empty when there was none yet.
	Reply string
	// Local: the address is of this server, so when it was delivered it is in the mailbox.
	Local bool
}

// Submissions gives those with these IDs.
func (s *Store) Submissions(ctx context.Context, account uint64, ids []uint64) ([]Submission, error) {
	if len(ids) == 0 {
		return nil, nil
	}
	rows, err := s.db.QueryContext(ctx, `SELECT b.outgoing_id, b.identity_id, b.message_id, b.thread_id, b.envelope, b.canceled, o.send_at,
			r.address, r.state, r.reply, EXISTS (SELECT 1 FROM domains WHERE name = d.domain)
		FROM submissions b JOIN outgoing o ON o.id = b.outgoing_id JOIN deliveries d ON d.outgoing_id = o.id JOIN recipients r ON r.delivery_id = d.id
		WHERE b.account_id = ? AND b.outgoing_id IN (`+marks(len(ids), "?")+`) ORDER BY b.outgoing_id, r.id`, append([]any{account}, values(ids)...)...)
	if err != nil {
		return nil, err
	}
	var list []Submission
	err = scanAll(rows, func() error {
		var b Submission
		var r SubmissionRecipient
		if err := rows.Scan(&b.ID, &b.Identity, &b.Message, &b.Thread, &b.Envelope, &b.Canceled, &b.SendAt, &r.Address, &r.State, &r.Reply, &r.Local); err != nil {
			return err
		}
		if len(list) == 0 || list[len(list)-1].ID != b.ID {
			b.Final = !b.SendAt.After(s.now())
			list = append(list, b)
		}
		last := &list[len(list)-1]
		last.Recipients = append(last.Recipients, r)
		return nil
	})
	return list, err
}

// SubmissionFilter says which submissions to give. What is empty does not count.
type SubmissionFilter struct {
	Identities, Messages, Threads []uint64
	// Status is pending, final or canceled.
	Status string
	// Before and After are about when the message goes. After includes the time itself.
	Before, After time.Time
}

// SubmissionOrder is a property to sort by.
type SubmissionOrder struct {
	// By is message, thread or sent.
	By         string
	Descending bool
}

// FindSubmissions gives the IDs of the ones that match all filters.
func (s *Store) FindSubmissions(ctx context.Context, account uint64, filters []SubmissionFilter, order []SubmissionOrder) ([]uint64, error) {
	query, args := "SELECT b.outgoing_id FROM submissions b JOIN outgoing o ON o.id = b.outgoing_id WHERE b.account_id = ?", []any{account}
	for _, f := range filters {
		for _, in := range []struct {
			column string
			ids    []uint64
		}{{"b.identity_id", f.Identities}, {"b.message_id", f.Messages}, {"b.thread_id", f.Threads}} {
			if in.ids == nil {
				continue
			}
			if len(in.ids) == 0 {
				return nil, nil
			}
			query += " AND " + in.column + " IN (" + marks(len(in.ids), "?") + ")"
			args = append(args, values(in.ids)...)
		}
		switch f.Status {
		case "":
		case "pending":
			query, args = query+" AND b.canceled = 0 AND o.send_at > ?", append(args, s.now())
		case "final":
			query, args = query+" AND b.canceled = 0 AND o.send_at <= ?", append(args, s.now())
		case "canceled":
			query += " AND b.canceled = 1"
		default:
			return nil, fmt.Errorf("status %q: %w", f.Status, ErrInvalid)
		}
		if !f.Before.IsZero() {
			query, args = query+" AND o.send_at < ?", append(args, f.Before.UTC())
		}
		if !f.After.IsZero() {
			query, args = query+" AND o.send_at >= ?", append(args, f.After.UTC())
		}
	}
	query += " ORDER BY "
	for _, o := range order {
		query += map[string]string{"message": "b.message_id", "thread": "b.thread_id", "sent": "o.send_at"}[o.By]
		if o.Descending {
			query += " DESC"
		}
		query += ", "
	}
	rows, err := s.db.QueryContext(ctx, query+"b.outgoing_id", args...)
	if err != nil {
		return nil, err
	}
	var ids []uint64
	err = scanAll(rows, func() error {
		var id uint64
		err := rows.Scan(&id)
		ids = append(ids, id)
		return err
	})
	return ids, err
}

// CancelSubmission takes a message back that is not sent yet, or returns ErrTooLate.
func (s *Store) CancelSubmission(ctx context.Context, account, id uint64) error {
	return s.change(ctx, account, func(tx *sql.Tx, modseq uint64) error {
		var hash []byte
		var sendAt time.Time
		var canceled bool
		// Whoever delivers takes this lock too when it writes down how that went.
		err := tx.QueryRowContext(ctx, `SELECT o.blob_hash, o.send_at, b.canceled FROM outgoing o JOIN submissions b ON b.outgoing_id = o.id
			WHERE o.id = ? AND b.account_id = ? FOR UPDATE`, id, account).Scan(&hash, &sendAt, &canceled)
		if err != nil {
			return notFound(err)
		}
		if canceled {
			return errUnchanged
		}
		// Whoever delivers starts up to a second early, and has another clock.
		if sendAt.Before(s.now().Add(cancelBefore)) {
			return ErrTooLate
		}
		for _, query := range []string{
			s.dialect.UpdateJoin("recipients r", "deliveries d", "d.id = r.delivery_id", fmt.Sprintf("r.state = %d", Canceled), "d.outgoing_id = ?"),
			"UPDATE deliveries SET next_attempt_at = NULL, check_at = NULL WHERE outgoing_id = ?",
		} {
			if _, err := tx.ExecContext(ctx, query, id); err != nil {
				return err
			}
		}
		if _, err := tx.ExecContext(ctx, "UPDATE submissions SET canceled = 1, modseq = ? WHERE outgoing_id = ?", modseq, id); err != nil {
			return err
		}
		return s.finishOutgoing(ctx, tx, []uint64{id}, map[uint64][]byte{id: hash})
	})
}

// cancelBefore is how long before a message goes it can still be taken back.
const cancelBefore = 2 * time.Second

// DestroySubmission forgets that a message was sent. That does not change what happens to
// the message.
func (s *Store) DestroySubmission(ctx context.Context, account, id uint64) error {
	return s.change(ctx, account, func(tx *sql.Tx, modseq uint64) error {
		return destroyOne(ctx, tx, "DELETE FROM submissions WHERE outgoing_id = ? AND account_id = ?", account, id, modseq, KindSubmission)
	})
}

// destroyOldSubmissions does that for messages that were finished before a time.
func (s *Store) destroyOldSubmissions(ctx context.Context, before time.Time) error {
	for {
		rows, err := s.db.QueryContext(ctx, `SELECT b.account_id, b.outgoing_id FROM outgoing o JOIN submissions b ON b.outgoing_id = o.id
			WHERE o.finished_at < ? ORDER BY b.account_id LIMIT 500`, before.UTC())
		if err != nil {
			return err
		}
		byAccount := map[uint64][]uint64{}
		if err := scanAll(rows, func() error {
			var account, id uint64
			err := rows.Scan(&account, &id)
			byAccount[account] = append(byAccount[account], id)
			return err
		}); err != nil || len(byAccount) == 0 {
			return err
		}
		for account, ids := range byAccount {
			if err := s.change(ctx, account, func(tx *sql.Tx, modseq uint64) error {
				for _, id := range ids {
					err := destroyOne(ctx, tx, "DELETE FROM submissions WHERE outgoing_id = ? AND account_id = ?", account, id, modseq, KindSubmission)
					if err != nil && !errors.Is(err, ErrNotFound) {
						return err
					}
				}
				return nil
			}); err != nil {
				return err
			}
		}
	}
}
