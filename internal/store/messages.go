// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/gsid-nl/misiv-server/internal/blob"
)

// Flags are the flags every client knows, as bits. They belong to the message, also when
// it is in more than one mailbox.
type Flags uint16

const (
	Seen Flags = 1 << iota
	Answered
	Flagged
	Draft

	allFlags = Seen | Answered | Flagged | Draft
)

// Message is a message of an account.
type Message struct {
	ID         uint64
	Blob       blob.Ref
	ReceivedAt time.Time
	Flags      Flags
	// Keywords are the other ones, lower case and sorted, such as $forwarded.
	Keywords []string
	ModSeq   uint64
}

// MailboxMessage is a message as it is in a mailbox.
type MailboxMessage struct {
	Message
	UID uint32
}

// NewMessage is a message to add.
type NewMessage struct {
	// Blob comes from PutBlob.
	Blob blob.Ref
	// Mailboxes are one or more mailboxes of the account.
	Mailboxes  []uint64
	ReceivedAt time.Time
	Flags      Flags
	Keywords   []string
}

// AddMessage puts a message in an account, with the next UID in each of its mailboxes.
func (s *Store) AddMessage(ctx context.Context, account uint64, m NewMessage) (uint64, error) {
	keywords, err := joinKeywords(m.Keywords)
	if err != nil {
		return 0, err
	}
	if m.Flags&^allFlags != 0 {
		return 0, fmt.Errorf("flags %b: %w", m.Flags, ErrInvalid)
	}
	mailboxes := slices.Clone(m.Mailboxes)
	slices.Sort(mailboxes)
	mailboxes = slices.Compact(mailboxes)
	if len(mailboxes) == 0 {
		return 0, fmt.Errorf("a message without a mailbox: %w", ErrInvalid)
	}
	var id uint64
	err = s.change(ctx, account, func(tx *sql.Tx, modseq uint64) error {
		res, err := tx.ExecContext(ctx, `UPDATE accounts SET used_bytes = used_bytes + ?
			WHERE id = ? AND (quota_bytes IS NULL OR used_bytes + ? <= quota_bytes)`, m.Blob.Size, account, m.Blob.Size)
		if err != nil {
			return err
		}
		// No row is also what an empty message gives; it always fits.
		if n, err := res.RowsAffected(); err != nil {
			return err
		} else if n == 0 && m.Blob.Size > 0 {
			return ErrOverQuota
		}
		id, err = insertMessage(ctx, tx, account, modseq, m, mailboxes, keywords)
		return err
	})
	return id, err
}

// insertMessage adds the rows of a message that was checked and counted.
func insertMessage(ctx context.Context, tx *sql.Tx, account, modseq uint64, m NewMessage, mailboxes []uint64, keywords string) (uint64, error) {
	id, err := insert(ctx, tx, `INSERT INTO messages
		(account_id, blob_hash, size, received_at, flags, keywords, created_modseq, modseq) VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
		account, m.Blob.ID[:], m.Blob.Size, m.ReceivedAt.UTC(), m.Flags, keywords, modseq, modseq)
	if err != nil {
		return 0, err
	}
	for _, mailbox := range mailboxes {
		uid, err := next(ctx, tx,
			"UPDATE mailboxes SET uidnext = LAST_INSERT_ID(uidnext) + 1 WHERE id = ? AND account_id = ?", mailbox, account)
		if err != nil {
			return 0, fmt.Errorf("mailbox %d: %w", mailbox, err)
		}
		if _, err := tx.ExecContext(ctx, "INSERT INTO mailbox_messages (mailbox_id, uid, message_id, modseq) VALUES (?, ?, ?, ?)",
			mailbox, uid, id, modseq); err != nil {
			return 0, err
		}
	}
	return id, nil
}

// Deliver puts a message that came in for several accounts in all of them, or in none: the
// sender gets one answer for the whole message, and sends it again to everybody when that
// is an error. It goes to the mailbox with the role, or to the inbox when an account has no
// mailbox with that role.
//
// The quota is not looked at. FindRecipient did when the recipient was accepted, and by now
// the message cannot be refused for one of them.
func (s *Store) Deliver(ctx context.Context, accounts []uint64, role string, content *blob.Spool, receivedAt time.Time) error {
	// Always in the same order, so two deliveries never wait for each other.
	accounts = slices.Clone(accounts)
	slices.Sort(accounts)
	accounts = slices.Compact(accounts)
	ref, err := content.Ref()
	if err != nil {
		return err
	}
	err = s.transaction(ctx, func(tx *sql.Tx) (err error) {
		stored, err := s.addBlob(ctx, tx, ref, content)
		if err != nil {
			return fmt.Errorf("blob %s: %w", ref.ID, err)
		}
		defer func() {
			if failed := stored(); failed != nil && err == nil {
				err = fmt.Errorf("blob %s: %w", ref.ID, failed)
			}
		}()
		for _, account := range accounts {
			modseq, err := next(ctx, tx,
				"UPDATE accounts SET modseq = LAST_INSERT_ID(modseq + 1), used_bytes = used_bytes + ? WHERE id = ?", ref.Size, account)
			if err != nil {
				return fmt.Errorf("account %d: %w", account, err)
			}
			var mailbox uint64
			if err := tx.QueryRowContext(ctx, `SELECT id FROM mailboxes WHERE account_id = ? AND role IN (?, 'inbox')
				ORDER BY role = ? DESC LIMIT 1`, account, role, role).Scan(&mailbox); err != nil {
				return fmt.Errorf("account %d: mailbox %s: %w", account, role, notFound(err))
			}
			if _, err := insertMessage(ctx, tx, account, modseq, NewMessage{Blob: ref, ReceivedAt: receivedAt}, []uint64{mailbox}, ""); err != nil {
				return fmt.Errorf("account %d: %w", account, err)
			}
		}
		return nil
	})
	if err != nil {
		return err
	}
	for _, account := range accounts {
		s.hub.Changed(account)
	}
	return nil
}

// FlagChange says which flags and keywords to add and which to remove.
type FlagChange struct {
	Add, Remove                 Flags
	AddKeywords, RemoveKeywords []string
}

// ChangeFlags changes the flags of messages. Only the ones that really change get a new
// MODSEQ; a message that is not there (any more) is skipped.
func (s *Store) ChangeFlags(ctx context.Context, account uint64, messages []uint64, c FlagChange) error {
	if (c.Add|c.Remove)&^allFlags != 0 {
		return fmt.Errorf("flags: %w", ErrInvalid)
	}
	if _, err := joinKeywords(c.AddKeywords); err != nil {
		return err
	}
	return s.change(ctx, account, func(tx *sql.Tx, modseq uint64) error {
		changed := false
		for _, id := range messages {
			var flags Flags
			var keywords string
			err := tx.QueryRowContext(ctx, "SELECT flags, keywords FROM messages WHERE id = ? AND account_id = ?", id, account).
				Scan(&flags, &keywords)
			if errors.Is(err, sql.ErrNoRows) {
				continue
			}
			if err != nil {
				return err
			}
			newFlags := flags&^c.Remove | c.Add
			list := slices.DeleteFunc(strings.Fields(keywords), func(k string) bool {
				return slices.ContainsFunc(c.RemoveKeywords, func(r string) bool { return strings.EqualFold(k, r) })
			})
			newKeywords, err := joinKeywords(append(list, c.AddKeywords...))
			if err != nil {
				return err
			}
			if newFlags == flags && newKeywords == keywords {
				continue
			}
			changed = true
			if _, err := tx.ExecContext(ctx, "UPDATE messages SET flags = ?, keywords = ?, modseq = ? WHERE id = ?",
				newFlags, newKeywords, modseq, id); err != nil {
				return err
			}
			if _, err := tx.ExecContext(ctx, "UPDATE mailbox_messages SET modseq = ? WHERE message_id = ?", modseq, id); err != nil {
				return err
			}
		}
		if !changed {
			return errUnchanged
		}
		return nil
	})
}

// Expunge removes messages from a mailbox, by UID. A message that is in no other mailbox
// is gone then. A UID that is not there (any more) is skipped.
func (s *Store) Expunge(ctx context.Context, account, mailbox uint64, uids []uint32) error {
	return s.change(ctx, account, func(tx *sql.Tx, modseq uint64) error {
		changed := false
		for _, uid := range uids {
			var message uint64
			err := tx.QueryRowContext(ctx, `SELECT mm.message_id FROM mailbox_messages mm JOIN mailboxes b ON b.id = mm.mailbox_id
				WHERE mm.mailbox_id = ? AND mm.uid = ? AND b.account_id = ?`, mailbox, uid, account).Scan(&message)
			if errors.Is(err, sql.ErrNoRows) {
				continue
			}
			if err != nil {
				return err
			}
			changed = true
			if _, err := tx.ExecContext(ctx, "DELETE FROM mailbox_messages WHERE mailbox_id = ? AND uid = ?", mailbox, uid); err != nil {
				return err
			}
			if _, err := tx.ExecContext(ctx, "INSERT INTO expunged_uids (mailbox_id, uid, modseq) VALUES (?, ?, ?)",
				mailbox, uid, modseq); err != nil {
				return err
			}
			var left int
			if err := tx.QueryRowContext(ctx, "SELECT COUNT(*) FROM mailbox_messages WHERE message_id = ?", message).Scan(&left); err != nil {
				return err
			}
			if left == 0 {
				err = s.destroyMessage(ctx, tx, account, message, modseq)
			} else {
				// The mailboxes of a message are part of it in JMAP.
				_, err = tx.ExecContext(ctx, "UPDATE messages SET modseq = ? WHERE id = ?", modseq, message)
				if err == nil {
					_, err = tx.ExecContext(ctx, "UPDATE mailbox_messages SET modseq = ? WHERE message_id = ?", modseq, message)
				}
			}
			if err != nil {
				return err
			}
		}
		if !changed {
			return errUnchanged
		}
		return nil
	})
}

// destroyMessage removes a message that is in no mailbox any more.
func (s *Store) destroyMessage(ctx context.Context, tx *sql.Tx, account, message, modseq uint64) error {
	var hash []byte
	var size int64
	if err := tx.QueryRowContext(ctx, "SELECT blob_hash, size FROM messages WHERE id = ?", message).Scan(&hash, &size); err != nil {
		return err
	}
	for _, q := range []struct {
		query string
		args  []any
	}{
		{"DELETE FROM messages WHERE id = ?", []any{message}},
		{"INSERT INTO destroyed (account_id, kind, object_id, modseq) VALUES (?, 'message', ?, ?)", []any{account, message, modseq}},
		{"UPDATE accounts SET used_bytes = used_bytes - ? WHERE id = ?", []any{size, account}},
		{"UPDATE blobs SET check_after = ? WHERE hash = ?", []any{s.now().Add(blobGrace), hash}},
	} {
		if _, err := tx.ExecContext(ctx, q.query, q.args...); err != nil {
			return err
		}
	}
	return nil
}

const messageColumns = "m.id, m.blob_hash, m.size, m.received_at, m.flags, m.keywords"

func (m *Message) scan(row interface{ Scan(...any) error }, more ...any) error {
	var hash []byte
	var keywords string
	if err := row.Scan(append([]any{&m.ID, &hash, &m.Blob.Size, &m.ReceivedAt, &m.Flags, &keywords}, more...)...); err != nil {
		return err
	}
	copy(m.Blob.ID[:], hash)
	m.Keywords = strings.Fields(keywords)
	return nil
}

// Message gives a message of an account, or ErrNotFound.
func (s *Store) Message(ctx context.Context, account, id uint64) (Message, error) {
	var m Message
	err := m.scan(s.db.QueryRowContext(ctx, "SELECT "+messageColumns+", m.modseq FROM messages m WHERE m.id = ? AND m.account_id = ?",
		id, account), &m.ModSeq)
	return m, notFound(err)
}

// MailboxMessages lists at most limit messages of a mailbox with a UID above after, in the
// order of their UIDs.
func (s *Store) MailboxMessages(ctx context.Context, account, mailbox uint64, after uint32, limit int) ([]MailboxMessage, error) {
	rows, err := s.db.QueryContext(ctx, "SELECT "+messageColumns+`, mm.modseq, mm.uid
		FROM mailbox_messages mm JOIN messages m ON m.id = mm.message_id
		WHERE mm.mailbox_id = ? AND m.account_id = ? AND mm.uid > ? ORDER BY mm.uid LIMIT ?`, mailbox, account, after, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var list []MailboxMessage
	for rows.Next() {
		var m MailboxMessage
		if err := m.scan(rows, &m.ModSeq, &m.UID); err != nil {
			return nil, err
		}
		list = append(list, m)
	}
	return list, rows.Err()
}

// joinKeywords gives keywords the form they are stored in: lower case, sorted, once each.
// The characters are the ones both IMAP and JMAP allow.
func joinKeywords(keywords []string) (string, error) {
	list := make([]string, 0, len(keywords))
	for _, k := range keywords {
		if k == "" || strings.ContainsFunc(k, func(r rune) bool { return r <= ' ' || r > '~' || strings.ContainsRune(`(){]%*"\`, r) }) {
			return "", fmt.Errorf("keyword %q: %w", k, ErrInvalid)
		}
		list = append(list, strings.ToLower(k))
	}
	slices.Sort(list)
	joined := strings.Join(slices.Compact(list), " ")
	if len(joined) > 1024 {
		return "", fmt.Errorf("the keywords of a message are longer than 1024 characters together: %w", ErrInvalid)
	}
	return joined, nil
}
