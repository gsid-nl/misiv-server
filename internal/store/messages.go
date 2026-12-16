// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/gsid-nl/misiv-server/internal/blob"
	"github.com/gsid-nl/misiv-server/internal/message"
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
	ID   uint64
	Blob blob.Ref
	// Thread is the conversation it is in.
	Thread     uint64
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
	// Content has the bytes. Without it Blob does, which is in the blob store: from PutBlob,
	// or of another message.
	Content *blob.Spool
	Blob    blob.Ref
	// Mailboxes are one or more mailboxes of the account.
	Mailboxes  []uint64
	ReceivedAt time.Time
	Flags      Flags
	Keywords   []string
}

// Added is a message that was added.
type Added struct {
	ID, Thread uint64
	Blob       blob.Ref
}

// AddMessage puts a message in an account, with the next UID in each of its mailboxes.
func (s *Store) AddMessage(ctx context.Context, account uint64, m NewMessage) (Added, error) {
	keywords, err := joinKeywords(m.Keywords)
	if err != nil {
		return Added{}, err
	}
	if m.Flags&^allFlags != 0 {
		return Added{}, fmt.Errorf("flags %b: %w", m.Flags, ErrInvalid)
	}
	mailboxes := slices.Clone(m.Mailboxes)
	slices.Sort(mailboxes)
	mailboxes = slices.Compact(mailboxes)
	if len(mailboxes) == 0 {
		return Added{}, fmt.Errorf("a message without a mailbox: %w", ErrInvalid)
	}
	var incoming *incoming
	if m.Content != nil {
		incoming, err = s.read(m.Content)
	} else {
		incoming, err = s.readBlob(ctx, m.Blob)
	}
	if err != nil {
		return Added{}, err
	}
	var id, thread, modseq uint64
	err = s.transaction(ctx, func(tx *sql.Tx) (err error) {
		stored, err := s.addBlob(ctx, tx, incoming)
		if err != nil {
			return fmt.Errorf("blob %s: %w", incoming.ref.ID, err)
		}
		defer func() {
			if failed := stored(); failed != nil && err == nil {
				err = fmt.Errorf("blob %s: %w", incoming.ref.ID, failed)
			}
		}()
		size := incoming.ref.Size
		modseq, err = next(ctx, tx, `UPDATE accounts SET modseq = LAST_INSERT_ID(modseq + 1), used_bytes = used_bytes + ?
			WHERE id = ? AND (quota_bytes IS NULL OR used_bytes + ? <= quota_bytes)`, size, account, size)
		if errors.Is(err, ErrNotFound) {
			var one int
			if err := tx.QueryRowContext(ctx, "SELECT 1 FROM accounts WHERE id = ?", account).Scan(&one); err != nil {
				return notFound(err)
			}
			return ErrOverQuota
		}
		if err != nil {
			return err
		}
		expression, args := threadExpression(account, incoming.refs)
		if err := tx.QueryRowContext(ctx, "SELECT COALESCE("+expression+", ?)", append(args, modseq)...).Scan(&thread); err != nil {
			return err
		}
		id, err = insertMessage(ctx, tx, account, modseq, thread, incoming, m.ReceivedAt, m.Flags, keywords, mailboxes)
		return err
	})
	if err != nil {
		return Added{}, err
	}
	s.changed(ctx, account, modseq)
	return Added{ID: id, Thread: thread, Blob: incoming.ref}, nil
}

// incoming is a message that is read and not stored yet.
type incoming struct {
	ref blob.Ref
	// content is nil for a blob that is stored already.
	content *blob.Spool
	// details is what the message says about itself, as the blob has it, and texts are the
	// values of textColumns.
	details []byte
	texts   []any
	refs    [][]byte
}

func (s *Store) read(content *blob.Spool) (*incoming, error) {
	ref, err := content.Ref()
	if err != nil {
		return nil, err
	}
	c, err := message.Parse(content.Reader())
	if err != nil {
		return nil, err
	}
	details, err := json.Marshal(c)
	return &incoming{ref: ref, content: content, details: details, texts: textValues(c), refs: threadRefs(c)}, err
}

func (s *Store) readBlob(ctx context.Context, ref blob.Ref) (*incoming, error) {
	var version int
	var stored []byte
	err := s.db.QueryRowContext(ctx, "SELECT size, content_version, content FROM blobs WHERE hash = ?", ref.ID[:]).Scan(&ref.Size, &version, &stored)
	if err != nil {
		return nil, fmt.Errorf("blob %s: %w", ref.ID, notFound(err))
	}
	c, err := s.content(ctx, ref.ID, version, stored)
	if err != nil {
		return nil, fmt.Errorf("blob %s: %w", ref.ID, err)
	}
	return &incoming{ref: ref, texts: textValues(c), refs: threadRefs(c)}, nil
}

// insertMessage adds the rows of a message that was checked and counted.
func insertMessage(ctx context.Context, tx *sql.Tx, account, modseq, thread uint64, m *incoming, receivedAt time.Time,
	flags Flags, keywords string, mailboxes []uint64) (uint64, error) {
	receivedAt = receivedAt.UTC().Truncate(time.Millisecond)
	var before threads
	if thread != modseq { // otherwise it is the first message of it
		var err error
		if before, err = threadsOf(ctx, tx, account, []uint64{thread}); err != nil {
			return 0, err
		}
	}
	id, err := insert(ctx, tx, "INSERT INTO messages (account_id, blob_hash, size, received_at, flags, keywords, created_modseq, modseq, thread_id, "+
		strings.Join(textColumns, ", ")+") VALUES ("+marks(9+len(textColumns), "?")+")",
		append([]any{account, m.ref.ID[:], m.ref.Size, receivedAt, flags, keywords, modseq, modseq, thread}, m.texts...)...)
	if err != nil {
		return 0, err
	}
	unseen := (state{flags: flags}).unseen()
	after := before.clone()
	changes := counts{}
	for _, mailbox := range mailboxes {
		after.add(thread, mailbox, unseen)
		changes.add(mailbox, 1, unseen)
	}
	changes.addThreads(before, after)
	for _, mailbox := range mailboxes {
		c := changes[mailbox]
		delete(changes, mailbox)
		uid, err := next(ctx, tx, "UPDATE mailboxes SET uidnext = LAST_INSERT_ID(uidnext) + 1, "+countsUpdate+" WHERE id = ? AND account_id = ?",
			append(c.values(modseq), mailbox, account)...)
		if err != nil {
			return 0, fmt.Errorf("mailbox %d: %w", mailbox, err)
		}
		if _, err := tx.ExecContext(ctx, insertMailboxMessage+"(?, ?, ?, ?, ?, ?, ?, ?)", mailbox, uid, id, modseq, thread, receivedAt, flags, keywords); err != nil {
			return 0, err
		}
	}
	// Another mailbox with the same thread can have an unseen one more.
	if err := changes.apply(ctx, tx, modseq); err != nil {
		return 0, err
	}
	return id, addThreadRefs(ctx, tx, account, thread, m.refs)
}

// Deliver puts a message that came in for several accounts in all of them, or in none: the
// sender gets one answer for the whole message, and sends it again to everybody when that
// is an error. It goes to the mailbox with the role, or to the inbox when an account has no
// mailbox with that role.
//
// forwards are messages to send on, with the same bytes; their Content and Blob are not used.
// They are stored together with the message, and their deliveries are for the queue, as those
// of AddOutgoing. There can be forwards without accounts.
//
// The quota is not looked at. Route did when the recipient was accepted, and by now the
// message cannot be refused for one of them.
func (s *Store) Deliver(ctx context.Context, accounts []uint64, role string, content *blob.Spool, receivedAt time.Time, forwards []NewOutgoing) (due []Due, err error) {
	// Always in the same order, so two deliveries never wait for each other.
	accounts = slices.Clone(accounts)
	slices.Sort(accounts)
	accounts = slices.Compact(accounts)
	var message *incoming
	addBlob := s.addBlob
	if len(accounts) > 0 {
		message, err = s.read(content)
	} else {
		addBlob = s.addOutgoingBlob
		message = &incoming{content: content}
		message.ref, err = content.Ref()
	}
	if err != nil {
		return nil, err
	}
	err = s.transaction(ctx, func(tx *sql.Tx) (err error) {
		due = nil
		stored, err := addBlob(ctx, tx, message)
		if err != nil {
			return fmt.Errorf("blob %s: %w", message.ref.ID, err)
		}
		defer func() {
			if failed := stored(); failed != nil && err == nil {
				err = fmt.Errorf("blob %s: %w", message.ref.ID, failed)
			}
		}()
		for _, account := range accounts {
			modseq, err := next(ctx, tx,
				"UPDATE accounts SET modseq = LAST_INSERT_ID(modseq + 1), used_bytes = used_bytes + ? WHERE id = ?", message.ref.Size, account)
			if err != nil {
				return fmt.Errorf("account %d: %w", account, err)
			}
			var mailbox, thread uint64
			expression, args := threadExpression(account, message.refs)
			if err := tx.QueryRowContext(ctx, "SELECT id, COALESCE("+expression+`, ?) FROM mailboxes WHERE account_id = ? AND role IN (?, 'inbox')
				ORDER BY role = ? DESC LIMIT 1`, append(args, modseq, account, role, role)...).Scan(&mailbox, &thread); err != nil {
				return fmt.Errorf("account %d: mailbox %s: %w", account, role, notFound(err))
			}
			if _, err := insertMessage(ctx, tx, account, modseq, thread, message, receivedAt, 0, "", []uint64{mailbox}); err != nil {
				return fmt.Errorf("account %d: %w", account, err)
			}
		}
		for _, f := range forwards {
			_, more, err := s.addOutgoingRows(ctx, tx, f, message.ref)
			if err != nil {
				return fmt.Errorf("forwarding for %s: %w", f.ForwardedFor, err)
			}
			due = append(due, more...)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	for _, account := range accounts {
		s.hub.Changed(account)
	}
	return due, nil
}

// FlagChange says which flags and keywords to add and which to remove.
type FlagChange struct {
	Add, Remove                 Flags
	AddKeywords, RemoveKeywords []string
}

const messageColumns = "m.id, m.blob_hash, m.size, m.thread_id, m.received_at, m.flags, m.keywords"

func (m *Message) scan(row interface{ Scan(...any) error }, more ...any) error {
	var hash []byte
	var keywords string
	if err := row.Scan(append([]any{&m.ID, &hash, &m.Blob.Size, &m.Thread, &m.ReceivedAt, &m.Flags, &keywords}, more...)...); err != nil {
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

// maxKeywords is how many characters the keywords of a message have together.
const maxKeywords = 1024

// CheckKeywords tells whether these can be keywords. That they are too many only shows once
// they are added to a message.
func CheckKeywords(keywords []string) error {
	if _, err := joinKeywords(keywords); err != nil && !errors.Is(err, ErrTooManyKeywords) {
		return err
	}
	return nil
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
	if len(joined) > maxKeywords {
		return "", ErrTooManyKeywords
	}
	return joined, nil
}
