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
	"github.com/gsid-nl/misiv-server/internal/db"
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
	// UID is the one it had on another mail server, in its only mailbox: at least the next one
	// there. 0 is the next one.
	UID uint32
	// File is a file in a maildir of Dovecot that Content is a copy of, with CRLF: the blob store
	// gets the file itself instead, see blob.Disk.AdoptLF.
	File string
}

// Added is a message that was added.
type Added struct {
	ID, Thread uint64
	Blob       blob.Ref
	// UID is the one in the mailbox with the highest ID, so in the only one there is.
	UID uint32
}

// AddMessage puts a message in an account, with the next UID in each of its mailboxes.
func (s *Store) AddMessage(ctx context.Context, account uint64, m NewMessage) (Added, error) {
	added, err := s.AddMessages(ctx, account, []NewMessage{m})
	if err != nil {
		return Added{}, err
	}
	return added[0], nil
}

// AddMessages puts messages in an account, all of them or none.
func (s *Store) AddMessages(ctx context.Context, account uint64, messages []NewMessage) ([]Added, error) {
	type adding struct {
		*incoming
		keywords  string
		mailboxes []uint64
	}
	list := make([]adding, len(messages))
	for i, m := range messages {
		keywords, err := joinKeywords(m.Keywords)
		if err != nil {
			return nil, err
		}
		if m.Flags&^allFlags != 0 {
			return nil, fmt.Errorf("flags %b: %w", m.Flags, ErrInvalid)
		}
		mailboxes := slices.Clone(m.Mailboxes)
		slices.Sort(mailboxes)
		mailboxes = slices.Compact(mailboxes)
		if len(mailboxes) == 0 || m.UID != 0 && len(mailboxes) != 1 {
			return nil, fmt.Errorf("a message without a mailbox, or with a UID in more than one: %w", ErrInvalid)
		}
		var incoming *incoming
		if m.Content != nil {
			incoming, err = s.read(m.Content)
		} else {
			incoming, err = s.readBlob(ctx, m.Blob)
		}
		if err != nil {
			return nil, err
		}
		incoming.early = true
		if m.File != "" {
			if err := s.adoptFile(m.File, incoming); err != nil {
				return nil, err
			}
		}
		list[i] = adding{incoming, keywords, mailboxes}
	}
	if slices.ContainsFunc(messages, func(m NewMessage) bool { return m.File != "" }) {
		if err := s.SyncAdopted(); err != nil {
			return nil, err
		}
	}
	added, modseqs := make([]Added, len(list)), make([]uint64, len(list))
	err := s.transaction(ctx, func(tx *sql.Tx) (err error) {
		var waiting []func() error
		defer func() {
			for i, stored := range waiting {
				if failed := stored(); failed != nil && err == nil {
					err = fmt.Errorf("blob %s: %w", list[i].ref.ID, failed)
				}
			}
		}()
		// All blobs come before the account, see holdBlob.
		for _, m := range list {
			stored, err := s.addBlob(blob.ForAccount(ctx, account), tx, m.incoming)
			if err != nil {
				return fmt.Errorf("blob %s: %w", m.ref.ID, err)
			}
			waiting = append(waiting, stored)
		}
		for i, m := range list {
			size := m.ref.Size
			modseq, err := s.next(ctx, tx, `UPDATE accounts SET modseq = LAST_INSERT_ID(modseq + 1), used_bytes = used_bytes + ?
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
			var thread uint64
			expression, args := threadExpression(account, m.refs)
			if err := tx.QueryRowContext(ctx, "SELECT COALESCE("+expression+", ?)", append(args, modseq)...).Scan(&thread); err != nil {
				return err
			}
			if want := messages[i].UID; want != 0 {
				if err := takeUID(ctx, tx, account, m.mailboxes[0], want); err != nil {
					return err
				}
			}
			id, uid, err := s.insertMessage(ctx, tx, account, modseq, thread, m.incoming, messages[i].ReceivedAt, messages[i].Flags, m.keywords, m.mailboxes)
			if err != nil {
				return err
			}
			added[i], modseqs[i] = Added{ID: id, Thread: thread, Blob: m.ref, UID: uid}, modseq
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	for _, m := range list {
		if failed := m.safe(); failed != nil && err == nil {
			err = fmt.Errorf("blob %s: %w", m.ref.ID, failed)
		}
	}
	s.changed(ctx, account, modseqs...)
	return added, err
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
	// parsed is what details was made from.
	parsed *message.Content
	// early: the transaction that adds it can commit before its bytes are safe, see placeBlob.
	// Then synced is set, and safe must be called after the commit.
	early  bool
	synced func() error
	// placed: its bytes are a blob already, see placeQueued. Otherwise they go to the blob store in the
	// transaction. record puts its place in the database, in the transaction; nil when there is none.
	placed bool
	record func(context.Context, *sql.Tx) error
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
	return &incoming{ref: ref, content: content, details: details, texts: textValues(c), refs: threadRefs(c), parsed: c}, err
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

// insertMessage adds the rows of a message that was checked and counted. uid is the one in
// the last of its mailboxes.
func (s *Store) insertMessage(ctx context.Context, tx *sql.Tx, account, modseq, thread uint64, m *incoming, receivedAt time.Time,
	flags Flags, keywords string, mailboxes []uint64) (id uint64, uid uint32, err error) {
	receivedAt = receivedAt.UTC().Truncate(time.Millisecond)
	var before threads
	if thread != modseq { // otherwise it is the first message of it
		if before, err = threadsOf(ctx, tx, account, []uint64{thread}); err != nil {
			return 0, 0, err
		}
	}
	id, err = s.insert(ctx, tx, "INSERT INTO messages (account_id, blob_hash, size, received_at, flags, keywords, created_modseq, modseq, thread_id, "+
		strings.Join(textColumns, ", ")+") VALUES ("+marks(9+len(textColumns), "?")+")",
		append([]any{account, m.ref.ID[:], m.ref.Size, receivedAt, flags, keywords, modseq, modseq, thread}, m.texts...)...)
	if err != nil {
		return 0, 0, err
	}
	unseen := (state{flags: flags}).unseen()
	after := before.clone()
	changes := counts{}
	for _, mailbox := range mailboxes {
		after.add(thread, mailbox, unseen)
		changes.add(mailbox, 1, flags, m.ref.Size)
	}
	changes.addThreads(before, after)
	for _, mailbox := range mailboxes {
		c := changes[mailbox]
		delete(changes, mailbox)
		given, err := s.next(ctx, tx, "UPDATE mailboxes SET uidnext = LAST_INSERT_ID(uidnext + 1), "+countsUpdate+" WHERE id = ? AND account_id = ?",
			append(c.values(modseq), mailbox, account)...)
		if err != nil {
			return 0, 0, fmt.Errorf("mailbox %d: %w", mailbox, err)
		}
		uid = uint32(given - 1)
		if _, err := tx.ExecContext(ctx, insertMailboxMessage+"(?, ?, ?, ?, ?, ?, ?, ?)", mailbox, uid, id, modseq, thread, receivedAt, flags, keywords); err != nil {
			return 0, 0, err
		}
	}
	// Another mailbox with the same thread can have an unseen one more.
	if err := changes.apply(ctx, tx, modseq); err != nil {
		return 0, 0, err
	}
	return id, uid, s.addThreadRefs(ctx, tx, account, thread, m.refs)
}

// Arrival is what Deliver did.
type Arrival struct {
	// Due are the deliveries of what is sent on, for the queue.
	Due []Due
	// Junk are the accounts whose own filter takes the message for spam, with how sure it is
	// (from 0 to 1). It is in their Junk, and is not forwarded for them.
	Junk map[uint64]float64
}

// Deliver puts a message that came in for several accounts in all of them, or in none: the
// sender gets one answer for the whole message, and sends it again to everybody when that
// is an error. It goes to the mailbox with the role, or to the inbox when an account has no
// mailbox with that role. What goes to the inbox is first shown to the filter of the account,
// which lets through what comes from somebody the account wrote to.
//
// forwards are messages to send on, with the same bytes; their Content and Blob are not used.
// They are stored together with the message, and their deliveries are for the queue, as those
// of AddOutgoing. There can be forwards without accounts.
//
// The quota is not looked at. Route did when the recipient was accepted, and by now the
// message cannot be refused for one of them.
func (s *Store) Deliver(ctx context.Context, to Route, role string, content *blob.Spool, receivedAt time.Time, forwards []NewOutgoing) (Arrival, error) {
	return s.deliver(ctx, to, role, content, receivedAt, forwards, nil, "", false)
}

// deliver is Deliver. queued is the name of the file in the queue folder that the message comes
// from, where it was judged already (junk says how); empty for another message. adopted: its file
// is a blob already.
func (s *Store) deliver(ctx context.Context, to Route, role string, content *blob.Spool, receivedAt time.Time, forwards []NewOutgoing,
	junk map[uint64]float64, queuedAs string, adopted bool) (Arrival, error) {
	queued := queuedAs != ""
	forwards = slices.Clone(forwards)
	for i := range forwards {
		if err := s.number(ctx, &forwards[i]); err != nil {
			return Arrival{}, err
		}
	}
	// Always in the same order, so two deliveries never wait for each other.
	accounts := slices.Clone(to.Accounts)
	slices.Sort(accounts)
	accounts = slices.Compact(accounts)
	var message *incoming
	var err error
	var out Arrival
	addBlob := s.addBlob
	if len(accounts) > 0 {
		message, err = s.read(content)
	} else {
		addBlob = s.addOutgoingBlob
		message = &incoming{content: content}
		message.ref, err = content.Ref()
	}
	if err != nil {
		return Arrival{}, err
	}
	message.early = !queued
	if queued {
		owner := ctx
		if len(accounts) > 0 {
			owner = blob.ForAccount(ctx, accounts[0])
		}
		if err := s.placeQueued(owner, message, adopted); err != nil {
			return Arrival{}, err
		}
	}
	if role == RoleInbox {
		if queued {
			out.Junk = junk
		} else if out.Junk, _, err = s.judge(ctx, to, accounts, message); err != nil {
			return Arrival{}, err
		}
		forwards = withoutJunk(forwards, to.Forwards, out.Junk)
	}
	err = s.transaction(ctx, func(tx *sql.Tx) (err error) {
		out.Due = nil
		if queued {
			if _, err := tx.ExecContext(ctx, "INSERT INTO queue_taken (name) VALUES (?)", queuedAs); db.IsDuplicate(err) {
				return fmt.Errorf("queue file %s: %w", queuedAs, ErrExists)
			} else if err != nil {
				return err
			}
		}
		owner := ctx
		if len(accounts) > 0 {
			owner = blob.ForAccount(ctx, accounts[0])
		}
		stored, err := addBlob(owner, tx, message)
		if err != nil {
			return fmt.Errorf("blob %s: %w", message.ref.ID, err)
		}
		defer func() {
			if failed := stored(); failed != nil && err == nil {
				err = fmt.Errorf("blob %s: %w", message.ref.ID, failed)
			}
		}()
		roleOf := func(account uint64) string {
			if _, junk := out.Junk[account]; junk {
				return RoleJunk
			}
			return role
		}
		plain := accounts
		if len(to.Places) > 0 {
			plain = slices.DeleteFunc(slices.Clone(accounts), func(account uint64) bool { _, placed := to.Places[account]; return placed })
			for _, account := range accounts {
				if p, placed := to.Places[account]; placed && !p.Discard {
					if err := s.placeFor(ctx, tx, account, p, message, receivedAt, roleOf(account)); err != nil {
						return err
					}
				}
			}
		}
		if len(plain) > 1 {
			if err := s.insertForAll(ctx, tx, plain, roleOf, message, receivedAt); err != nil {
				return err
			}
		} else if len(plain) == 1 {
			account := plain[0]
			modseq, err := s.next(ctx, tx,
				"UPDATE accounts SET modseq = LAST_INSERT_ID(modseq + 1), used_bytes = used_bytes + ? WHERE id = ? AND removed_at IS NULL", message.ref.Size, account)
			if err != nil {
				return fmt.Errorf("account %d: %w", account, err)
			}
			role := roleOf(account)
			var mailbox, thread uint64
			expression, args := threadExpression(account, message.refs)
			if err := tx.QueryRowContext(ctx, "SELECT id, COALESCE("+expression+`, ?) FROM mailboxes WHERE account_id = ? AND role IN (?, 'inbox')
				ORDER BY role = ? DESC LIMIT 1`, append(args, modseq, account, role, role)...).Scan(&mailbox, &thread); err != nil {
				return fmt.Errorf("account %d: mailbox %s: %w", account, role, notFound(err))
			}
			if _, _, err := s.insertMessage(ctx, tx, account, modseq, thread, message, receivedAt, 0, "", []uint64{mailbox}); err != nil {
				return fmt.Errorf("account %d: %w", account, err)
			}
		}
		if role == RoleInbox {
			away := slices.DeleteFunc(slices.Clone(to.Away), func(account uint64) bool { return roleOf(account) != RoleInbox || to.Places[account].Discard })
			if err := addMessagesWhileAway(ctx, tx, away, message.ref.ID); err != nil {
				return err
			}
		}
		if err := s.addSieved(ctx, tx, to, message.ref.ID); err != nil {
			return err
		}
		for _, f := range forwards {
			_, more, err := s.addOutgoingRows(ctx, tx, f, message.ref)
			if err != nil {
				return fmt.Errorf("forwarding for %s: %w", f.ForwardedFor, err)
			}
			out.Due = append(out.Due, more...)
		}
		return nil
	})
	if err != nil {
		return Arrival{}, err
	}
	if err := message.safe(); err != nil {
		return Arrival{}, fmt.Errorf("blob %s: %w", message.ref.ID, err)
	}
	for _, account := range accounts {
		s.hub.Changed(account)
	}
	return out, nil
}

// withoutJunk leaves out what would be sent on for an account that takes it for spam.
func withoutJunk(forwards []NewOutgoing, from []Forward, junk map[uint64]float64) []NewOutgoing {
	if len(junk) == 0 {
		return forwards
	}
	return slices.DeleteFunc(slices.Clone(forwards), func(o NewOutgoing) bool {
		return slices.ContainsFunc(from, func(f Forward) bool {
			_, is := junk[f.Account]
			return is && f.Address.String() == o.ForwardedFor
		})
	})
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
