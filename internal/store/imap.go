// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"maps"
	"math"
	"slices"
	"strings"
	"time"

	"github.com/gsid-nl/misiv-server/internal/blob"
	"github.com/gsid-nl/misiv-server/internal/message"
	"github.com/gsid-nl/misiv-server/internal/uidset"
)

// IMAP names a message by its mailbox and its UID there, and knows one thing that JMAP may
// not see: \Deleted, which a message keeps until somebody expunges it. Such a message is in
// deleted_messages instead of mailbox_messages. For JMAP it left the mailbox; when it was in
// no other one it is destroyed, and it is created again when it loses \Deleted.

// AllUIDs is every message of a mailbox.
var AllUIDs = uidset.Set{{First: 1, Last: math.MaxUint32}}

// MailboxMessage is a message as it is in a mailbox.
type MailboxMessage struct {
	UID uint32
	// ModSeq is the one of the message in this mailbox.
	Message
	// Deleted: it has \Deleted.
	Deleted bool

	version int
	content []byte
}

// OpenMailbox is a mailbox with what is in it.
type OpenMailbox struct {
	Mailbox
	// UIDs are all its messages, also the ones with \Deleted.
	UIDs uidset.Set
	// ReadAt is the state of the account before this was read: MailboxChanges goes on from
	// there. HighestModSeq is of the last change in this mailbox up to then.
	ReadAt, HighestModSeq uint64
}

// OpenMailbox opens a mailbox of an account.
func (s *Store) OpenMailbox(ctx context.Context, account, id uint64) (OpenMailbox, error) {
	var m OpenMailbox
	state, err := s.State(ctx, account)
	if err != nil {
		return m, err
	}
	m.ReadAt = state.ModSeq
	if err := m.scan(s.db.QueryRowContext(ctx, "SELECT "+mailboxColumns+" FROM mailboxes WHERE id = ? AND account_id = ?", id, account)); err != nil {
		return m, notFound(err)
	}
	if m.HighestModSeq, err = s.HighestModSeq(ctx, account, id); err != nil {
		return m, err
	}
	m.HighestModSeq = min(m.HighestModSeq, m.ReadAt)
	m.UIDs, err = s.uids(ctx, m.Mailbox)
	return m, err
}

// uids gives the UIDs in a mailbox that was read a moment ago. Every UID below uidnext is in
// the mailbox or is expunged, so the shorter of the two lists is read. What changed since
// the mailbox was read is in MailboxChanges after it.
func (s *Store) uids(ctx context.Context, m Mailbox) (uidset.Set, error) {
	given, here := int(m.UIDNext)-1, m.Total+m.Deleted
	if given == 0 {
		return nil, nil
	}
	all := uidset.Set{{First: 1, Last: m.UIDNext - 1}}
	if here == given {
		return all, nil
	}
	if given-here <= here {
		expunged, err := s.uidList(ctx, "SELECT uid FROM expunged_uids WHERE mailbox_id = ? AND uid < ? ORDER BY uid", m.ID, m.UIDNext)
		if err != nil {
			return nil, err
		}
		if expunged.Len() < given-here {
			// After the others, because ForgetOldHistory takes them from there to here.
			old, err := s.oldExpunged(ctx, s.db, m.ID, "")
			if err != nil {
				return nil, err
			}
			expunged = uidset.Of(slices.Concat(expunged, old.uids)...)
		}
		// Otherwise something was expunged just now.
		if expunged.Len() == given-here {
			return all.Without(expunged), nil
		}
	}
	return s.uidList(ctx, `SELECT uid FROM mailbox_messages WHERE mailbox_id = ? AND uid < ?
		UNION ALL SELECT uid FROM deleted_messages WHERE mailbox_id = ? AND uid < ? ORDER BY uid`, m.ID, m.UIDNext, m.ID, m.UIDNext)
}

// uidList reads a list of UIDs that is in order.
func (s *Store) uidList(ctx context.Context, query string, args ...any) (uidset.Set, error) {
	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	var list uidset.Set
	err = scanAll(rows, func() error {
		var uid uint32
		err := rows.Scan(&uid)
		list.Add(uid)
		return err
	})
	return list, err
}

// highestModSeq is SQL for the MODSEQ of the last change in the mailbox b.
const highestModSeq = `GREATEST(b.created_modseq,
	COALESCE((SELECT MAX(modseq) FROM mailbox_messages WHERE mailbox_id = b.id), 0),
	COALESCE((SELECT MAX(modseq) FROM deleted_messages WHERE mailbox_id = b.id), 0),
	COALESCE((SELECT MAX(modseq) FROM expunged_uids WHERE mailbox_id = b.id), 0),
	COALESCE((SELECT modseq FROM expunged_sets WHERE mailbox_id = b.id), 0))`

// HighestModSeq gives the MODSEQ of the last change in a mailbox.
func (s *Store) HighestModSeq(ctx context.Context, account, mailbox uint64) (modseq uint64, err error) {
	err = s.db.QueryRowContext(ctx, "SELECT "+highestModSeq+" FROM mailboxes b WHERE b.id = ? AND b.account_id = ?", mailbox, account).Scan(&modseq)
	return modseq, notFound(err)
}

// HighestModSeqs gives that of every mailbox of an account.
func (s *Store) HighestModSeqs(ctx context.Context, account uint64) (map[uint64]uint64, error) {
	rows, err := s.db.QueryContext(ctx, "SELECT b.id, "+highestModSeq+" FROM mailboxes b WHERE b.account_id = ?", account)
	if err != nil {
		return nil, err
	}
	all := map[uint64]uint64{}
	err = scanAll(rows, func() error {
		var mailbox, modseq uint64
		err := rows.Scan(&mailbox, &modseq)
		all[mailbox] = modseq
		return err
	})
	return all, err
}

// MailboxChanges is what changed in a mailbox.
type MailboxChanges struct {
	// ModSeq is the state of the account up to which this is complete.
	ModSeq uint64
	// Changed are the messages that are new or have other flags, in the order of their UIDs.
	// They are as with FlagsOnly.
	Changed []MailboxMessage
	// Expunged are the UIDs that are gone. After a state of long ago they can be more than those
	// that went since then (RFC 7162, 3.2.10.1 allows it).
	Expunged uidset.Set
}

// MailboxChanges gives what changed in a mailbox after a state. A change that is made while
// it reads can be in it, and is given again the next time. ErrNotFound: the mailbox is gone.
func (s *Store) MailboxChanges(ctx context.Context, account, mailbox, since uint64) (MailboxChanges, error) {
	var c MailboxChanges
	state, err := s.State(ctx, account)
	// Mostly nothing changed, and then this is all: removing the mailbox is a change too.
	if c.ModSeq = state.ModSeq; err != nil || c.ModSeq <= since {
		return c, err
	}
	var one int
	if err := s.db.QueryRowContext(ctx, "SELECT 1 FROM mailboxes WHERE id = ? AND account_id = ?", mailbox, account).Scan(&one); err != nil {
		return c, notFound(err)
	}
	// One statement sees one state, so a message is in only one of them.
	// The sets come first, which gives the column of their uids its type in PostgreSQL.
	rows, err := s.db.QueryContext(ctx, `SELECT 3 AS place, 0 AS uid, 0 AS flags, '' AS keywords, uids, modseq FROM expunged_sets WHERE mailbox_id = ? AND modseq > ?
		UNION ALL SELECT 0, uid, flags, keywords, '', modseq FROM mailbox_messages WHERE mailbox_id = ? AND modseq > ?
		UNION ALL SELECT 1, uid, flags, keywords, '', modseq FROM deleted_messages WHERE mailbox_id = ? AND modseq > ?
		UNION ALL SELECT 2, uid, 0, '', '', modseq FROM expunged_uids WHERE mailbox_id = ? AND modseq > ?`, mailbox, since, mailbox, since, mailbox, since, mailbox, since)
	if err != nil {
		return c, err
	}
	var expunged []uidset.Range
	if err := scanAll(rows, func() error {
		var place int
		var m MailboxMessage
		var keywords string
		var uids []byte
		if err := rows.Scan(&place, &m.UID, &m.Flags, &keywords, &uids, &m.ModSeq); err != nil {
			return err
		}
		switch place {
		case 2:
			expunged = append(expunged, uidset.Range{First: m.UID, Last: m.UID})
			return nil
		case 3:
			old, err := uidset.Unpack(uids)
			expunged = append(expunged, old...)
			return err
		}
		m.Keywords, m.Deleted = strings.Fields(keywords), place == 1
		c.Changed = append(c.Changed, m)
		return nil
	}); err != nil {
		return c, err
	}
	slices.SortFunc(c.Changed, func(a, b MailboxMessage) int { return int(int64(a.UID) - int64(b.UID)) })
	c.Expunged = uidset.Of(expunged...)
	return c, nil
}

// Detail is how much MailboxMessages reads of each message.
type Detail int

const (
	// FlagsOnly is the UID, the flags, the keywords and the MODSEQ.
	FlagsOnly Detail = iota
	// WithMessage is all fields.
	WithMessage
	// WithContent is that and what MessageContent needs.
	WithContent
)

// maxRanges is how many ranges of UIDs go in one statement.
const maxRanges = 200

// uidCondition is SQL for the UIDs in a set.
func uidCondition(uids uidset.Set) (string, []any) {
	parts := make([]string, len(uids))
	args := make([]any, 0, 2*len(uids))
	for i, r := range uids {
		if r.First == r.Last {
			parts[i] = "t.uid = ?"
			args = append(args, r.First)
			continue
		}
		parts[i] = "t.uid BETWEEN ? AND ?"
		args = append(args, r.First, r.Last)
	}
	return "(" + strings.Join(parts, " OR ") + ")", args
}

// ownMailbox is SQL for a mailbox, when it is one of the account.
const ownMailbox = "(SELECT id FROM mailboxes WHERE id = ? AND account_id = ?)"

// MailboxMessages reads messages of a mailbox: at most limit, in the order of their UIDs. deleted selects the ones with \Deleted, and
// otherwise it gives only those without. When it gives fewer than limit there are no more.
func (s *Store) MailboxMessages(ctx context.Context, account, mailbox uint64, uids uidset.Set, deleted bool, detail Detail, limit int) ([]MailboxMessage, error) {
	table, columns, join, hash := "mailbox_messages t", "t.uid, t.flags, t.keywords, t.modseq", "", "t.blob_hash"
	own, owner := "t.mailbox_id = "+ownMailbox, "t.account_id"
	if deleted {
		table = "deleted_messages t"
	}
	if detail >= WithMessage {
		columns += ", t.message_id, t.thread_id, t.received_at"
		if deleted {
			columns += ", t.size, t.blob_hash"
		} else {
			columns += ", m.size, m.blob_hash"
			join, hash, owner = " JOIN messages m ON m.id = t.message_id", "m.blob_hash", "m.account_id"
		}
		// Reading one message happens all the time, and this is less work for the database.
		own = "t.mailbox_id = ? AND " + owner + " = ?"
	}
	if detail >= WithContent {
		columns += ", b.content_version, b.content"
		join += " JOIN blobs b ON b.hash = " + hash
	}
	var list []MailboxMessage
	for part := range slices.Chunk(uids, maxRanges) {
		condition, args := uidCondition(part)
		rows, err := s.find(ctx, len(part) == 1, "SELECT "+columns+" FROM "+table+join+" WHERE "+own+" AND "+condition+" ORDER BY t.uid LIMIT ?",
			append(append([]any{mailbox, account}, args...), limit-len(list))...)
		if err != nil {
			return nil, err
		}
		if err := scanAll(rows, func() error {
			m := MailboxMessage{Deleted: deleted}
			var keywords string
			var blobHash sql.RawBytes
			into := []any{&m.UID, &m.Flags, &keywords, &m.ModSeq, &m.ID, &m.Thread, &m.ReceivedAt, &m.Blob.Size, &blobHash, &m.version, &m.content}
			if err := rows.Scan(into[:[]int{4, 9, 11}[detail]]...); err != nil {
				return err
			}
			copy(m.Blob.ID[:], blobHash)
			m.Keywords = strings.Fields(keywords)
			list = append(list, m)
			return nil
		}); err != nil {
			return nil, err
		}
		if len(list) == limit {
			break
		}
	}
	return list, nil
}

// MessageContent gives what a message says about itself, of one that was read WithContent.
func (s *Store) MessageContent(ctx context.Context, m MailboxMessage) (*message.Content, error) {
	return s.content(ctx, m.Blob.ID, m.version, m.content)
}

// deletedMessage is a row of deleted_messages.
type deletedMessage struct {
	row
	mailbox uint64
	uid     uint32
	modseq  uint64
}

// deletedIn gives the messages with \Deleted in a mailbox, while its account is locked.
func deletedIn(ctx context.Context, tx *sql.Tx, mailbox uint64, uids uidset.Set) ([]deletedMessage, error) {
	var list []deletedMessage
	for part := range slices.Chunk(uids, maxRanges) {
		condition, args := uidCondition(part)
		rows, err := tx.QueryContext(ctx, `SELECT uid, message_id, modseq, blob_hash, size, thread_id, received_at, flags, keywords FROM deleted_messages t
			WHERE mailbox_id = ? AND `+condition+" ORDER BY uid", append([]any{mailbox}, args...)...)
		if err != nil {
			return nil, err
		}
		if err := scanAll(rows, func() error {
			m := deletedMessage{mailbox: mailbox}
			err := rows.Scan(&m.uid, &m.id, &m.modseq, &m.hash, &m.size, &m.thread, &m.receivedAt, &m.flags, &m.keywords)
			list = append(list, m)
			return err
		}); err != nil {
			return nil, err
		}
	}
	return list, nil
}

// addDeleted adds rows of deleted_messages.
func addDeleted(ctx context.Context, tx *sql.Tx, account, modseq uint64, list []deletedMessage) error {
	for part := range slices.Chunk(list, chunk) {
		var args []any
		for _, m := range part {
			args = append(args, m.mailbox, m.uid, account, m.id, modseq, m.hash, m.size, m.thread, m.receivedAt, m.flags, m.keywords)
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO deleted_messages (mailbox_id, uid, account_id, message_id, modseq, blob_hash, size, thread_id, received_at, flags, keywords)
			VALUES `+marks(len(part), "(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)"), args...); err != nil {
			return err
		}
	}
	return nil
}

// removeDeleted expunges messages with \Deleted from a mailbox.
func (s *Store) removeDeleted(ctx context.Context, tx *sql.Tx, account, modseq, mailbox uint64, list []deletedMessage, totals counts) error {
	var size int64
	for part := range slices.Chunk(list, chunk) {
		var uids []uint32
		var hashes, ids []any
		sizes := map[uint64]int64{}
		for _, m := range part {
			uids, hashes = append(uids, m.uid), append(hashes, m.hash)
			totals.addDeleted(mailbox, -1, m.flags, m.size)
			sizes[m.id] = m.size
		}
		if err := takeDeleted(ctx, tx, mailbox, uids); err != nil {
			return err
		}
		if err := addExpunged(ctx, tx, mailbox, modseq, uids); err != nil {
			return err
		}
		if err := s.checkLater(ctx, tx, hashes); err != nil {
			return err
		}
		// A message that is still somewhere stays in the quota.
		for id := range sizes {
			ids = append(ids, id)
		}
		in := " IN (" + marks(len(ids), "?") + ")"
		kept, err := knownIDs(ctx, tx, "SELECT id FROM messages WHERE id"+in+" UNION SELECT message_id FROM deleted_messages WHERE message_id"+in, append(ids, ids...)...)
		if err != nil {
			return err
		}
		for id, n := range sizes {
			if !kept[id] {
				size += n
			}
		}
	}
	_, err := tx.ExecContext(ctx, "UPDATE accounts SET used_bytes = used_bytes - ? WHERE id = ?", size, account)
	return err
}

// takeDeleted removes rows of deleted_messages.
func takeDeleted(ctx context.Context, tx *sql.Tx, mailbox uint64, uids []uint32) error {
	for part := range slices.Chunk(uids, chunk) {
		if _, err := tx.ExecContext(ctx, "DELETE FROM deleted_messages WHERE mailbox_id = ? AND uid IN ("+marks(len(part), "?")+")",
			append([]any{mailbox}, values(part)...)...); err != nil {
			return err
		}
	}
	return nil
}

// Expunge removes the messages with \Deleted from a mailbox. One that is in no other mailbox
// is gone then. modseq is the one of this change, or 0 when there was nothing to remove.
func (s *Store) Expunge(ctx context.Context, account, mailbox uint64, uids uidset.Set) (expunged uidset.Set, modseq uint64, err error) {
	err = s.change(ctx, account, func(tx *sql.Tx, now uint64) error {
		expunged, modseq = nil, 0
		if err := checkMailbox(ctx, tx, account, mailbox); err != nil {
			return err
		}
		list, err := deletedIn(ctx, tx, mailbox, uids)
		if err != nil {
			return err
		}
		if len(list) == 0 {
			return errUnchanged
		}
		for _, m := range list {
			expunged.Add(m.uid)
		}
		modseq = now
		totals := counts{}
		if err := s.removeDeleted(ctx, tx, account, modseq, mailbox, list, totals); err != nil {
			return err
		}
		return totals.apply(ctx, tx, modseq)
	})
	return expunged, modseq, err
}

// checkMailbox returns ErrNotFound for a mailbox that is not in the account.
func checkMailbox(ctx context.Context, tx *sql.Tx, account, mailbox uint64) error {
	var one int
	err := tx.QueryRowContext(ctx, "SELECT 1 FROM mailboxes WHERE id = ? AND account_id = ?", mailbox, account).Scan(&one)
	if err = notFound(err); err != nil {
		return fmt.Errorf("mailbox %d: %w", mailbox, err)
	}
	return nil
}

// liveMessage is a message without \Deleted in a mailbox.
type liveMessage struct {
	uid    uint32
	id     uint64
	modseq uint64
}

// liveIn gives the messages without \Deleted in a mailbox, while its account is locked.
func liveIn(ctx context.Context, tx *sql.Tx, mailbox uint64, uids uidset.Set) (list []liveMessage, ids []uint64, err error) {
	for part := range slices.Chunk(uids, maxRanges) {
		condition, args := uidCondition(part)
		rows, err := tx.QueryContext(ctx, "SELECT uid, message_id, modseq FROM mailbox_messages t WHERE mailbox_id = ? AND "+condition+" ORDER BY uid",
			append([]any{mailbox}, args...)...)
		if err != nil {
			return nil, nil, err
		}
		if err := scanAll(rows, func() error {
			var m liveMessage
			err := rows.Scan(&m.uid, &m.id, &m.modseq)
			list, ids = append(list, m), append(ids, m.id)
			return err
		}); err != nil {
			return nil, nil, err
		}
	}
	return list, ids, nil
}

// MailboxFlags is a change of flags as IMAP does it, with \Deleted.
type MailboxFlags struct {
	FlagChange
	// Replace: what is added is all the messages have after it.
	Replace bool
	// AddDeleted and RemoveDeleted are for \Deleted. Replace without AddDeleted removes it.
	AddDeleted, RemoveDeleted bool
	// UnchangedSince is the highest MODSEQ a message may have to be changed, or nil.
	UnchangedSince *uint64
}

// FlagResult is what became of a change of flags.
type FlagResult struct {
	// Messages are as they are after it, with the fields of FlagsOnly, in the order of their
	// UIDs. They are also in it when nothing changed of them.
	Messages []MailboxMessage
	// Modified are the ones that did not change because of UnchangedSince.
	Modified uidset.Set
}

// ChangeMailboxFlags changes the flags of messages in a mailbox. A UID that is not there
// (any more) is skipped.
func (s *Store) ChangeMailboxFlags(ctx context.Context, account, mailbox uint64, uids uidset.Set, c MailboxFlags) (FlagResult, error) {
	update := Update{FlagChange: c.FlagChange, ReplaceFlags: c.Replace}
	var result FlagResult
	err := s.change(ctx, account, func(tx *sql.Tx, modseq uint64) error {
		result = FlagResult{}
		if err := checkMailbox(ctx, tx, account, mailbox); err != nil {
			return err
		}
		live, ids, err := liveIn(ctx, tx, mailbox, uids)
		if err != nil {
			return err
		}
		deleted, err := deletedIn(ctx, tx, mailbox, uids)
		if err != nil {
			return err
		}
		undelete := !c.AddDeleted && (c.RemoveDeleted || c.Replace)
		if undelete {
			for _, m := range deleted {
				ids = append(ids, m.id)
			}
		}
		old, err := s.rows(ctx, tx, account, ids)
		if err != nil {
			return err
		}
		updates, totals := map[uint64]state{}, counts{}
		// report adds a message to the result, and tells whether it may change.
		report := func(uid uint32, modseq uint64) bool {
			if c.UnchangedSince != nil && modseq > *c.UnchangedSince {
				result.Modified = append(result.Modified, uidset.Range{First: uid, Last: uid})
				return false
			}
			return true
		}
		say := func(uid uint32, after state, deleted bool, modseq uint64) {
			result.Messages = append(result.Messages, MailboxMessage{
				UID: uid, Message: Message{Flags: after.flags, Keywords: strings.Fields(after.keywords), ModSeq: modseq}, Deleted: deleted,
			})
		}
		for _, m := range live {
			if !report(m.uid, m.modseq) {
				continue
			}
			before := old[m.id]
			after, err := update.apply(before.state, nil)
			if err != nil {
				return err
			}
			if c.AddDeleted {
				delete(after.mailboxes, mailbox)
				after.marked = []uint64{mailbox}
			} else if before.flags == after.flags && before.keywords == after.keywords {
				say(m.uid, after, false, m.modseq)
				continue
			}
			updates[m.id] = after
			say(m.uid, after, c.AddDeleted, modseq)
		}

		type content struct {
			flags    Flags
			keywords string
		}
		changed := map[content][]uint32{}
		var back []deletedMessage
		for _, m := range deleted {
			if !report(m.uid, m.modseq) {
				continue
			}
			after, err := update.apply(state{flags: m.flags, keywords: m.keywords, mailboxes: map[uint64]uint32{mailbox: m.uid}}, nil)
			if err != nil {
				return err
			}
			switch {
			case undelete:
				totals.addDeleted(mailbox, -1, m.flags, m.size)
				m.flags, m.keywords = after.flags, after.keywords
				back = append(back, m)
				say(m.uid, after, false, modseq)
			case after.flags != m.flags || after.keywords != m.keywords:
				totals.addDeleted(mailbox, -1, m.flags, m.size)
				totals.addDeleted(mailbox, 1, after.flags, m.size)
				key := content{after.flags, after.keywords}
				changed[key] = append(changed[key], m.uid)
				say(m.uid, after, true, modseq)
			default:
				say(m.uid, after, true, m.modseq)
			}
		}
		for key, uids := range changed {
			for part := range slices.Chunk(uids, chunk) {
				if _, err := tx.ExecContext(ctx, "UPDATE deleted_messages SET flags = ?, keywords = ?, modseq = ? WHERE mailbox_id = ? AND uid IN ("+marks(len(part), "?")+")",
					append([]any{key.flags, key.keywords, modseq, mailbox}, values(part)...)...); err != nil {
					return err
				}
			}
		}
		if err := s.bringBack(ctx, tx, account, modseq, back, update, old, updates); err != nil {
			return err
		}
		slices.SortFunc(result.Messages, func(a, b MailboxMessage) int { return int(int64(a.UID) - int64(b.UID)) })
		result.Modified = uidset.Of(result.Modified...)
		if len(updates) == 0 && len(changed) == 0 {
			return errUnchanged
		}
		_, err = s.apply(ctx, tx, account, modseq, old, updates, totals)
		return err
	})
	return result, err
}

// bringBack puts messages that lose \Deleted back in their mailbox, with the UID they have.
func (s *Store) bringBack(ctx context.Context, tx *sql.Tx, account, modseq uint64, list []deletedMessage, update Update, old map[uint64]*row, updates map[uint64]state) error {
	for _, m := range list {
		if err := takeDeleted(ctx, tx, m.mailbox, []uint32{m.uid}); err != nil {
			return err
		}
		after, known := updates[m.id]
		if before := old[m.id]; !known && before != nil {
			// It is in another mailbox as well, so the two become one message again.
			var err error
			if after, err = update.apply(before.state, nil); err != nil {
				return err
			}
			known = true
		}
		if _, here := after.mailboxes[m.mailbox]; known && !here {
			after.mailboxes[m.mailbox] = m.uid
			updates[m.id] = after
			continue
		}
		size := int64(0)
		if known {
			// JMAP put the same message in this mailbox again, so now there are two.
			m.id, size = 0, m.size
		}
		r, err := s.insertAgain(ctx, tx, account, modseq, m.row)
		if err != nil {
			return err
		}
		if size > 0 {
			if _, err := tx.ExecContext(ctx, "UPDATE accounts SET used_bytes = used_bytes + ? WHERE id = ?", size, account); err != nil {
				return err
			}
		}
		old[r.id] = r
		updates[r.id] = state{flags: r.flags, keywords: r.keywords, mailboxes: map[uint64]uint32{m.mailbox: m.uid}}
	}
	return nil
}

// insertAgain adds a message like one that the account has, or had. It is in no mailbox yet.
// It gets the ID of r, or a new one when that is 0. When its thread is gone, it gets in the one
// that a new message would get in.
func (s *Store) insertAgain(ctx context.Context, tx *sql.Tx, account, modseq uint64, r row) (*row, error) {
	var version int
	var stored []byte
	if err := tx.QueryRowContext(ctx, "SELECT content_version, content FROM blobs WHERE hash = ?", r.hash).Scan(&version, &stored); err != nil {
		return nil, err
	}
	c, _, err := s.readContent(ctx, blob.ID(r.hash), version, stored)
	if err != nil {
		return nil, err
	}
	refs, before := threadRefs(c), r.thread
	expression, refArgs := threadExpression(account, refs)
	var thread sql.NullInt64
	if err := tx.QueryRowContext(ctx, "SELECT COALESCE((SELECT m.thread_id FROM messages m WHERE m.account_id = ? AND m.thread_id = ? LIMIT 1), "+expression+")",
		append([]any{account, r.thread}, refArgs...)...).Scan(&thread); err != nil {
		return nil, err
	}
	r.thread = uint64(thread.Int64)
	if !thread.Valid {
		// Not modseq, because this change can bring back more than one thread.
		if r.thread, err = s.next(ctx, tx, "UPDATE accounts SET modseq = LAST_INSERT_ID(modseq + 1) WHERE id = ?", account); err != nil {
			return nil, err
		}
	}
	columns := "account_id, blob_hash, size, received_at, flags, keywords, created_modseq, modseq, thread_id, " + strings.Join(textColumns, ", ")
	args := append([]any{account, r.hash, r.size, r.receivedAt, r.flags, r.keywords, modseq, modseq, r.thread}, textValues(c)...)
	if r.id != 0 {
		if _, err := tx.ExecContext(ctx, "DELETE FROM destroyed WHERE account_id = ? AND kind = 'message' AND object_id = ?", account, r.id); err != nil {
			return nil, err
		}
		if _, err := tx.ExecContext(ctx, "INSERT INTO destroyed (account_id, kind, object_id, modseq, thread_id) VALUES (?, ?, ?, ?, ?)"+s.dialect.OnDuplicate("account_id, kind, object_id", "modseq = ?, thread_id = ?"),
			account, kindReturned, r.id, modseq, before, modseq, before); err != nil {
			return nil, err
		}
		columns, args = "id, "+columns, append([]any{r.id}, args...)
	}
	id, err := s.insert(ctx, tx, "INSERT INTO messages ("+columns+") VALUES ("+marks(len(args), "?")+")", args...)
	if err != nil {
		return nil, err
	}
	if r.id == 0 {
		r.id = id
	}
	r.state = state{flags: r.flags, keywords: r.keywords, mailboxes: map[uint64]uint32{}}
	return &r, s.addThreadRefs(ctx, tx, account, r.thread, refs)
}

// Copied is what CopyMessages did: the message with a UID in From has the UID at the same
// place in To in the other mailbox, which has this UIDVALIDITY.
type Copied struct {
	UIDValidity uint32
	From, To    []uint32
}

// CopyMessages puts messages of a mailbox in another one too, or with move in the other one
// instead. A message is then in both with the same flags, as in JMAP. When it is there
// already a second one is made, because IMAP counts on a new message. ErrNotFound is for
// the other mailbox.
func (s *Store) CopyMessages(ctx context.Context, account, from uint64, uids uidset.Set, to uint64, move bool) (Copied, error) {
	var result Copied
	err := s.change(ctx, account, func(tx *sql.Tx, modseq uint64) error {
		result = Copied{}
		if err := tx.QueryRowContext(ctx, "SELECT uidvalidity FROM mailboxes WHERE id = ? AND account_id = ?", to, account).Scan(&result.UIDValidity); err != nil {
			return notFound(err)
		}
		if err := checkMailbox(ctx, tx, account, from); err != nil {
			return err
		}
		live, ids, err := liveIn(ctx, tx, from, uids)
		if err != nil {
			return err
		}
		deleted, err := deletedIn(ctx, tx, from, uids)
		if err != nil {
			return err
		}
		if len(live)+len(deleted) == 0 {
			return errUnchanged
		}
		old, err := s.rows(ctx, tx, account, ids)
		if err != nil {
			return err
		}
		uid, err := s.reserveUIDs(ctx, tx, account, to, len(live)+len(deleted))
		if err != nil {
			return err
		}
		updates, totals := map[uint64]state{}, counts{}
		var more int64
		again := func(r row) error {
			r.id = 0
			made, err := s.insertAgain(ctx, tx, account, modseq, r)
			if err != nil {
				return err
			}
			old[made.id] = made
			updates[made.id] = state{flags: r.flags, keywords: r.keywords, mailboxes: map[uint64]uint32{to: uid}}
			more += r.size
			return nil
		}
		for i, j := 0, 0; i < len(live) || j < len(deleted); uid++ {
			result.To = append(result.To, uid)
			if i == len(live) || j < len(deleted) && deleted[j].uid < live[i].uid {
				result.From = append(result.From, deleted[j].uid)
				if err := again(deleted[j].row); err != nil {
					return err
				}
				j++
				continue
			}
			m := live[i]
			i++
			result.From = append(result.From, m.uid)
			r := old[m.id]
			after := state{flags: r.flags, keywords: r.keywords, mailboxes: maps.Clone(r.mailboxes)}
			if _, there := r.mailboxes[to]; !there {
				after.mailboxes[to] = uid
			} else if err := again(*r); err != nil {
				return err
			}
			if move {
				delete(after.mailboxes, from)
			}
			updates[m.id] = after
		}
		if more > 0 {
			if _, err := s.next(ctx, tx, `UPDATE accounts SET id = LAST_INSERT_ID(id), used_bytes = used_bytes + ?
				WHERE id = ? AND (quota_bytes IS NULL OR used_bytes + ? <= quota_bytes)`, more, account, more); err != nil {
				if errors.Is(err, ErrNotFound) {
					err = ErrOverQuota
				}
				return err
			}
		}
		if move && len(deleted) > 0 {
			if err := s.removeDeleted(ctx, tx, account, modseq, from, deleted, totals); err != nil {
				return err
			}
		}
		_, err = s.apply(ctx, tx, account, modseq, old, updates, totals)
		return err
	})
	return result, err
}

// nudged is how long WatchOthers waits after a nudge, for those that come with it.
const nudged = 20 * time.Millisecond

// WatchOthers looks for changes by other processes, which the hub cannot know of, until the
// context is done: every now and then it asks whether the accounts that somebody watches
// changed, and when nudge says that another process changed something.
func (s *Store) WatchOthers(ctx context.Context, every time.Duration, nudge <-chan struct{}) error {
	ticker := time.NewTicker(every)
	defer ticker.Stop()
	known := map[uint64]uint64{}
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-ticker.C:
		case <-nudge:
			// Many nudges at a time are one.
			select {
			case <-ctx.Done():
				return nil
			case <-time.After(nudged):
			}
		}
		now := map[uint64]uint64{}
		for part := range slices.Chunk(s.hub.Watched(), chunk) {
			rows, err := s.db.QueryContext(ctx, "SELECT id, modseq FROM accounts WHERE id IN ("+marks(len(part), "?")+")", values(part)...)
			if err == nil {
				err = scanAll(rows, func() error {
					var id, modseq uint64
					err := rows.Scan(&id, &modseq)
					now[id] = modseq
					return err
				})
			}
			if err != nil {
				// Those who watch find out for themselves that the database is away.
				break
			}
		}
		for id, modseq := range now {
			// Also the first time: it can have changed since it is watched.
			if last, ok := known[id]; !ok || last != modseq {
				s.hub.Changed(id)
			}
		}
		known = now
	}
}
