// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

package store

import (
	"context"
	"database/sql"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"
)

// state is what can change of a message that exists.
type state struct {
	flags    Flags
	keywords string
	// mailboxes are the mailboxes the message is in, with its UID in each. A UID of 0 is one
	// that still has to be given.
	mailboxes map[uint64]uint32
}

func (s state) unseen() bool { return s.flags&(Seen|Draft) == 0 }

// row is a message while its account is locked.
type row struct {
	id, thread uint64
	hash       []byte
	size       int64
	receivedAt time.Time
	state
}

// rows reads messages in the transaction of a change. The ones that are not there are not
// in the result.
func (s *Store) rows(ctx context.Context, tx *sql.Tx, account uint64, ids []uint64) (map[uint64]*row, error) {
	list := map[uint64]*row{}
	for part := range slices.Chunk(ids, chunk) {
		found, err := tx.QueryContext(ctx, "SELECT id, thread_id, blob_hash, size, received_at, flags, keywords FROM messages WHERE account_id = ? AND id IN ("+
			marks(len(part), "?")+")", append([]any{account}, values(part)...)...)
		if err != nil {
			return nil, err
		}
		if err := scanAll(found, func() error {
			r := &row{state: state{mailboxes: map[uint64]uint32{}}}
			if err := found.Scan(&r.id, &r.thread, &r.hash, &r.size, &r.receivedAt, &r.flags, &r.keywords); err != nil {
				return err
			}
			list[r.id] = r
			return nil
		}); err != nil {
			return nil, err
		}
		in, err := tx.QueryContext(ctx, "SELECT message_id, mailbox_id, uid FROM mailbox_messages WHERE message_id IN ("+marks(len(part), "?")+")", values(part)...)
		if err != nil {
			return nil, err
		}
		if err := scanAll(in, func() error {
			var id, mailbox uint64
			var uid uint32
			if err := in.Scan(&id, &mailbox, &uid); err != nil {
				return err
			}
			if r := list[id]; r != nil {
				r.mailboxes[mailbox] = uid
			}
			return nil
		}); err != nil {
			return nil, err
		}
	}
	return list, nil
}

// counts are the changes of the counts of mailboxes.
type counts map[uint64]*count

type count struct{ total, unseen, threads, unseenThreads int }

const countsUpdate = "total = total + ?, unseen = unseen + ?, total_threads = total_threads + ?, unseen_threads = unseen_threads + ?, counts_modseq = ?"

// values are those of countsUpdate.
func (c *count) values(modseq uint64) []any {
	return []any{c.total, c.unseen, c.threads, c.unseenThreads, modseq}
}

func (c counts) of(mailbox uint64) *count {
	if c[mailbox] == nil {
		c[mailbox] = &count{}
	}
	return c[mailbox]
}

// add counts messages that came in a mailbox, or with a total below 0 went from it.
func (c counts) add(mailbox uint64, total int, unseen bool) {
	c.of(mailbox).total += total
	if unseen {
		c[mailbox].unseen += total
	}
}

// addThreads counts what changed of threads.
func (c counts) addThreads(before, after threads) {
	for sign, list := range map[int]threads{-1: before, 1: after} {
		for _, t := range list {
			for mailbox := range t.mailboxes {
				c.of(mailbox).threads += sign
				if t.unseen {
					c[mailbox].unseenThreads += sign
				}
			}
		}
	}
}

func (c counts) apply(ctx context.Context, tx *sql.Tx, modseq uint64) error {
	for _, mailbox := range slices.Sorted(maps.Keys(c)) {
		if *c[mailbox] == (count{}) {
			continue
		}
		if _, err := tx.ExecContext(ctx, "UPDATE mailboxes SET "+countsUpdate+" WHERE id = ?", append(c[mailbox].values(modseq), mailbox)...); err != nil {
			return err
		}
	}
	return nil
}

// threads are where the messages of threads are, by the ID of the thread.
type threads map[uint64]*threadPlaces

type threadPlaces struct {
	mailboxes map[uint64]bool
	// unseen tells whether one of its messages is, in any mailbox.
	unseen bool
}

func (t threads) add(thread, mailbox uint64, unseen bool) {
	if t[thread] == nil {
		t[thread] = &threadPlaces{mailboxes: map[uint64]bool{}}
	}
	t[thread].mailboxes[mailbox] = true
	t[thread].unseen = t[thread].unseen || unseen
}

func (t threads) clone() threads {
	out := threads{}
	for id, places := range t {
		out[id] = &threadPlaces{maps.Clone(places.mailboxes), places.unseen}
	}
	return out
}

func threadsOf(ctx context.Context, tx *sql.Tx, account uint64, ids []uint64) (threads, error) {
	found := threads{}
	for part := range slices.Chunk(ids, chunk) {
		rows, err := tx.QueryContext(ctx, `SELECT DISTINCT m.thread_id, mm.mailbox_id, m.flags & ? = 0 FROM messages m JOIN mailbox_messages mm ON mm.message_id = m.id
			WHERE m.account_id = ? AND m.thread_id IN (`+marks(len(part), "?")+")", append([]any{Seen | Draft, account}, values(part)...)...)
		if err != nil {
			return nil, err
		}
		if err := scanAll(rows, func() error {
			var thread, mailbox uint64
			var unseen bool
			err := rows.Scan(&thread, &mailbox, &unseen)
			found.add(thread, mailbox, unseen)
			return err
		}); err != nil {
			return nil, err
		}
	}
	return found, nil
}

// apply brings messages from the state in the database to a new one, and tells whether
// anything changed. A message that is in no mailbox any more is gone. Statements are for as
// many messages as possible, because people select all of a mailbox and mark it as read.
func (s *Store) apply(ctx context.Context, tx *sql.Tx, account, modseq uint64, old map[uint64]*row, updates map[uint64]state) (bool, error) {
	type content struct {
		flags    Flags
		keywords string
	}
	changed := map[content][]uint64{}
	removed := map[uint64][]uint32{}
	added := map[uint64][]uint64{}
	var destroyed []*row
	totals := counts{}
	touched := map[uint64]bool{} // the threads whose counts can change

	for _, id := range slices.Sorted(maps.Keys(updates)) {
		before, after := old[id], updates[id]
		same := before.flags == after.flags && before.keywords == after.keywords
		for mailbox, uid := range before.mailboxes {
			if _, stays := after.mailboxes[mailbox]; stays {
				if before.unseen() != after.unseen() {
					totals.add(mailbox, -1, before.unseen())
					totals.add(mailbox, 1, after.unseen())
				}
				continue
			}
			same = false
			removed[mailbox] = append(removed[mailbox], uid)
			totals.add(mailbox, -1, before.unseen())
		}
		for mailbox := range after.mailboxes {
			if _, was := before.mailboxes[mailbox]; !was {
				same = false
				added[mailbox] = append(added[mailbox], id)
				totals.add(mailbox, 1, after.unseen())
			}
		}
		if same {
			continue
		}
		if before.unseen() != after.unseen() || !maps.EqualFunc(before.mailboxes, after.mailboxes, func(_, _ uint32) bool { return true }) {
			touched[before.thread] = true
		}
		if len(after.mailboxes) == 0 {
			destroyed = append(destroyed, before)
			continue
		}
		key := content{after.flags, after.keywords}
		changed[key] = append(changed[key], id)
	}
	if len(changed) == 0 && len(destroyed) == 0 {
		return false, nil
	}
	touchedThreads := slices.Sorted(maps.Keys(touched))
	threadsBefore, err := threadsOf(ctx, tx, account, touchedThreads)
	if err != nil {
		return false, err
	}

	for _, mailbox := range slices.Sorted(maps.Keys(removed)) {
		for part := range slices.Chunk(removed[mailbox], chunk) {
			var expunged []any
			for _, uid := range part {
				expunged = append(expunged, mailbox, uid, modseq)
			}
			if _, err := tx.ExecContext(ctx, "DELETE FROM mailbox_messages WHERE mailbox_id = ? AND uid IN ("+marks(len(part), "?")+")",
				append([]any{mailbox}, values(part)...)...); err != nil {
				return false, err
			}
			if _, err := tx.ExecContext(ctx, "INSERT INTO expunged_uids (mailbox_id, uid, modseq) VALUES "+marks(len(part), "(?, ?, ?)"), expunged...); err != nil {
				return false, err
			}
		}
	}
	for key, ids := range changed {
		for part := range slices.Chunk(ids, chunk) {
			args := append([]any{key.flags, key.keywords, modseq}, values(part)...)
			if _, err := tx.ExecContext(ctx, "UPDATE messages SET flags = ?, keywords = ?, modseq = ? WHERE id IN ("+marks(len(part), "?")+")", args...); err != nil {
				return false, err
			}
			if _, err := tx.ExecContext(ctx, "UPDATE mailbox_messages SET flags = ?, keywords = ?, modseq = ? WHERE message_id IN ("+marks(len(part), "?")+")", args...); err != nil {
				return false, err
			}
		}
	}
	for _, mailbox := range slices.Sorted(maps.Keys(added)) {
		ids := added[mailbox]
		uid, err := next(ctx, tx, "UPDATE mailboxes SET uidnext = LAST_INSERT_ID(uidnext) + ? WHERE id = ? AND account_id = ?", len(ids), mailbox, account)
		if err != nil {
			return false, fmt.Errorf("mailbox %d: %w", mailbox, err)
		}
		for part := range slices.Chunk(ids, chunk) {
			var args []any
			for _, id := range part {
				args = append(args, mailbox, uid, id, modseq, old[id].thread, old[id].receivedAt, updates[id].flags, updates[id].keywords)
				uid++
			}
			if _, err := tx.ExecContext(ctx, insertMailboxMessage+marks(len(part), "(?, ?, ?, ?, ?, ?, ?, ?)"), args...); err != nil {
				return false, err
			}
		}
	}
	for part := range slices.Chunk(destroyed, chunk) {
		if err := s.destroy(ctx, tx, account, modseq, part); err != nil {
			return false, err
		}
	}
	threadsAfter, err := threadsOf(ctx, tx, account, touchedThreads)
	if err != nil {
		return false, err
	}
	totals.addThreads(threadsBefore, threadsAfter)
	return true, totals.apply(ctx, tx, modseq)
}

const insertMailboxMessage = "INSERT INTO mailbox_messages (mailbox_id, uid, message_id, modseq, thread_id, received_at, flags, keywords) VALUES "

// destroy removes messages that are in no mailbox any more.
func (s *Store) destroy(ctx context.Context, tx *sql.Tx, account, modseq uint64, messages []*row) error {
	var ids, hashes, threads, rows []any
	var size int64
	for _, m := range messages {
		ids = append(ids, m.id)
		hashes = append(hashes, m.hash)
		threads = append(threads, m.thread)
		rows = append(rows, account, m.id, modseq, m.thread)
		size += m.size
	}
	n := len(messages)
	for _, q := range []struct {
		query string
		args  []any
	}{
		{"DELETE FROM messages WHERE id IN (" + marks(n, "?") + ")", ids},
		{"INSERT INTO destroyed (account_id, kind, object_id, modseq, thread_id) VALUES " + marks(n, "(?, 'message', ?, ?, ?)"), rows},
		{"UPDATE accounts SET used_bytes = used_bytes - ? WHERE id = ?", []any{size, account}},
		{"UPDATE blobs SET check_after = ? WHERE hash IN (" + marks(n, "?") + ")", append([]any{s.now().Add(blobGrace)}, hashes...)},
		{"DELETE FROM thread_refs WHERE account_id = ? AND thread_id IN (" + marks(n, "?") + `)
			AND NOT EXISTS (SELECT 1 FROM messages m WHERE m.account_id = thread_refs.account_id AND m.thread_id = thread_refs.thread_id)`, append([]any{account}, threads...)},
	} {
		if _, err := tx.ExecContext(ctx, q.query, q.args...); err != nil {
			return err
		}
	}
	return nil
}

// Update is a change of a message. What it does not name stays as it is.
type Update struct {
	ID uint64
	// Flags and keywords. With ReplaceFlags those in Add are all the message has after it.
	FlagChange
	ReplaceFlags bool
	// Mailboxes. With ReplaceMailboxes those in AddMailboxes are all the message is in after
	// it; none at all is an error, for that there is Destroy.
	AddMailboxes, RemoveMailboxes []uint64
	ReplaceMailboxes              bool
}

// UpdateMessages changes messages of an account as one change, and gives the error of each
// message that did not change because of one: ErrNotFound, or ErrInvalid.
func (s *Store) UpdateMessages(ctx context.Context, account uint64, updates []Update) (failed map[uint64]error, err error) {
	ids := make([]uint64, len(updates))
	for i, u := range updates {
		ids[i] = u.ID
	}
	err = s.change(ctx, account, func(tx *sql.Tx, modseq uint64) error {
		failed = map[uint64]error{}
		old, err := s.rows(ctx, tx, account, ids)
		if err != nil {
			return err
		}
		mailboxes, err := mailboxIDs(ctx, tx, account)
		if err != nil {
			return err
		}
		states := map[uint64]state{}
		for _, u := range updates {
			before, exists := old[u.ID]
			if !exists {
				failed[u.ID] = ErrNotFound
				continue
			}
			after, err := u.apply(before.state, mailboxes)
			if err != nil {
				failed[u.ID] = err
				continue
			}
			states[u.ID] = after
		}
		changed, err := s.apply(ctx, tx, account, modseq, old, states)
		if err == nil && !changed {
			return errUnchanged
		}
		return err
	})
	return failed, err
}

func (u Update) apply(before state, known map[uint64]bool) (state, error) {
	if (u.Add|u.Remove)&^allFlags != 0 {
		return state{}, fmt.Errorf("flags: %w", ErrInvalid)
	}
	after := state{mailboxes: maps.Clone(before.mailboxes)}
	keywords := u.AddKeywords
	if u.ReplaceFlags {
		after.flags = u.Add
	} else {
		after.flags = before.flags&^u.Remove | u.Add
		kept := slices.DeleteFunc(strings.Fields(before.keywords), func(k string) bool {
			return slices.ContainsFunc(u.RemoveKeywords, func(r string) bool { return strings.EqualFold(k, r) })
		})
		keywords = append(kept, keywords...)
	}
	var err error
	if after.keywords, err = joinKeywords(keywords); err != nil {
		return state{}, err
	}
	if u.ReplaceMailboxes {
		after.mailboxes = map[uint64]uint32{}
	}
	for _, id := range u.RemoveMailboxes {
		delete(after.mailboxes, id)
	}
	for _, id := range u.AddMailboxes {
		if !known[id] {
			return state{}, fmt.Errorf("mailbox %d: %w", id, ErrInvalid)
		}
		after.mailboxes[id] = before.mailboxes[id]
	}
	if len(after.mailboxes) == 0 {
		return state{}, fmt.Errorf("a message without a mailbox: %w", ErrInvalid)
	}
	return after, nil
}

func mailboxIDs(ctx context.Context, tx *sql.Tx, account uint64) (map[uint64]bool, error) {
	rows, err := tx.QueryContext(ctx, "SELECT id FROM mailboxes WHERE account_id = ?", account)
	if err != nil {
		return nil, err
	}
	ids := map[uint64]bool{}
	return ids, scanAll(rows, func() error {
		var id uint64
		err := rows.Scan(&id)
		ids[id] = true
		return err
	})
}

// ChangeFlags changes the flags of messages. Only the ones that really change get a new
// MODSEQ; a message that is not there (any more) is skipped.
func (s *Store) ChangeFlags(ctx context.Context, account uint64, messages []uint64, c FlagChange) error {
	if _, err := (Update{FlagChange: c}).apply(state{mailboxes: map[uint64]uint32{0: 0}}, nil); err != nil {
		return err
	}
	updates := make([]Update, len(messages))
	for i, id := range messages {
		updates[i] = Update{ID: id, FlagChange: c}
	}
	_, err := s.UpdateMessages(ctx, account, updates)
	return err
}

// DestroyMessages removes messages from all their mailboxes, and gives the ones that were
// there.
func (s *Store) DestroyMessages(ctx context.Context, account uint64, ids []uint64) (destroyed []uint64, err error) {
	err = s.change(ctx, account, func(tx *sql.Tx, modseq uint64) error {
		old, err := s.rows(ctx, tx, account, ids)
		if err != nil {
			return err
		}
		states := map[uint64]state{}
		for id := range old {
			states[id] = state{}
		}
		destroyed = slices.Sorted(maps.Keys(old))
		changed, err := s.apply(ctx, tx, account, modseq, old, states)
		if err == nil && !changed {
			return errUnchanged
		}
		return err
	})
	return destroyed, err
}

// Expunge removes messages from a mailbox, by UID. A message that is in no other mailbox
// is gone then. A UID that is not there (any more) is skipped.
func (s *Store) Expunge(ctx context.Context, account, mailbox uint64, uids []uint32) error {
	return s.change(ctx, account, func(tx *sql.Tx, modseq uint64) error {
		var ids []uint64
		for part := range slices.Chunk(uids, chunk) {
			rows, err := tx.QueryContext(ctx, `SELECT mm.message_id FROM mailbox_messages mm JOIN mailboxes b ON b.id = mm.mailbox_id
				WHERE mm.mailbox_id = ? AND b.account_id = ? AND mm.uid IN (`+marks(len(part), "?")+")", append([]any{mailbox, account}, values(part)...)...)
			if err != nil {
				return err
			}
			if err := scanAll(rows, func() error {
				var id uint64
				err := rows.Scan(&id)
				ids = append(ids, id)
				return err
			}); err != nil {
				return err
			}
		}
		changed, err := s.removeFrom(ctx, tx, account, modseq, mailbox, ids)
		if err == nil && !changed {
			return errUnchanged
		}
		return err
	})
}

// removeFrom takes messages out of a mailbox.
func (s *Store) removeFrom(ctx context.Context, tx *sql.Tx, account, modseq, mailbox uint64, ids []uint64) (bool, error) {
	old, err := s.rows(ctx, tx, account, ids)
	if err != nil {
		return false, err
	}
	states := map[uint64]state{}
	for id, r := range old {
		after := r.state
		after.mailboxes = maps.Clone(r.mailboxes)
		delete(after.mailboxes, mailbox)
		states[id] = after
	}
	return s.apply(ctx, tx, account, modseq, old, states)
}
