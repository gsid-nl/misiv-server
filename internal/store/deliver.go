// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

package store

import (
	"context"
	"database/sql"
	"fmt"
	"slices"
	"strings"
	"time"
)

// A message for several accounts is stored for all of them with the same few statements. Their
// accounts are locked until it is, and who delivers something else to one of them waits for that.

const (
	// togetherMax is how many accounts are done at once at most, togetherRefs how many references
	// to look up that can give, and togetherBytes how much text in a statement: databases take 16 MB.
	togetherMax, togetherRefs, togetherBytes = 500, 5000, 4 << 20
)

// place is where a message goes in an account.
type place struct {
	account, mailbox, modseq, thread uint64
	// id is that of the message, and uid the one in the mailbox.
	id  uint64
	uid uint32
}

// insertForAll adds a message to accounts, which are in order, each time to the mailbox with the
// role that roleOf gives.
func (s *Store) insertForAll(ctx context.Context, tx *sql.Tx, accounts []uint64, roleOf func(account uint64) string, m *incoming, receivedAt time.Time) error {
	texts := 200
	for _, text := range m.texts {
		if text, ok := text.(string); ok {
			texts += len(text)
		}
	}
	count := max(1, min(togetherMax, togetherRefs/max(1, len(m.refs)), togetherBytes/texts))
	for part := range slices.Chunk(accounts, count) {
		places, err := s.placesOf(ctx, tx, part, roleOf, m)
		if err != nil {
			return err
		}
		var first []place // those for which this is the first message of a thread
		for _, p := range places {
			if p.thread == p.modseq {
				first = append(first, p)
			} else if _, _, err := s.insertMessage(ctx, tx, p.account, p.modseq, p.thread, m, receivedAt, 0, "", []uint64{p.mailbox}); err != nil {
				return fmt.Errorf("account %d: %w", p.account, err)
			}
		}
		if len(first) > 0 {
			if err := s.insertFirst(ctx, tx, first, m, receivedAt); err != nil {
				return err
			}
		}
	}
	return nil
}

// placesOf locks accounts, counts the message for them, and gives where it goes.
func (s *Store) placesOf(ctx context.Context, tx *sql.Tx, accounts []uint64, roleOf func(account uint64) string, m *incoming) ([]place, error) {
	in, ids := "("+marks(len(accounts), "?")+")", values(accounts)
	// In the order of the index, so two deliveries never wait for each other. PostgreSQL takes
	// the rows of an UPDATE in any order, so there they are locked first.
	if s.dialect.Postgres() {
		rows, err := tx.QueryContext(ctx, "SELECT id FROM accounts WHERE id IN "+in+" ORDER BY id FOR UPDATE", ids...)
		if err != nil {
			return nil, err
		}
		if err := rows.Close(); err != nil {
			return nil, err
		}
	}
	result, err := tx.ExecContext(ctx, "UPDATE accounts"+s.dialect.ForceIndex("PRIMARY")+" SET modseq = modseq + 1, used_bytes = used_bytes + ? WHERE id IN "+in+" AND removed_at IS NULL",
		append([]any{m.ref.Size}, ids...)...)
	if err != nil {
		return nil, err
	}
	if n, err := result.RowsAffected(); err != nil {
		return nil, err
	} else if n != int64(len(accounts)) {
		return nil, fmt.Errorf("%d of %d accounts: %w", int64(len(accounts))-n, len(accounts), ErrNotFound)
	}
	places := make([]place, len(accounts))
	at := make(map[uint64]*place, len(accounts))
	roles := []string{RoleInbox}
	for i, account := range accounts {
		places[i].account, at[account] = account, &places[i]
		if role := roleOf(account); !slices.Contains(roles, role) {
			roles = append(roles, role)
		}
	}
	rows, err := tx.QueryContext(ctx, "SELECT a.id, a.modseq, b.id, b.role FROM accounts a JOIN mailboxes b ON b.account_id = a.id AND b.role IN ("+marks(len(roles), "?")+") WHERE a.id IN "+in,
		append(values(roles), ids...)...)
	if err != nil {
		return nil, err
	}
	if err := scanAll(rows, func() error {
		var account, modseq, mailbox uint64
		var role string
		err := rows.Scan(&account, &modseq, &mailbox, &role)
		// The inbox is for an account without a mailbox with that role.
		if p, wanted := at[account], roleOf(account); p != nil && (role == wanted || role == RoleInbox && p.mailbox == 0) {
			p.mailbox, p.modseq, p.thread = mailbox, modseq, modseq
		}
		return err
	}); err != nil {
		return nil, err
	}
	for _, p := range places {
		if p.mailbox == 0 {
			return nil, fmt.Errorf("account %d: mailbox %s: %w", p.account, roleOf(p.account), ErrNotFound)
		}
	}
	if len(m.refs) == 0 {
		return places, nil
	}
	rows, err = tx.QueryContext(ctx, "SELECT account_id, MAX(thread_id) FROM thread_refs WHERE account_id IN "+in+" AND ref IN ("+marks(len(m.refs), "?")+") GROUP BY account_id",
		append(ids, values(m.refs)...)...)
	if err != nil {
		return nil, err
	}
	return places, scanAll(rows, func() error {
		var account, thread uint64
		err := rows.Scan(&account, &thread)
		if p := at[account]; p != nil {
			p.thread = thread
		}
		return err
	})
}

// insertFirst does what insertMessage does, for a message that is the first of its thread in all of
// these accounts. Then the counts of every mailbox change in the same way.
func (s *Store) insertFirst(ctx context.Context, tx *sql.Tx, places []place, m *incoming, receivedAt time.Time) error {
	receivedAt = receivedAt.UTC().Truncate(time.Millisecond)
	accounts, mailboxes := make([]any, len(places)), make([]any, len(places))
	at, in := make(map[uint64]*place, len(places)), make(map[uint64]*place, len(places))
	var args []any
	for i := range places {
		p := &places[i]
		accounts[i], mailboxes[i], at[p.account], in[p.mailbox] = p.account, p.mailbox, p, p
		args = append(append(args, p.account, m.ref.ID[:], m.ref.Size, receivedAt, 0, "", p.modseq, p.modseq, p.thread), m.texts...)
	}
	list := "(" + marks(len(places), "?") + ")"
	first, err := s.insert(ctx, tx, "INSERT INTO messages (account_id, blob_hash, size, received_at, flags, keywords, created_modseq, modseq, thread_id, "+
		strings.Join(textColumns, ", ")+") VALUES "+marks(len(places), "("+marks(9+len(textColumns), "?")+")"), args...)
	if err != nil {
		return err
	}
	// Nobody else adds a message to these accounts meanwhile.
	rows, err := tx.QueryContext(ctx, "SELECT account_id, id FROM messages WHERE account_id IN "+list+" AND id >= ?", append(accounts, first)...)
	if err != nil {
		return err
	}
	if err := scanAll(rows, func() error {
		var account, id uint64
		err := rows.Scan(&account, &id)
		if p := at[account]; p != nil {
			p.id = id
		}
		return err
	}); err != nil {
		return err
	}

	var before, after threads = threads{}, threads{}
	changes := counts{}
	changes.add(0, 1, 0, m.ref.Size)
	after.add(0, 0, true)
	changes.addThreads(before, after)
	sums := changes[0].values(0)
	if _, err := tx.ExecContext(ctx, "UPDATE mailboxes"+s.dialect.ForceIndex("PRIMARY")+" SET uidnext = uidnext + 1, "+countsSums+"(SELECT a.modseq FROM accounts a WHERE a.id = account_id) WHERE id IN "+list,
		append(sums[:len(sums)-1], mailboxes...)...); err != nil {
		return err
	}
	if rows, err = tx.QueryContext(ctx, "SELECT id, uidnext - 1 FROM mailboxes WHERE id IN "+list, mailboxes...); err != nil {
		return err
	}
	if err := scanAll(rows, func() error {
		var mailbox uint64
		var uid uint32
		err := rows.Scan(&mailbox, &uid)
		if p := in[mailbox]; p != nil {
			p.uid = uid
		}
		return err
	}); err != nil {
		return err
	}

	var entries, refs []any
	for _, p := range places {
		if p.id == 0 || p.uid == 0 {
			return fmt.Errorf("account %d: the message is not there", p.account)
		}
		entries = append(entries, p.mailbox, p.uid, p.id, p.modseq, p.thread, receivedAt, 0, "")
		for _, ref := range m.refs {
			refs = append(refs, p.account, ref, p.thread)
		}
	}
	if _, err := tx.ExecContext(ctx, insertMailboxMessage+marks(len(places), "(?, ?, ?, ?, ?, ?, ?, ?)"), entries...); err != nil {
		return err
	}
	return s.insertThreadRefs(ctx, tx, refs)
}
