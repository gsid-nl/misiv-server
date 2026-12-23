// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

package store

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"slices"
	"strings"

	"github.com/gsid-nl/misiv-server/internal/message"
)

// maxThreadRefs is how many message IDs of one message are used to find its thread.
const maxThreadRefs = 50

// threadRefs gives what a message has in common with the others of its thread: for each
// message ID in it, its own and those it answers, one value that also has the subject. A
// message with another subject is another conversation, whatever it answers.
func threadRefs(c *message.Content) [][]byte {
	subject := ""
	if c.Subject != nil {
		subject = message.BaseSubject(*c.Subject)
	}
	// The last references are the closest, so those are kept.
	ids := slices.Concat(c.MessageID, c.InReplyTo)
	references := slices.Clone(c.References)
	slices.Reverse(references)
	ids = append(ids, references...)
	var refs [][]byte
	seen := map[string]bool{}
	for _, id := range ids {
		if seen[id] || len(refs) == maxThreadRefs {
			continue
		}
		seen[id] = true
		sum := sha256.Sum256([]byte(subject + "\x00" + id))
		refs = append(refs, sum[:16])
	}
	return refs
}

// marks gives n question marks for an IN, or rows of them for VALUES.
func marks(n int, mark string) string { return strings.Repeat(mark+", ", n-1) + mark }

func values[T any](list []T) []any {
	out := make([]any, len(list))
	for i, v := range list {
		out[i] = v
	}
	return out
}

// threadExpression is SQL for the thread of a message with these references, as a value to
// select, and its arguments. NULL is a new thread. When there are more it is the newest.
func threadExpression(account uint64, refs [][]byte) (string, []any) {
	if len(refs) == 0 {
		// NULL, but with a type, which PostgreSQL needs to know what a value next to it is.
		return "(SELECT MAX(thread_id) FROM thread_refs WHERE FALSE)", nil
	}
	return "(SELECT MAX(r.thread_id) FROM thread_refs r WHERE r.account_id = ? AND r.ref IN (" + marks(len(refs), "?") + "))",
		append([]any{account}, values(refs)...)
}

func (s *Store) addThreadRefs(ctx context.Context, tx *sql.Tx, account, thread uint64, refs [][]byte) error {
	var args []any
	for _, ref := range refs {
		args = append(args, account, ref, thread)
	}
	return s.insertThreadRefs(ctx, tx, args)
}

// insertThreadRefs takes an account, a reference and a thread for each row.
func (s *Store) insertThreadRefs(ctx context.Context, tx *sql.Tx, args []any) error {
	if len(args) == 0 {
		return nil
	}
	_, err := tx.ExecContext(ctx, "INSERT INTO thread_refs (account_id, ref, thread_id) VALUES "+marks(len(args)/3, "(?, ?, ?)")+
		s.dialect.OnDuplicate("account_id, ref, thread_id", "thread_id = VALUES(thread_id)"), args...)
	return err
}

// Threads gives the messages of threads, the oldest first. A thread that is not there is
// not in the result.
func (s *Store) Threads(ctx context.Context, account uint64, ids []uint64) (map[uint64][]uint64, error) {
	threads := map[uint64][]uint64{}
	for part := range slices.Chunk(ids, chunk) {
		rows, err := s.db.QueryContext(ctx, "SELECT thread_id, id FROM messages WHERE account_id = ? AND thread_id IN ("+marks(len(part), "?")+
			") ORDER BY thread_id, received_at, id", append([]any{account}, values(part)...)...)
		if err != nil {
			return nil, err
		}
		if err := scanAll(rows, func() error {
			var thread, id uint64
			if err := rows.Scan(&thread, &id); err != nil {
				return err
			}
			threads[thread] = append(threads[thread], id)
			return nil
		}); err != nil {
			return nil, err
		}
	}
	return threads, nil
}

// chunk is how many values go in one statement.
const chunk = 1000

// scanAll calls scan for every row and closes rows.
func scanAll(rows *sql.Rows, scan func() error) error {
	defer rows.Close()
	for rows.Next() {
		if err := scan(); err != nil {
			return err
		}
	}
	return rows.Err()
}
