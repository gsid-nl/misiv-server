// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

package store

import (
	"context"
	"database/sql"
	"strings"
	"time"

	"github.com/gsid-nl/misiv-server/internal/blob"
)

// What internal/backup reads of an account besides what other parts read as well.

// BackupMessage is a message as a backup keeps it.
type BackupMessage struct {
	ID         uint64
	Blob       blob.Ref
	ReceivedAt time.Time
	Flags      Flags
	Keywords   []string
	Places     []BackupPlace
}

// BackupPlace is a mailbox that a message is in, with its UID there.
type BackupPlace struct {
	Mailbox uint64
	UID     uint32
}

// BackupMessages gives up to limit messages of an account in the order they came in, those after
// the one given, or from the first when its ID is 0. A message gets its places when it is read, so
// one that moves meanwhile is still given once.
func (s *Store) BackupMessages(ctx context.Context, account uint64, after BackupMessage, limit int) ([]BackupMessage, error) {
	query := "SELECT id, blob_hash, size, received_at, flags, keywords FROM messages WHERE account_id = ?"
	args := []any{account}
	if after.ID != 0 {
		query += " AND (received_at > ? OR received_at = ? AND id > ?)"
		args = append(args, after.ReceivedAt, after.ReceivedAt, after.ID)
	}
	rows, err := s.db.QueryContext(ctx, query+" ORDER BY received_at, id LIMIT ?", append(args, limit)...)
	if err != nil {
		return nil, err
	}
	var list []BackupMessage
	index := map[uint64]int{}
	if err := scanAll(rows, func() error {
		var m BackupMessage
		var hash []byte
		var keywords string
		if err := rows.Scan(&m.ID, &hash, &m.Blob.Size, &m.ReceivedAt, &m.Flags, &keywords); err != nil {
			return err
		}
		m.Blob.ID, m.Keywords = blob.ID(hash), strings.Fields(keywords)
		index[m.ID] = len(list)
		list = append(list, m)
		return nil
	}); err != nil || len(list) == 0 {
		return nil, err
	}
	ids := make([]any, len(list))
	for i, m := range list {
		ids[i] = m.ID
	}
	rows, err = s.db.QueryContext(ctx, "SELECT message_id, mailbox_id, uid FROM mailbox_messages WHERE message_id IN ("+marks(len(ids), "?")+") ORDER BY mailbox_id", ids...)
	if err != nil {
		return nil, err
	}
	if err := scanAll(rows, func() error {
		var id uint64
		var p BackupPlace
		if err := rows.Scan(&id, &p.Mailbox, &p.UID); err != nil {
			return err
		}
		m := &list[index[id]]
		m.Places = append(m.Places, p)
		return nil
	}); err != nil {
		return nil, err
	}
	return list, nil
}

// PasswordHash gives the password hash of an account, also of one that is suspended. Without one
// nobody logs in with a password.
func (s *Store) PasswordHash(ctx context.Context, account uint64) (hash string, ok bool, err error) {
	var h sql.NullString
	if err := s.db.QueryRowContext(ctx, "SELECT password_hash FROM accounts WHERE id = ?", account).Scan(&h); err != nil {
		return "", false, notFound(err)
	}
	return h.String, h.Valid, nil
}
