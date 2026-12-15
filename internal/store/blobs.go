// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

package store

import (
	"context"
	"database/sql"
	"fmt"
	"time"

	"github.com/gsid-nl/misiv-server/internal/blob"
)

// blobGrace is how long a blob stays that no message uses. AddMessage must follow PutBlob
// well within this time, and the clocks of the servers must not differ by as much. The
// rest of it is time to bring back a message that was removed by mistake.
const blobGrace = 24 * time.Hour

// PutBlob stores the bytes of a message. When it returns they survive a power failure. A
// blob that AddMessage does not use within a day is removed again.
//
// The row in the database comes before the file, and RemoveUnusedBlobs holds that row
// while it removes the file. So a blob that is being removed is either written again here,
// or not removed, and from then on it is safe for blobGrace.
func (s *Store) PutBlob(ctx context.Context, spool *blob.Spool) (blob.Ref, error) {
	ref := spool.Ref()
	if _, err := s.db.ExecContext(ctx, `INSERT INTO blobs (hash, size, check_after) VALUES (?, ?, ?)
		ON DUPLICATE KEY UPDATE check_after = VALUES(check_after)`, ref.ID[:], ref.Size, s.now().Add(blobGrace)); err != nil {
		return blob.Ref{}, err
	}
	if err := s.blobs.Put(ctx, ref.ID, spool.Reader()); err != nil {
		return blob.Ref{}, fmt.Errorf("blob %s: %w", ref.ID, err)
	}
	return ref, nil
}

// OpenMessage opens the bytes of a message of an account.
func (s *Store) OpenMessage(ctx context.Context, account, id uint64) (blob.File, error) {
	m, err := s.Message(ctx, account, id)
	if err != nil {
		return nil, err
	}
	return s.blobs.Open(ctx, m.Blob.ID)
}

// RemoveUnusedBlobs removes the blobs no message has used for a day, and returns how many.
// Several servers can run it at the same time.
func (s *Store) RemoveUnusedBlobs(ctx context.Context) (int, error) {
	removed := 0
	for {
		cutoff := s.now()
		hashes, err := s.blobsToCheck(ctx, cutoff)
		if err != nil || len(hashes) == 0 {
			return removed, err
		}
		for _, id := range hashes {
			gone, err := s.removeIfUnused(ctx, id, cutoff)
			if err != nil {
				return removed, fmt.Errorf("blob %s: %w", id, err)
			}
			if gone {
				removed++
			}
		}
	}
}

func (s *Store) blobsToCheck(ctx context.Context, cutoff time.Time) ([]blob.ID, error) {
	rows, err := s.db.QueryContext(ctx, "SELECT hash FROM blobs WHERE check_after <= ? ORDER BY check_after LIMIT 500", cutoff)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var list []blob.ID
	for rows.Next() {
		var hash []byte
		if err := rows.Scan(&hash); err != nil {
			return nil, err
		}
		list = append(list, blob.ID(hash))
	}
	return list, rows.Err()
}

// removeIfUnused removes a blob, or marks it as in use when a message has it.
func (s *Store) removeIfUnused(ctx context.Context, id blob.ID, cutoff time.Time) (bool, error) {
	var gone bool
	err := s.transaction(ctx, func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx, `DELETE FROM blobs WHERE hash = ? AND check_after <= ?
			AND NOT EXISTS (SELECT 1 FROM messages WHERE messages.blob_hash = blobs.hash)`, id[:], cutoff)
		if err != nil {
			return err
		}
		n, err := res.RowsAffected()
		if err != nil {
			return err
		}
		if gone = n == 1; gone {
			// Before the commit: when this fails the row stays, and the next run tries again.
			return s.blobs.Delete(ctx, id)
		}
		_, err = tx.ExecContext(ctx, "UPDATE blobs SET check_after = NULL WHERE hash = ? AND check_after <= ?", id[:], cutoff)
		return err
	})
	return gone && err == nil, err
}
