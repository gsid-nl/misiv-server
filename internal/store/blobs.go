// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

package store

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/gsid-nl/misiv-server/internal/blob"
	"github.com/gsid-nl/misiv-server/internal/db"
	"github.com/gsid-nl/misiv-server/internal/group"
	"github.com/gsid-nl/misiv-server/internal/message"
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
	ref, err := spool.Ref()
	if err != nil {
		return blob.Ref{}, err
	}
	if _, err := s.exec(ctx, `INSERT INTO blobs (hash, size, check_after) VALUES (?, ?, ?)`+
		s.dialect.OnDuplicate("hash", "check_after = VALUES(check_after)"), ref.ID[:], ref.Size, s.now().Add(blobGrace)); err != nil {
		return blob.Ref{}, err
	}
	if err := s.blobs.Put(ctx, spool); err != nil {
		return blob.Ref{}, fmt.Errorf("blob %s: %w", ref.ID, err)
	}
	return ref, nil
}

// addBlob stores the bytes of a message in the transaction that adds the message. A small
// one goes to the database, and MovePendingBlobs puts it in the blob store later. A large
// one goes to the blob store now; when the transaction fails after that, AdoptBlobs finds it.
//
// That goes on while the transaction does. Call stored before the transaction ends in any
// way: it waits until the bytes are safe.
func (s *Store) addBlob(ctx context.Context, tx *sql.Tx, m *incoming) (stored func() error, err error) {
	if m.content == nil {
		return s.storeBlob(ctx, tx, m)
	}
	if err := s.holdBlob(ctx, tx, "blobs", "hash, size, content_version, content",
		m.ref.ID[:], m.ref.Size, message.ContentVersion, m.details); err != nil {
		return nil, err
	}
	return s.storeBlob(ctx, tx, m)
}

// holdBlob adds the row of a blob. When it is there already the statement fails, and this
// transaction shares a lock on it then: RemoveUnusedBlobs is done with the blob, or stays off
// it, and finds later that it is in use.
//
// It may not be a lock of its own, as ON DUPLICATE KEY UPDATE takes. This transaction waits for
// the account next, and who has that can be giving another message the same blob. Who is
// removing one does not wait for the blob at all, see checkLater.
//
// PostgreSQL ends a transaction at an error, so there the row that is there already is left
// out, and then read with a shared lock. When it was removed in between, the row is added
// after all. The hash is the first of the columns.
func (s *Store) holdBlob(ctx context.Context, tx *sql.Tx, table, columns string, args ...any) error {
	insert := "INSERT INTO " + table + " (" + columns + ") VALUES (" + marks(len(args), "?") + ")"
	if !s.dialect.Postgres() {
		_, err := tx.ExecContext(ctx, insert, args...)
		if db.IsDuplicate(err) {
			return nil
		}
		return err
	}
	for {
		if err := one(tx.ExecContext(ctx, insert+" ON CONFLICT (hash) DO NOTHING", args...)); !errors.Is(err, ErrNotFound) {
			return err
		}
		var held int
		err := tx.QueryRowContext(ctx, "SELECT 1 FROM "+table+" WHERE hash = ? FOR SHARE", args[0]).Scan(&held)
		if !errors.Is(err, sql.ErrNoRows) {
			return err
		}
	}
}

// checkLater has RemoveUnusedBlobs look at blobs that lost a message. It leaves out those that
// somebody else holds, who uses them or looks at them too. When that comes to nothing after
// all, AdoptBlobs finds them.
func (s *Store) checkLater(ctx context.Context, tx *sql.Tx, hashes []any) error {
	// Without the index the database can choose to look at every row of a small table, and wait
	// for those of others.
	where := s.dialect.ForceIndex("PRIMARY") + " %s WHERE hash IN (%s)"
	rows, err := tx.QueryContext(ctx, "SELECT hash FROM blobs"+fmt.Sprintf(where, "", marks(len(hashes), "?"))+" FOR UPDATE SKIP LOCKED", hashes...)
	if err != nil {
		return err
	}
	args := []any{s.now().Add(blobGrace)}
	if err := scanAll(rows, func() error {
		var hash []byte
		err := rows.Scan(&hash)
		args = append(args, hash)
		return err
	}); err != nil || len(args) == 1 {
		return err
	}
	_, err = tx.ExecContext(ctx, "UPDATE blobs"+fmt.Sprintf(where, "SET check_after = ?", marks(len(args)-1, "?")), args...)
	return err
}

// pendingMax is how large a pending blob is at most.
const pendingMax = 256 << 10

// storeBlob stores the bytes of a blob whose row the transaction holds, as addBlob says.
func (s *Store) storeBlob(ctx context.Context, tx *sql.Tx, m *incoming) (stored func() error, err error) {
	done := func() error { return nil }
	if m.content == nil {
		// The same lock as of holdBlob. When the blob was removed meanwhile, the foreign key of the
		// message says so.
		var one int
		err := tx.QueryRowContext(ctx, "SELECT 1 FROM blobs WHERE hash = ?"+s.dialect.ForShare(), m.ref.ID[:]).Scan(&one)
		if errors.Is(err, sql.ErrNoRows) {
			err = nil
		}
		return done, err
	}
	if m.placed {
		if m.record != nil {
			// With the message: one commit for both.
			return done, m.record(ctx, tx)
		}
		return done, nil
	}
	data, small := m.content.Bytes()
	// Up to a quarter of a spool goes to the database; a larger one would only make it slower.
	small = small && len(data) <= pendingMax
	if placer, ok := s.blobs.(blob.Placer); ok && !small && m.early && s.boot != "" {
		return s.placeBlob(ctx, tx, placer, m)
	}
	if !small {
		result := make(chan error, 1)
		go func() { result <- group.Try(func() error { return s.blobs.Put(ctx, m.content) }) }()
		return func() error { return <-result }, nil
	}
	// Also when the blob was there already: a server that stopped in PutBlob leaves the row
	// without the file.
	_, err = tx.ExecContext(ctx, "INSERT INTO pending_blobs (hash, data) VALUES (?, ?)"+s.dialect.OnDuplicate("hash", ""), m.ref.ID[:], data)
	return done, err
}

// LastPendingBlob gives the number of the newest pending blob, for MovePendingBlobs; 0 when
// there are none.
func (s *Store) LastPendingBlob(ctx context.Context) (last uint64, err error) {
	err = s.db.QueryRowContext(ctx, "SELECT COALESCE(MAX(id), 0) FROM pending_blobs").Scan(&last)
	return last, err
}

// sendSoon is how long a message that is only here to be sent stays in the database at most: it
// is gone within seconds most of the time, and then it never needed a file. One that waits for
// a slow server longer goes to the disk.
const sendSoon = 10 * time.Minute

// MovePendingBlobs moves a number of the oldest pending blobs to the blob store, up to the
// one with the number last, and returns how many, 0 when there are none. A message that is
// being sent and is nowhere else stays, for sendSoon: a finished one has no blob any more.
// Several servers can run it at the same time.
func (s *Store) MovePendingBlobs(ctx context.Context, last uint64) (int, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT p.hash FROM pending_blobs p WHERE p.id <= ? AND NOT (
		EXISTS (SELECT 1 FROM outgoing o WHERE o.blob_hash = p.hash AND o.created_at > ?)
		AND NOT EXISTS (SELECT 1 FROM messages m WHERE m.blob_hash = p.hash)
		AND NOT EXISTS (SELECT 1 FROM uploads u WHERE u.hash = p.hash))
		ORDER BY p.id LIMIT 200`, last, s.now().Add(-sendSoon))
	if err != nil {
		return 0, err
	}
	var hashes []any
	if err := scanAll(rows, func() error {
		var hash []byte
		err := rows.Scan(&hash)
		hashes = append(hashes, hash)
		return err
	}); err != nil || len(hashes) == 0 {
		return 0, err
	}
	moved := 0
	err = s.transaction(ctx, func(tx *sql.Tx) error {
		// The locks keep others from removing one while its file is written. Whoever removes a
		// blob finds these rows by their hash, so that is the way to lock them here too: by
		// their id, two of them can wait for each other.
		rows, err := tx.QueryContext(ctx, "SELECT id, hash, data FROM pending_blobs"+s.dialect.ForceIndex("pending_blobs_hash")+" WHERE hash IN ("+
			marks(len(hashes), "?")+") FOR UPDATE SKIP LOCKED", hashes...)
		if err != nil {
			return err
		}
		defer rows.Close()
		var ids []any
		var blobs []blob.Blob
		for rows.Next() {
			var id uint64
			var hash, data []byte
			if err := rows.Scan(&id, &hash, &data); err != nil {
				return err
			}
			ids, blobs = append(ids, id), append(blobs, blob.Blob{ID: blob.ID(hash), Data: data})
		}
		if err := rows.Err(); err != nil {
			return err
		}
		if moved = len(blobs); moved == 0 {
			return nil
		}
		if err := s.blobs.PutAll(ctx, blobs); err != nil {
			return err
		}
		// One by one: for a list of them the database can choose to look at every row, and then
		// it waits for those that somebody else has.
		for _, id := range ids {
			if _, err := tx.ExecContext(ctx, "DELETE FROM pending_blobs WHERE id = ?", id); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return 0, err
	}
	return moved, nil
}

// OpenMessage opens the bytes of a message of an account.
func (s *Store) OpenMessage(ctx context.Context, account, id uint64) (blob.File, error) {
	var hash []byte
	if err := s.db.QueryRowContext(ctx, "SELECT blob_hash FROM messages WHERE id = ? AND account_id = ?", id, account).Scan(&hash); err != nil {
		return nil, notFound(err)
	}
	return s.OpenKnownBlob(ctx, blob.ID(hash))
}

// OpenKnownBlob opens a blob without asking whose it is: one that was found in an account.
func (s *Store) OpenKnownBlob(ctx context.Context, id blob.ID) (blob.File, error) {
	// All but the newest are in the blob store.
	if f, err := s.blobs.Open(ctx, id); err == nil || !errors.Is(err, blob.ErrNotFound) {
		return f, err
	}
	var pending []byte
	err := s.db.QueryRowContext(ctx, "SELECT data FROM pending_blobs WHERE hash = ?", id[:]).Scan(&pending)
	if err == nil {
		return blob.Blob{ID: id, Data: pending}.File(), nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return nil, err
	}
	// It was moved just now: it gets in the blob store before it stops being pending.
	return s.blobs.Open(ctx, id)
}

// PendingContent gives the bytes of those of the blobs that are not in the blob store yet.
func (s *Store) PendingContent(ctx context.Context, ids []blob.ID) (map[blob.ID][]byte, error) {
	if len(ids) == 0 {
		return nil, nil
	}
	args := make([]any, len(ids))
	for i := range ids {
		args[i] = ids[i][:]
	}
	rows, err := s.db.QueryContext(ctx, "SELECT hash, data FROM pending_blobs WHERE hash IN ("+marks(len(ids), "?")+")", args...)
	if err != nil {
		return nil, err
	}
	content := make(map[blob.ID][]byte, len(ids))
	return content, scanAll(rows, func() error {
		var hash, data []byte
		err := rows.Scan(&hash, &data)
		if err == nil {
			content[blob.ID(hash)] = data
		}
		return err
	})
}

// BlobBatch opens the blobs of many messages, such as for one FETCH: a blob store that looks up
// where its blobs are does that for all of them at once, when the first one is opened. One
// goroutine uses it.
type BlobBatch struct {
	s     *Store
	ids   []blob.ID
	batch blob.Batch
	// ahead are the blobs that ReadBlobs did not read yet, and read what it read and was not
	// opened yet.
	ahead []blob.ID
	read  map[blob.ID][]byte
}

// OpenBlobs makes a batch for the blobs ids, which messages use, as OpenKnownBlob opens them.
func (s *Store) OpenBlobs(ids []blob.ID) *BlobBatch {
	return &BlobBatch{s: s, ids: ids}
}

// readAheadBytes is how much ReadBlobs reads at once.
const readAheadBytes = 32 << 20

// inOrder is a blob store that reads many blobs in the order of their places on the disk.
type inOrder interface {
	ReadInOrder(ids []blob.ID, limit int64) [][]byte
}

// ReadBlobs is OpenBlobs for reading all of every blob, in the order of ids, such as for a
// backup. A store of files on a disk reads them ahead, in the order of their places there: on a
// disk that spins that is up to ten times as fast.
func (s *Store) ReadBlobs(ids []blob.ID) *BlobBatch {
	b := &BlobBatch{s: s, ids: ids}
	if _, ok := s.blobs.(inOrder); ok {
		b.ahead = ids
	}
	return b
}

// readAhead gives a blob that ReadBlobs read, or nil.
func (b *BlobBatch) readAhead(id blob.ID) blob.File {
	data, ok := b.read[id]
	if !ok {
		i := slices.Index(b.ahead, id)
		if i < 0 {
			return nil
		}
		b.ahead = b.ahead[i:]
		got := b.s.blobs.(inOrder).ReadInOrder(b.ahead, readAheadBytes)
		if b.read == nil {
			b.read = map[blob.ID][]byte{}
		}
		clear(b.read)
		for i, data := range got {
			if data != nil {
				b.read[b.ahead[i]] = data
			}
		}
		b.ahead = b.ahead[len(got):]
		if data, ok = b.read[id]; !ok {
			return nil
		}
	}
	delete(b.read, id)
	return blob.Blob{ID: id, Data: data}.File()
}

// Open opens a blob, of the batch or not.
func (b *BlobBatch) Open(ctx context.Context, id blob.ID) (blob.File, error) {
	if b.ahead != nil || b.read != nil {
		if f := b.readAhead(id); f != nil {
			return f, nil
		}
	}
	if b.ids != nil {
		if batcher, ok := b.s.blobs.(blob.Batcher); ok && len(b.ids) > 1 {
			batch, err := batcher.Batch(ctx, b.ids)
			if err != nil {
				return nil, err
			}
			b.batch = batch
		}
		b.ids = nil
	}
	if b.batch != nil {
		if f, err := b.batch.Open(ctx, id); !errors.Is(err, blob.ErrNotFound) {
			return f, err
		}
	}
	return b.s.OpenKnownBlob(ctx, id)
}

// Close lets go of what the batch has open; files it opened stay open until they are closed.
func (b *BlobBatch) Close() error {
	if b.batch == nil {
		return nil
	}
	return b.batch.Close()
}

// OpenBlob opens a blob for an account: one of its messages, something it uploaded, or one of
// its Sieve scripts. The ID of a blob is no secret, so for any other it is ErrNotFound.
func (s *Store) OpenBlob(ctx context.Context, account uint64, id blob.ID) (blob.File, error) {
	var one int
	if err := s.db.QueryRowContext(ctx, `SELECT 1 FROM messages WHERE blob_hash = ? AND account_id = ?
		UNION SELECT 1 FROM uploads WHERE hash = ? AND account_id = ? LIMIT 1`, id[:], account, id[:], account).Scan(&one); errors.Is(err, sql.ErrNoRows) {
		// A Sieve script is in the database.
		var content []byte
		err := s.db.QueryRowContext(ctx, "SELECT content FROM sieve_scripts WHERE account_id = ? AND hash = ? LIMIT 1", account, id[:]).Scan(&content)
		if err != nil {
			return nil, notFound(err)
		}
		return blob.Blob{ID: id, Data: content}.File(), nil
	} else if err != nil {
		return nil, err
	}
	f, err := s.OpenKnownBlob(ctx, id)
	if errors.Is(err, blob.ErrNotFound) {
		err = ErrNotFound
	}
	return f, err
}

// Upload stores something an account uploads, which it can use for a day.
func (s *Store) Upload(ctx context.Context, account uint64, content *blob.Spool) (blob.Ref, error) {
	ref, err := s.PutBlob(blob.ForAccount(ctx, account), content)
	if err != nil {
		return blob.Ref{}, err
	}
	_, err = s.exec(ctx, `INSERT INTO uploads (account_id, hash, created_at) VALUES (?, ?, ?)`+
		s.dialect.OnDuplicate("account_id, hash", "created_at = VALUES(created_at)"), account, ref.ID[:], s.now())
	return ref, err
}

// AdoptBlobs looks through one of the 256 parts of the blob store for blobs that are not in
// the database, and adds them, so RemoveUnusedBlobs removes them after a day. A server that
// stopped while a message came in can leave one. It returns how many. It also has
// RemoveUnusedBlobs look at those in the database that nothing uses, see checkLater.
func (s *Store) AdoptBlobs(ctx context.Context, part byte) (int, error) {
	stored, err := s.blobs.List(ctx, part)
	if err != nil {
		return 0, err
	}
	known, unused, err := s.knownBlobs(ctx, part)
	if err != nil {
		return 0, err
	}
	for _, id := range unused {
		if _, err := s.exec(ctx, "UPDATE blobs SET check_after = ? WHERE hash = ? AND check_after IS NULL", s.now().Add(blobGrace), id[:]); err != nil {
			return 0, err
		}
	}
	adopted := 0
	for _, ref := range stored {
		if known[ref.ID] {
			continue
		}
		// It can have been added since, or be added right now.
		res, err := s.exec(ctx, `INSERT INTO blobs (hash, size, check_after) VALUES (?, ?, ?)`+s.dialect.OnDuplicate("hash", ""), ref.ID[:], ref.Size, s.now().Add(blobGrace))
		if err != nil {
			return adopted, err
		}
		if n, err := res.RowsAffected(); err == nil && n == 1 {
			adopted++
		}
	}
	return adopted, nil
}

// knownBlobs gives the blobs in a part that the database has. unused are those that nothing
// uses, while nobody will look at them.
func (s *Store) knownBlobs(ctx context.Context, part byte) (known map[blob.ID]bool, unused []blob.ID, err error) {
	first, last := blob.ID{part}, blob.ID(bytes.Repeat([]byte{0xff}, len(blob.ID{})))
	last[0] = part
	rows, err := s.db.QueryContext(ctx, "SELECT hash, check_after IS NULL"+andUnused+" FROM blobs WHERE hash BETWEEN ? AND ?", first[:], last[:])
	if err != nil {
		return nil, nil, err
	}
	known = map[blob.ID]bool{}
	err = scanAll(rows, func() error {
		var hash []byte
		var lost bool
		if err := rows.Scan(&hash, &lost); err != nil {
			return err
		}
		known[blob.ID(hash)] = true
		if lost {
			unused = append(unused, blob.ID(hash))
		}
		return nil
	})
	return known, unused, err
}

// andUnused is SQL for a blob that no message uses, and that is not being sent.
const andUnused = `
	AND NOT EXISTS (SELECT 1 FROM messages WHERE messages.blob_hash = blobs.hash)
	AND NOT EXISTS (SELECT 1 FROM deleted_messages WHERE deleted_messages.blob_hash = blobs.hash)
	AND NOT EXISTS (SELECT 1 FROM outgoing WHERE outgoing.blob_hash = blobs.hash)
	AND NOT EXISTS (SELECT 1 FROM sieve_actions WHERE sieve_actions.blob_hash = blobs.hash)`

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

// removeIfUnused removes a blob, or marks it as in use when a message has it or it is still
// to be sent.
func (s *Store) removeIfUnused(ctx context.Context, id blob.ID, cutoff time.Time) (bool, error) {
	var gone bool
	err := s.transaction(ctx, func(tx *sql.Tx) error {
		res, err := s.mayFail(ctx, tx, "DELETE FROM blobs WHERE hash = ? AND check_after <= ?"+andUnused, id[:], cutoff)
		var n int64
		// A message that was added meanwhile holds the row with its foreign key.
		if err == nil {
			n, err = res.RowsAffected()
		} else if db.IsReferenced(err) {
			err = nil
		}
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
