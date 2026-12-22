// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

package segstore

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"os"
	"runtime"
	"slices"
	"strings"
	"time"

	"golang.org/x/sys/unix"

	"github.com/gsid-nl/misiv-server/internal/blob"
	"github.com/gsid-nl/misiv-server/internal/segment"
)

// A server that kept a file per blob (MISIV_MAIL_STORE=files or maildir) and switched to
// segments has its blobs moved by Move. Until a blob is moved, Open, Delete and List find it in
// the old store.

const (
	// moveGeneration is the generation of the segments that Move writes in: the mail in them is
	// old already, and a generation above 0 keeps them from being written in as active segments.
	moveGeneration = 1
	// moveBatch and moveBatchBytes are how many blobs or bytes Move writes before it syncs them
	// and gives them their places.
	moveBatch      = 500
	moveBatchBytes = 64 << 20
)

// moving is how far Move got, in this process. A process that starts again looks at the
// accounts that are done once more, which costs a query each.
type moving struct {
	// account is the last account whose messages were moved.
	account uint64
	// accounts: the messages of all accounts are moved.
	accounts bool
	// part is the next of the 256 parts of the old store to move what is left of.
	part int
	// broken is how many files are left because they do not have the bytes of their names.
	broken int
	// done: all was moved that can be.
	done bool
}

// SetOld has the blobs in old found until Move moved them into segments.
func (s *Store) SetOld(old *blob.Disk) { s.old.Store(old) }

// SetAfterMove has after called for each account once all its messages are in segments, by Move:
// once in each process, also for an account that was moved before, such as a maildir that has
// to go to its backup. When it fails, the log says so and Move goes on with the next account; a
// process that starts again tries once more. Call it before Move.
func (s *Store) SetAfterMove(after func(ctx context.Context, account uint64) error) {
	s.afterMove = after
}

// Moved tells whether no blob is left to move, as far as this process knows.
func (s *Store) Moved() bool { return s.old.Load() == nil }

// Move moves blobs from the old store into segments, with the lowest priority for the disk:
// the messages of the next account in the order they came in, or when all accounts are done what
// is left in one part of the old store (uploads, mail being sent, files the database does not
// know). When nothing is left it removes the directory of the old store. It tells whether there is
// more to do; not when another process is moving.
func (s *Store) Move(ctx context.Context) (more bool, err error) {
	old := s.old.Load()
	if old == nil {
		return false, nil
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		// A thread of its own, which ends with this goroutine, see Upkeep.
		runtime.LockOSThread()
		idleIO()
		more, err = s.moveOld(ctx, old)
	}()
	<-done
	return more, err
}

func (s *Store) moveOld(ctx context.Context, old *blob.Disk) (bool, error) {
	s.moveMu.Lock()
	defer s.moveMu.Unlock()
	if s.moving.done {
		return false, nil
	}
	// One process at a time: two would only cost dead bytes, but they would cost them a lot.
	dir, err := os.Open(old.Dir())
	if errors.Is(err, fs.ErrNotExist) {
		// Another process moved the last of it.
		s.old.CompareAndSwap(old, nil)
		return false, nil
	}
	if err != nil {
		return false, err
	}
	defer dir.Close()
	if err := lockDir(dir); errors.Is(err, errMoving) {
		return false, nil
	} else if err != nil {
		return false, err
	}
	switch {
	case !s.moving.accounts:
		var account uint64
		err := s.db.QueryRowContext(ctx, "SELECT id FROM accounts WHERE id > ? ORDER BY id LIMIT 1", s.moving.account).Scan(&account)
		if errors.Is(err, sql.ErrNoRows) {
			s.moving.accounts = true
			return true, nil
		}
		if err != nil {
			return false, err
		}
		if err := s.moveAccount(ctx, old, account); err != nil {
			return false, fmt.Errorf("account %d: %w", account, err)
		}
		if err := s.afterMoved(ctx, account); err != nil {
			if ctx.Err() != nil {
				return false, ctx.Err()
			}
			s.log.Error("after the mail of an account was moved into segments", "account", account, "error", err)
		}
		s.moving.account = account
		return true, nil
	case s.moving.part < 256:
		if err := s.movePart(ctx, old, byte(s.moving.part)); err != nil {
			return false, fmt.Errorf("part %02x: %w", s.moving.part, err)
		}
		s.moving.part++
		return true, nil
	}
	if err := old.RemoveIfEmpty(); err != nil {
		// Nothing writes there any more: what is left could not be moved, and is read from there.
		// A process that starts again tries once more.
		s.moving.done = true
		s.log.Error("all mail that could be moved is in segments, but the directory of the files is not empty", "dir", old.Dir(), "broken", s.moving.broken, "error", err)
		return false, nil
	}
	s.old.Store(nil)
	s.log.Info("all mail is in segments now, and the directory of the files is removed", "dir", old.Dir())
	return false, nil
}

// errMoving: another process is moving.
var errMoving = errors.New("segstore: another process moves the files")

// lockDir locks the directory of the old store, until it is closed.
func lockDir(dir *os.File) error {
	err := unix.Flock(int(dir.Fd()), unix.LOCK_EX|unix.LOCK_NB)
	if errors.Is(err, unix.EWOULDBLOCK) {
		return errMoving
	}
	return err
}

// afterMoved calls afterMove for an account, once no message of it is outside the segments.
func (s *Store) afterMoved(ctx context.Context, account uint64) error {
	if s.afterMove == nil {
		return nil
	}
	var left int
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM messages m LEFT JOIN blob_locations l ON l.hash = m.blob_hash
		WHERE m.account_id = ? AND l.hash IS NULL`, account).Scan(&left); err != nil {
		return err
	}
	if left > 0 {
		return fmt.Errorf("%d of its messages are not in segments yet", left)
	}
	return s.afterMove(ctx, account)
}

// moveAccount moves the messages of an account, in the order they came in.
func (s *Store) moveAccount(ctx context.Context, old *blob.Disk, account uint64) (err error) {
	m := &mover{s: s, old: old, account: account}
	defer func() { err = errors.Join(err, m.close(ctx, err != nil)) }()
	var (
		afterAt time.Time
		afterID uint64
	)
	for first := true; ; first = false {
		query := `SELECT m.id, m.received_at, m.blob_hash FROM messages m LEFT JOIN blob_locations l ON l.hash = m.blob_hash
			WHERE m.account_id = ? AND l.hash IS NULL`
		args := []any{account}
		if !first {
			query += " AND (m.received_at > ? OR m.received_at = ? AND m.id > ?)"
			args = append(args, afterAt, afterAt, afterID)
		}
		rows, err := s.db.QueryContext(ctx, query+" ORDER BY m.received_at, m.id LIMIT ?", append(args, moveBatch)...)
		if err != nil {
			return err
		}
		var ids []blob.ID
		if err := scanRows(rows, func() error {
			var hash []byte
			err := rows.Scan(&afterID, &afterAt, &hash)
			ids = append(ids, blob.ID(hash))
			return err
		}); err != nil {
			return err
		}
		n := len(ids)
		if err := m.addAll(ctx, ids); err != nil {
			return err
		}
		if n < moveBatch {
			break
		}
		if err := ctx.Err(); err != nil {
			return err
		}
	}
	if err := m.flush(ctx); err != nil {
		return err
	}
	if m.moved > 0 {
		s.log.Info("the mail of an account is moved into segments", "account", account, "messages", m.moved, "bytes", m.bytes)
	}
	return nil
}

// movePart moves what is left in a part of the old store, to an account that has it or to account
// 0. What is in a segment already only goes from the old store.
func (s *Store) movePart(ctx context.Context, old *blob.Disk, part byte) error {
	refs, err := old.List(ctx, part)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	byAccount := map[uint64][]blob.ID{}
	for start := 0; start < len(refs); start += moveBatch {
		chunk := refs[start:min(start+moveBatch, len(refs))]
		ids := make([]blob.ID, len(chunk))
		for i, ref := range chunk {
			ids[i] = ref.ID
		}
		known, err := s.known(ctx, ids)
		if err != nil {
			return err
		}
		var todo []blob.Blob
		for _, id := range ids {
			if !known[id] {
				todo = append(todo, blob.Blob{ID: id})
			} else if err := old.Delete(ctx, id); err != nil {
				return err
			}
		}
		if len(todo) == 0 {
			continue
		}
		owners, err := s.owners(ctx, todo)
		if err != nil {
			return err
		}
		for _, b := range todo {
			byAccount[owners[b.ID]] = append(byAccount[owners[b.ID]], b.ID)
		}
	}
	for _, account := range slices.Sorted(maps.Keys(byAccount)) {
		m := &mover{s: s, old: old, account: account}
		err = m.addAll(ctx, byAccount[account])
		if err == nil {
			err = m.flush(ctx)
		}
		if err := errors.Join(err, m.close(ctx, err != nil)); err != nil {
			return err
		}
		if m.moved > 0 {
			s.log.Info("what was left of the files is moved into segments", "part", fmt.Sprintf("%02x", part), "account", account, "blobs", m.moved, "bytes", m.bytes)
		}
	}
	return nil
}

// mover writes blobs of the old store in segments of an account of its own, and removes them from
// the old store once they have their places.
type mover struct {
	s       *Store
	old     *blob.Disk
	account uint64
	t       *target
	batch   []placed
	size    int64
	// written is what is in batch, so that a blob in two messages is written once.
	written map[blob.ID]bool
	moved   int
	bytes   int64
}

// addAll writes blobs of the old store, in the order of ids. It reads them from the disk in the
// order of their places there, moveBatchBytes at a time: on a disk that spins that is up to ten
// times as fast as in the order they came in.
func (m *mover) addAll(ctx context.Context, ids []blob.ID) error {
	for len(ids) > 0 {
		read := m.old.ReadInOrder(ids, moveBatchBytes)
		for i, data := range read {
			if err := m.add(ctx, ids[i], data); err != nil {
				return err
			}
		}
		ids = ids[len(read):]
		if err := ctx.Err(); err != nil {
			return err
		}
	}
	return nil
}

// add writes a blob of the old store, with its bytes when they were read already. One that is not
// there is in the database yet, or was moved by another.
func (m *mover) add(ctx context.Context, id blob.ID, data []byte) error {
	if m.written[id] {
		return nil
	}
	var (
		r    io.Reader
		size int64
	)
	if data != nil {
		r, size = bytes.NewReader(data), int64(len(data))
	} else {
		f, err := m.old.Open(ctx, id)
		if errors.Is(err, blob.ErrNotFound) {
			return nil
		}
		if err != nil {
			return err
		}
		defer f.Close()
		size, err = f.Seek(0, io.SeekEnd)
		if err == nil {
			_, err = f.Seek(0, io.SeekStart)
		}
		if err != nil {
			return err
		}
		r = f
	}
	var err error
	if m.t != nil && m.t.w.Size() > segment.HeaderSize && m.t.w.Size()+size > m.s.maxSize {
		if err := m.flush(ctx); err != nil {
			return err
		}
		if err := m.s.finish(ctx, m.t); err != nil {
			return err
		}
		m.t = nil
	}
	if m.t == nil {
		if m.t, err = m.s.newTarget(ctx, m.account, moveGeneration); err != nil {
			return err
		}
	}
	at, err := m.t.w.Append(segment.Message, id, size, r)
	if errors.Is(err, blob.ErrCorrupt) {
		// A segment only has what its IDs stand for. It stays in the files, as it was.
		m.s.log.Error("a message in the files is not the bytes its name stands for, and stays there", "blob", id.String(), "account", m.account)
		m.s.moving.broken++
		return nil
	}
	if err != nil {
		return fmt.Errorf("blob %s: %w", id, err)
	}
	if m.written == nil {
		m.written = map[blob.ID]bool{}
	}
	m.written[id] = true
	m.batch = append(m.batch, placed{id, size, m.t.id, at})
	m.size += size
	if len(m.batch) >= moveBatch || m.size >= moveBatchBytes {
		return m.flush(ctx)
	}
	return nil
}

// flush syncs the target, gives the blobs their places in it, and removes them from the old store.
// A blob that got a place elsewhere meanwhile keeps that; its record here is dead.
func (m *mover) flush(ctx context.Context) error {
	if len(m.batch) == 0 {
		return nil
	}
	if err := m.t.w.Sync(); err != nil {
		return err
	}
	tx, err := m.s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	// The segment first, as record does.
	if _, err := tx.ExecContext(ctx, "UPDATE segments SET size = ? WHERE id = ?", m.t.w.Size(), m.t.id); err != nil {
		return err
	}
	args := make([]any, 0, 5*len(m.batch))
	for _, p := range m.batch {
		args = append(args, p.id[:], p.segment, p.at.Offset, p.at.Length, p.size)
	}
	if _, err := tx.ExecContext(ctx, "INSERT INTO blob_locations (hash, segment_id, position, length, size) VALUES "+
		strings.Repeat("(?, ?, ?, ?, ?), ", len(m.batch)-1)+"(?, ?, ?, ?, ?) ON DUPLICATE KEY UPDATE hash = hash", args...); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, "UPDATE segments SET dead = size - ? - (SELECT COALESCE(SUM(length), 0) FROM blob_locations WHERE segment_id = ?) WHERE id = ?",
		segment.HeaderSize, m.t.id, m.t.id); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	for _, p := range m.batch {
		if err := m.old.Delete(ctx, p.id); err != nil {
			return err
		}
	}
	m.moved += len(m.batch)
	m.bytes += m.size
	m.batch, m.size = m.batch[:0], 0
	clear(m.written)
	return nil
}

// close seals the target. After an error it leaves it as it is: the upkeep cuts it back to what
// the database has, and seals it.
func (m *mover) close(ctx context.Context, failed bool) error {
	if m.t == nil {
		return nil
	}
	t := m.t
	m.t = nil
	if failed {
		return t.w.Close()
	}
	return m.s.finish(ctx, t)
}
