// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

// Package segstore is a blob store that keeps blobs in segments per account (internal/segment),
// with the place of every blob in the database. docs/mailstore.md says why.
//
// A blob is kept once, in a segment of the account it was first stored for, also when more
// accounts have it. A blob that was stored for no account goes to the segments of account 0.
package segstore

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/sys/unix"

	"github.com/gsid-nl/misiv-server/internal/blob"
	"github.com/gsid-nl/misiv-server/internal/segment"
)

const (
	// maxSize is the size at which a segment is sealed.
	maxSize = 64 << 20
	// maxAge is the age at which a segment is sealed, also when it is small.
	maxAge = 7 * 24 * time.Hour
	// punchFrom is the size from which a removed record gets a hole punched in it at once.
	punchFrom = 256 << 10
)

// Store keeps blobs in segments.
type Store struct {
	db     *sql.DB
	dir    string
	server string
	log    *slog.Logger
	now    func() time.Time
	// maxSize and maxAge are the constants, but smaller in tests.
	maxSize int64
	maxAge  time.Duration

	mu     sync.Mutex
	active map[uint64]*active
	paths  sync.Map
}

// active is the segment of an account that this server writes in.
type active struct {
	account uint64
	id      uint64
	path    string
	created time.Time

	// mu is held while a record is written, and to seal it.
	mu      sync.Mutex
	w       *segment.Writer
	sealed  bool
	written atomic.Int64

	// syncMu is held while it is synced, so that one sync is enough for all who wait for one.
	syncMu sync.Mutex
	synced int64
}

// New opens the segments in dir. server is the name of this server: only it writes in the
// segments it started.
func New(database *sql.DB, dir, server string, log *slog.Logger) (*Store, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	if server == "" {
		return nil, errors.New("segstore: a server without a name")
	}
	return &Store{
		db: database, dir: dir, server: server, log: log, now: func() time.Time { return time.Now().UTC() },
		maxSize: maxSize, maxAge: maxAge, active: map[uint64]*active{},
	}, nil
}

// path is where a segment is: in a directory of its account, among 256 for all accounts.
func (s *Store) path(account, id uint64) string {
	return filepath.Join(s.dir, fmt.Sprintf("%02x", account&0xff), strconv.FormatUint(account, 10), strconv.FormatUint(id, 10)+".seg")
}

// segmentPath gives the path of a segment by its ID.
func (s *Store) segmentPath(ctx context.Context, id uint64) (string, error) {
	if p, ok := s.paths.Load(id); ok {
		return p.(string), nil
	}
	var account uint64
	if err := s.db.QueryRowContext(ctx, "SELECT account_id FROM segments WHERE id = ?", id).Scan(&account); err != nil {
		return "", fmt.Errorf("segment %d: %w", id, err)
	}
	p := s.path(account, id)
	s.paths.Store(id, p)
	return p, nil
}

// writer gives the active segment of an account with its mu held, after it sealed one that is
// full or old.
func (s *Store) writer(ctx context.Context, account uint64) (*active, error) {
	for {
		s.mu.Lock()
		a := s.active[account]
		if a == nil {
			a = &active{account: account}
			s.active[account] = a
		}
		s.mu.Unlock()
		a.mu.Lock()
		if a.sealed {
			// Another took its place.
			a.mu.Unlock()
			continue
		}
		if a.w == nil {
			if err := s.open(ctx, a); err != nil {
				s.drop(a)
				a.mu.Unlock()
				return nil, err
			}
		}
		if a.w.Size() < s.maxSize && s.now().Sub(a.created) < s.maxAge {
			return a, nil
		}
		err := s.seal(ctx, a)
		a.mu.Unlock()
		if err != nil {
			return nil, err
		}
	}
}

// drop takes a segment from the active ones, so that the next record makes a new one.
func (s *Store) drop(a *active) {
	a.sealed = true
	s.mu.Lock()
	if s.active[a.account] == a {
		delete(s.active, a.account)
	}
	s.mu.Unlock()
}

// open opens the segment this server was writing in for the account, or makes a new one.
func (s *Store) open(ctx context.Context, a *active) error {
	var size int64
	err := s.db.QueryRowContext(ctx, `SELECT id, size, created_at FROM segments
		WHERE account_id = ? AND server = ? AND sealed = 0 ORDER BY id DESC LIMIT 1`, a.account, s.server).Scan(&a.id, &size, &a.created)
	if err == nil {
		a.path = s.path(a.account, a.id)
		w, err := segment.OpenWriter(a.path, size)
		if err == nil {
			a.w = w
			a.written.Store(w.Size())
			a.synced = w.Size()
			return nil
		}
		// What the database knows of it is safe; it only takes no more records.
		s.log.Error("a segment cannot be written in any more", "segment", a.id, "error", err)
		if _, err := s.db.ExecContext(ctx, "UPDATE segments SET sealed = 1 WHERE id = ?", a.id); err != nil {
			return err
		}
	} else if !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	a.created = s.now()
	res, err := s.db.ExecContext(ctx, "INSERT INTO segments (account_id, server, size, created_at) VALUES (?, ?, ?, ?)",
		a.account, s.server, segment.HeaderSize, a.created)
	if err != nil {
		return err
	}
	id, err := res.LastInsertId()
	if err != nil {
		return err
	}
	a.id, a.path = uint64(id), s.path(a.account, uint64(id))
	w, err := segment.Create(a.path, segment.Info{ID: a.id, Account: a.account, Created: a.created.UnixNano()})
	if err != nil {
		s.db.ExecContext(ctx, "UPDATE segments SET sealed = 1 WHERE id = ?", a.id)
		return err
	}
	a.w = w
	a.written.Store(w.Size())
	a.synced = w.Size()
	return nil
}

// seal seals the segment and takes it from the active ones. The caller holds its mu.
func (s *Store) seal(ctx context.Context, a *active) error {
	a.syncMu.Lock()
	defer a.syncMu.Unlock()
	if err := a.w.Seal(); err != nil {
		return err
	}
	// Everything in it is safe now.
	a.synced = a.written.Load()
	s.drop(a)
	_, err := s.db.ExecContext(ctx, "UPDATE segments SET sealed = 1 WHERE id = ?", a.id)
	return err
}

// syncTo makes the records safe up to end. Who comes while another syncs waits for that one, and
// often finds that it is done then.
func (a *active) syncTo(end int64) error {
	a.syncMu.Lock()
	defer a.syncMu.Unlock()
	if a.synced >= end {
		return nil
	}
	target := a.written.Load()
	if err := a.w.Sync(); err != nil {
		return err
	}
	a.synced = target
	return nil
}

// placed is a record that is safe in its segment, and not yet in the database.
type placed struct {
	id      blob.ID
	size    int64
	segment uint64
	at      segment.Location
}

// add writes blobs in the segment of an account and waits until they are safe.
func (s *Store) add(ctx context.Context, account uint64, blobs []blob.Blob, content func(i int) (int64, io.Reader)) ([]placed, error) {
	a, err := s.writer(ctx, account)
	if err != nil {
		return nil, err
	}
	var list []placed
	for i, b := range blobs {
		if a.w.Size() >= s.maxSize {
			if err = s.seal(ctx, a); err != nil {
				break
			}
			a.mu.Unlock()
			if a, err = s.writer(ctx, account); err != nil {
				return nil, err
			}
		}
		size, r := content(i)
		var at segment.Location
		if at, err = a.w.Append(segment.Message, b.ID, size, r); err != nil {
			err = fmt.Errorf("blob %s: %w", b.ID, err)
			break
		}
		a.written.Store(at.End())
		list = append(list, placed{b.ID, size, a.id, at})
	}
	a.mu.Unlock()
	if err != nil {
		return nil, err
	}
	// Sealed ones are synced already, so only the last one can need it.
	if len(list) > 0 {
		if err := a.syncTo(list[len(list)-1].at.End()); err != nil {
			return nil, err
		}
	}
	return list, nil
}

// known tells which of the blobs have a place already.
func (s *Store) known(ctx context.Context, ids []blob.ID) (map[blob.ID]bool, error) {
	known := map[blob.ID]bool{}
	for start := 0; start < len(ids); start += 500 {
		part := ids[start:min(start+500, len(ids))]
		args := make([]any, len(part))
		for i := range part {
			args[i] = part[i][:]
		}
		rows, err := s.db.QueryContext(ctx, "SELECT hash FROM blob_locations WHERE hash IN ("+marks(len(part))+")", args...)
		if err != nil {
			return nil, err
		}
		for rows.Next() {
			var hash []byte
			if err := rows.Scan(&hash); err != nil {
				rows.Close()
				return nil, err
			}
			known[blob.ID(hash)] = true
		}
		if err := errors.Join(rows.Err(), rows.Close()); err != nil {
			return nil, err
		}
	}
	return known, nil
}

// record puts the places of the records in the database, with the new sizes of their segments.
// A blob that has a place already keeps it; its new record is never read.
func (s *Store) record(ctx context.Context, list []placed) error {
	if len(list) == 0 {
		return nil
	}
	ends := map[uint64]int64{}
	args := make([]any, 0, 5*len(list))
	for _, p := range list {
		args = append(args, p.id[:], p.segment, p.at.Offset, p.at.Length, p.size)
		ends[p.segment] = max(ends[p.segment], p.at.End())
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	// The segments first, in order: the foreign keys of the places only share their locks then,
	// and two of these never wait for each other.
	for _, id := range slices.Sorted(maps.Keys(ends)) {
		if _, err := tx.ExecContext(ctx, "UPDATE segments SET size = GREATEST(size, ?) WHERE id = ?", ends[id], id); err != nil {
			return err
		}
	}
	if _, err := tx.ExecContext(ctx, "INSERT INTO blob_locations (hash, segment_id, position, length, size) VALUES "+
		strings.Repeat("(?, ?, ?, ?, ?), ", len(list)-1)+"(?, ?, ?, ?, ?) ON DUPLICATE KEY UPDATE hash = hash", args...); err != nil {
		return err
	}
	return tx.Commit()
}

// Put stores what is in the spool, in a segment of the account of blob.ForAccount.
func (s *Store) Put(ctx context.Context, content *blob.Spool) error {
	ref, err := content.Ref()
	if err != nil {
		return err
	}
	if known, err := s.known(ctx, []blob.ID{ref.ID}); err != nil || known[ref.ID] {
		return err
	}
	list, err := s.add(ctx, blob.AccountOf(ctx), []blob.Blob{{ID: ref.ID}}, func(int) (int64, io.Reader) {
		return ref.Size, content.Reader()
	})
	if err != nil {
		return err
	}
	return s.record(ctx, list)
}

// PutAll stores many small blobs, each in a segment of an account that has it.
func (s *Store) PutAll(ctx context.Context, blobs []blob.Blob) error {
	ids := make([]blob.ID, len(blobs))
	for i, b := range blobs {
		ids[i] = b.ID
	}
	known, err := s.known(ctx, ids)
	if err != nil {
		return err
	}
	var todo []blob.Blob
	for _, b := range blobs {
		if !known[b.ID] {
			todo = append(todo, b)
			known[b.ID] = true
		}
	}
	if len(todo) == 0 {
		return nil
	}
	owners, err := s.owners(ctx, todo)
	if err != nil {
		return err
	}
	byAccount := map[uint64][]blob.Blob{}
	for _, b := range todo {
		byAccount[owners[b.ID]] = append(byAccount[owners[b.ID]], b)
	}
	// The accounts at the same time, so that their segments are synced at the same time too.
	var mu sync.Mutex
	var all []placed
	var errs []error
	var wg sync.WaitGroup
	for account, list := range byAccount {
		wg.Go(func() {
			done, err := s.add(ctx, account, list, func(i int) (int64, io.Reader) {
				return int64(len(list[i].Data)), bytes.NewReader(list[i].Data)
			})
			mu.Lock()
			defer mu.Unlock()
			all = append(all, done...)
			if err != nil {
				errs = append(errs, err)
			}
		})
	}
	wg.Wait()
	if err := errors.Join(errs...); err != nil {
		return err
	}
	return s.record(ctx, all)
}

// owners gives an account that has each blob: one with it in a message, or one that uploaded it.
func (s *Store) owners(ctx context.Context, blobs []blob.Blob) (map[blob.ID]uint64, error) {
	args := make([]any, len(blobs))
	for i := range blobs {
		args[i] = blobs[i].ID[:]
	}
	in := marks(len(blobs))
	rows, err := s.db.QueryContext(ctx, `SELECT blob_hash, MIN(account_id) FROM messages WHERE blob_hash IN (`+in+`) GROUP BY blob_hash
		UNION ALL SELECT hash, MIN(account_id) FROM uploads WHERE hash IN (`+in+`) GROUP BY hash`, append(args, args...)...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	owners := map[blob.ID]uint64{}
	for rows.Next() {
		var hash []byte
		var account uint64
		if err := rows.Scan(&hash, &account); err != nil {
			return nil, err
		}
		if _, ok := owners[blob.ID(hash)]; !ok {
			owners[blob.ID(hash)] = account
		}
	}
	return owners, rows.Err()
}

// location gives where a blob is.
func (s *Store) location(ctx context.Context, id blob.ID) (segmentID uint64, at segment.Location, err error) {
	err = s.db.QueryRowContext(ctx, "SELECT segment_id, position, length FROM blob_locations WHERE hash = ?", id[:]).
		Scan(&segmentID, &at.Offset, &at.Length)
	if errors.Is(err, sql.ErrNoRows) {
		err = blob.ErrNotFound
	}
	return segmentID, at, err
}

// Open opens a blob, or returns blob.ErrNotFound.
func (s *Store) Open(ctx context.Context, id blob.ID) (blob.File, error) {
	segmentID, at, err := s.location(ctx, id)
	if err != nil {
		return nil, err
	}
	path, err := s.segmentPath(ctx, segmentID)
	if err != nil {
		return nil, err
	}
	seg, err := segment.Open(path)
	if err != nil {
		return nil, err
	}
	f, h, err := seg.Open(at.Offset)
	if err == nil && h.ID != id {
		err = fmt.Errorf("%w: segment %d at %d has blob %s, not %s", segment.ErrCorrupt, segmentID, at.Offset, h.ID, id)
	}
	if err != nil {
		seg.Close()
		if errors.Is(err, segment.ErrRemoved) {
			err = blob.ErrNotFound
		}
		return nil, err
	}
	return file{f, seg}, nil
}

// file is a blob that keeps its segment open until it is closed.
type file struct {
	blob.File
	seg *segment.Segment
}

func (f file) Close() error { return errors.Join(f.File.Close(), f.seg.Close()) }

// Delete removes a blob. Its record is dead from then on, and a large one gets a hole punched in it
// at once.
func (s *Store) Delete(ctx context.Context, id blob.ID) error {
	segmentID, at, err := s.location(ctx, id)
	if errors.Is(err, blob.ErrNotFound) {
		return nil
	} else if err != nil {
		return err
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	// The segment first, as record does.
	if _, err := tx.ExecContext(ctx, "UPDATE segments SET dead = dead + ? WHERE id = ?", at.Length, segmentID); err != nil {
		return err
	}
	res, err := tx.ExecContext(ctx, "DELETE FROM blob_locations WHERE hash = ? AND segment_id = ? AND position = ?", id[:], segmentID, at.Offset)
	if err != nil {
		return err
	}
	if n, err := res.RowsAffected(); err != nil || n == 0 {
		// Another removed it.
		return err
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	if at.Length < punchFrom {
		return nil
	}
	path, err := s.segmentPath(ctx, segmentID)
	if err != nil {
		return err
	}
	return segment.Remove(path, at.Offset)
}

// List gives the blobs whose ID starts with a byte.
func (s *Store) List(ctx context.Context, first byte) ([]blob.Ref, error) {
	from, to := blob.ID{first}, blob.ID{}
	for i := range to {
		to[i] = 0xff
	}
	to[0] = first
	rows, err := s.db.QueryContext(ctx, "SELECT hash, size FROM blob_locations WHERE hash BETWEEN ? AND ?", from[:], to[:])
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var list []blob.Ref
	for rows.Next() {
		var hash []byte
		var ref blob.Ref
		if err := rows.Scan(&hash, &ref.Size); err != nil {
			return nil, err
		}
		ref.ID = blob.ID(hash)
		list = append(list, ref)
	}
	return list, rows.Err()
}

// Check tells whether segments can be written now.
func (s *Store) Check(ctx context.Context) error {
	if err := unix.Access(s.dir, unix.W_OK); err != nil {
		return fmt.Errorf("%s: %w", s.dir, err)
	}
	return s.db.PingContext(ctx)
}

// Close closes the segments this server writes in, without sealing them.
func (s *Store) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	var errs []error
	for account, a := range s.active {
		a.mu.Lock()
		if a.w != nil && !a.sealed {
			errs = append(errs, a.w.Close())
		}
		a.sealed = true
		a.mu.Unlock()
		delete(s.active, account)
	}
	return errors.Join(errs...)
}

func marks(n int) string { return strings.TrimSuffix(strings.Repeat("?, ", n), ", ") }
