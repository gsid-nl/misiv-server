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
	"io/fs"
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
	"github.com/gsid-nl/misiv-server/internal/db"
	"github.com/gsid-nl/misiv-server/internal/objstore"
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
	db      *sql.DB
	dialect db.Dialect
	dir     string
	server  string
	log     *slog.Logger
	now     func() time.Time
	// maxSize and maxAge are the constants, but smaller in tests.
	maxSize int64
	maxAge  time.Duration

	mu     sync.Mutex
	active map[uint64]*active
	paths  sync.Map
	// orphansAt is when Upkeep last looked for files without a segment.
	orphansAt time.Time

	// remote has copies of the sealed segments, and cache is how much of their files stay
	// here, see remote.go.
	remote objstore.Store
	cache  int64

	// old is where the blobs were before, until Move moved them all, see move.go.
	old    atomic.Pointer[blob.Disk]
	moveMu sync.Mutex
	moving moving
	// afterMove is for an account whose messages are all in segments, see SetAfterMove.
	afterMove func(ctx context.Context, account uint64) error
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
		db: database, dialect: db.DialectOf(database), dir: dir, server: server, log: log, now: func() time.Time { return time.Now().UTC() },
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

// open opens a segment of the account that nobody writes in, or makes a new one. A segment of a
// process that stopped is used again, cut back to what the database has; one that another process
// of this server writes in is locked (see segment.Writer).
func (s *Store) open(ctx context.Context, a *active) error {
	rows, err := s.db.QueryContext(ctx, `SELECT id, size, created_at FROM segments
		WHERE account_id = ? AND server = ? AND sealed = 0 AND generation = 0 ORDER BY id DESC LIMIT 10`, a.account, s.server)
	if err != nil {
		return err
	}
	type candidate struct {
		id      uint64
		size    int64
		created time.Time
	}
	var list []candidate
	if err := scanRows(rows, func() error {
		var c candidate
		err := rows.Scan(&c.id, &c.size, &c.created)
		list = append(list, c)
		return err
	}); err != nil {
		return err
	}
	for _, c := range list {
		path := s.path(a.account, c.id)
		w, err := segment.OpenWriter(path, c.size)
		if err == nil {
			a.id, a.path, a.created = c.id, path, c.created
			a.start(w)
			return nil
		}
		if errors.Is(err, segment.ErrLocked) || s.now().Sub(c.created) < time.Minute {
			// Another writes in it, or is making it right now.
			continue
		}
		// What the database knows of it is safe; it only takes no more records.
		s.log.Error("a segment cannot be written in any more", "segment", c.id, "error", err)
		if _, err := s.db.ExecContext(ctx, "UPDATE segments SET sealed = 1 WHERE id = ?", c.id); err != nil {
			return err
		}
	}
	a.created = s.now()
	id, err := s.dialect.Insert(ctx, s.db, "INSERT INTO segments (account_id, server, size, created_at) VALUES (?, ?, ?, ?)",
		a.account, s.server, segment.HeaderSize, a.created)
	if err != nil {
		return err
	}
	a.id, a.path = id, s.path(a.account, id)
	w, err := segment.Create(a.path, segment.Info{ID: a.id, Account: a.account, Created: a.created.UnixNano()})
	if err != nil {
		s.db.ExecContext(ctx, "UPDATE segments SET sealed = 1 WHERE id = ?", a.id)
		return err
	}
	a.start(w)
	return nil
}

// start makes w the writer of the segment. SyncDeferred may sync it at the same time, as it finds
// the active segment before it is open.
func (a *active) start(w *segment.Writer) {
	a.syncMu.Lock()
	defer a.syncMu.Unlock()
	a.w = w
	a.written.Store(w.Size())
	a.synced = w.Size()
}

// scanRows calls scan for every row, and closes them.
func scanRows(rows *sql.Rows, scan func() error) error {
	defer rows.Close()
	for rows.Next() {
		if err := scan(); err != nil {
			return err
		}
	}
	return rows.Err()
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
	if a.w == nil || a.synced >= end {
		// Not open yet, or safe.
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

// add writes blobs in the segment of an account, and with sync waits until they are safe.
func (s *Store) add(ctx context.Context, account uint64, blobs []blob.Blob, content func(i int) (int64, io.Reader), sync bool) ([]placed, error) {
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
	if sync && len(list) > 0 {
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
	if err := s.recordTx(ctx, tx, list); err != nil {
		return err
	}
	return tx.Commit()
}

// recordTx is record in a transaction of the caller.
func (s *Store) recordTx(ctx context.Context, tx *sql.Tx, list []placed) error {
	ends := map[uint64]int64{}
	args := make([]any, 0, 5*len(list))
	for _, p := range list {
		args = append(args, p.id[:], p.segment, p.at.Offset, p.at.Length, p.size)
		ends[p.segment] = max(ends[p.segment], p.at.End())
	}
	// The segments first, in order, as Delete does: a removal waits for this or this for it.
	for _, id := range slices.Sorted(maps.Keys(ends)) {
		if _, err := tx.ExecContext(ctx, "UPDATE segments SET size = GREATEST(size, ?) WHERE id = ?", ends[id], id); err != nil {
			return err
		}
	}
	_, err := tx.ExecContext(ctx, "INSERT INTO blob_locations (hash, segment_id, position, length, size) VALUES "+
		strings.Repeat("(?, ?, ?, ?, ?), ", len(list)-1)+"(?, ?, ?, ?, ?)"+s.dialect.OnDuplicate("hash", ""), args...)
	return err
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
	}, true)
	if err != nil {
		return err
	}
	return s.record(ctx, list)
}

// PutDeferred is Put without the sync, for bytes that are safe in the queue folder until
// SyncDeferred returns, see blob.Deferrer. A blob that has a place already is read to see that its
// record is whole, and written again when it is not.
func (s *Store) PutDeferred(ctx context.Context, content *blob.Spool) error {
	record, err := s.PlaceDeferred(ctx, content)
	if err != nil || record == nil {
		return err
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err := record(ctx, tx); err != nil {
		return err
	}
	return tx.Commit()
}

// PlaceDeferred is PutDeferred, but leaves the place of a new record to the transaction of the
// caller, see blob.TxDeferrer. A record that replaces one that was not whole gets its place at
// once: that happens only after a crash.
func (s *Store) PlaceDeferred(ctx context.Context, content *blob.Spool) (func(context.Context, *sql.Tx) error, error) {
	ref, err := content.Ref()
	if err != nil {
		return nil, err
	}
	broken := false
	switch whole, err := s.whole(ctx, ref.ID); {
	case errors.Is(err, blob.ErrNotFound):
	case err != nil:
		return nil, err
	case whole:
		return nil, nil
	default:
		broken = true
	}
	list, err := s.add(ctx, blob.AccountOf(ctx), []blob.Blob{{ID: ref.ID}}, func(int) (int64, io.Reader) {
		return ref.Size, content.Reader()
	}, false)
	if err != nil {
		return nil, err
	}
	if broken {
		return nil, s.replace(ctx, list[0])
	}
	return func(ctx context.Context, tx *sql.Tx) error { return s.recordTx(ctx, tx, list) }, nil
}

// whole tells whether the record of a blob is there with all of its bytes, or gives
// blob.ErrNotFound when the blob has no place.
func (s *Store) whole(ctx context.Context, id blob.ID) (bool, error) {
	seg, offset, err := s.Record(ctx, id)
	if errors.Is(err, blob.ErrNotFound) || ctx.Err() != nil {
		return false, err
	}
	if err == nil {
		var h segment.Header
		h, err = seg.Check(offset)
		seg.Close()
		if err == nil && h.ID != id {
			err = fmt.Errorf("%w: the record at %d is of blob %s", segment.ErrCorrupt, offset, h.ID)
		}
	}
	if err != nil {
		s.log.Warn("the record of a blob is not whole, and is written again", "blob", id, "error", err)
		return false, nil
	}
	return true, nil
}

// replace gives a blob the place of a new record, instead of the one whose record was not whole:
// that one is dead.
func (s *Store) replace(ctx context.Context, p placed) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var old uint64
	var length int64
	err = tx.QueryRowContext(ctx, "SELECT segment_id, length FROM blob_locations WHERE hash = ? FOR UPDATE", p.id[:]).Scan(&old, &length)
	if errors.Is(err, sql.ErrNoRows) {
		// Removed meanwhile; then this is its place, as any new one.
		tx.Rollback()
		return s.record(ctx, []placed{p})
	}
	if err != nil {
		return err
	}
	// The segments in order, as record does.
	for _, id := range slices.Compact(slices.Sorted(slices.Values([]uint64{old, p.segment}))) {
		var dead, end int64
		if id == old {
			dead = length
		}
		if id == p.segment {
			end = p.at.End()
		}
		if _, err := tx.ExecContext(ctx, "UPDATE segments SET dead = dead + ?, size = GREATEST(size, ?) WHERE id = ?", dead, end, id); err != nil {
			return err
		}
	}
	if _, err := tx.ExecContext(ctx, "UPDATE blob_locations SET segment_id = ?, position = ?, length = ?, size = ? WHERE hash = ?",
		p.segment, p.at.Offset, p.at.Length, p.size, p.id[:]); err != nil {
		return err
	}
	return tx.Commit()
}

// SyncDeferred makes what PutDeferred wrote safe: one sync for each segment that has records that
// are not, all at the same time.
func (s *Store) SyncDeferred() error {
	s.mu.Lock()
	list := slices.Collect(maps.Values(s.active))
	s.mu.Unlock()
	var mu sync.Mutex
	var errs []error
	var wg sync.WaitGroup
	for _, a := range list {
		wg.Go(func() {
			if err := a.syncTo(a.written.Load()); err != nil {
				mu.Lock()
				errs = append(errs, fmt.Errorf("segment %d: %w", a.id, err))
				mu.Unlock()
			}
		})
	}
	wg.Wait()
	return errors.Join(errs...)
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
			}, true)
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
	f, err := s.openSegment(ctx, id)
	old := s.old.Load()
	if old == nil || !errors.Is(err, blob.ErrNotFound) {
		return f, err
	}
	if f, err := old.Open(ctx, id); !errors.Is(err, blob.ErrNotFound) {
		return f, err
	}
	// Moved just now: its place is in the database before its file goes.
	return s.openSegment(ctx, id)
}

// openSegment opens a blob that is in a segment.
func (s *Store) openSegment(ctx context.Context, id blob.ID) (blob.File, error) {
	segmentID, at, err := s.location(ctx, id)
	if err != nil {
		return nil, err
	}
	seg, err := s.openSeg(ctx, segmentID)
	if errors.Is(err, fs.ErrNotExist) {
		// Compacted just now: the blob has another place.
		if segmentID, at, err = s.location(ctx, id); err != nil {
			return nil, err
		}
		seg, err = s.openSeg(ctx, segmentID)
	}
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

// Record gives the segment that has the record of a blob, and where in it, for a backup that
// copies the record as it is. The caller closes the segment. A blob that is not in a segment, also
// one that is not moved there yet, is blob.ErrNotFound.
func (s *Store) Record(ctx context.Context, id blob.ID) (*segment.Segment, int64, error) {
	var err error
	// Twice: a compaction can move it between reading its place and opening the segment.
	for range 2 {
		var (
			segmentID uint64
			at        segment.Location
			seg       *segment.Segment
		)
		if segmentID, at, err = s.location(ctx, id); err != nil {
			return nil, 0, err
		}
		if seg, err = s.openSeg(ctx, segmentID); err == nil {
			return seg, at.Offset, nil
		}
		if !errors.Is(err, fs.ErrNotExist) {
			break
		}
	}
	return nil, 0, err
}

// file is a blob that keeps its segment open until it is closed.
// file is a blob in a segment; closing it closes the segment, or lets go of it.
type file struct {
	blob.File
	seg io.Closer
}

func (f file) Close() error { return errors.Join(f.File.Close(), f.seg.Close()) }

// Delete removes a blob. Its record is dead from then on, and a large one gets a hole punched in it
// at once.
func (s *Store) Delete(ctx context.Context, id blob.ID) error {
	if old := s.old.Load(); old != nil {
		if err := old.Delete(ctx, id); err != nil {
			return err
		}
	}
	// Twice: a compaction can move the blob between reading its place and removing it.
	for range 2 {
		segmentID, at, removed, err := s.delete(ctx, id)
		if err != nil || !removed {
			if errors.Is(err, blob.ErrNotFound) {
				err = nil
			}
			if err != nil || segmentID == 0 {
				return err
			}
			continue
		}
		if at.Length < punchFrom {
			return nil
		}
		path, err := s.segmentPath(ctx, segmentID)
		if err != nil {
			return err
		}
		err = segment.Remove(path, at.Offset)
		if errors.Is(err, fs.ErrNotExist) {
			// Only in object storage: its copy keeps the bytes until a compaction.
			err = nil
		}
		return err
	}
	return nil
}

// delete removes the place of a blob, and tells where it was. Without removed, a compaction moved
// it meanwhile when segmentID is not 0.
func (s *Store) delete(ctx context.Context, id blob.ID) (segmentID uint64, at segment.Location, removed bool, err error) {
	segmentID, at, err = s.location(ctx, id)
	if err != nil {
		return 0, at, false, err
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, at, false, err
	}
	defer tx.Rollback()
	// The segment first, as record does.
	if _, err := tx.ExecContext(ctx, "UPDATE segments SET dead = dead + ? WHERE id = ?", at.Length, segmentID); err != nil {
		return 0, at, false, err
	}
	res, err := tx.ExecContext(ctx, "DELETE FROM blob_locations WHERE hash = ? AND segment_id = ? AND position = ?", id[:], segmentID, at.Offset)
	if err != nil {
		return 0, at, false, err
	}
	if n, err := res.RowsAffected(); err != nil || n == 0 {
		// Removed by another, or moved.
		return segmentID, at, false, err
	}
	return segmentID, at, true, tx.Commit()
}

// List gives the blobs whose ID starts with a byte, also those that are not moved yet.
func (s *Store) List(ctx context.Context, first byte) ([]blob.Ref, error) {
	list, err := s.list(ctx, first)
	old := s.old.Load()
	if err != nil || old == nil {
		return list, err
	}
	before, err := old.List(ctx, first)
	if errors.Is(err, fs.ErrNotExist) {
		// Moved by another process, which removed the directory.
		return list, nil
	}
	if err != nil {
		return nil, err
	}
	known := make(map[blob.ID]bool, len(list))
	for _, ref := range list {
		known[ref.ID] = true
	}
	for _, ref := range before {
		if !known[ref.ID] {
			list = append(list, ref)
		}
	}
	return list, nil
}

func (s *Store) list(ctx context.Context, first byte) ([]blob.Ref, error) {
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

// Close closes the segments this server writes in, without sealing them. What PutDeferred wrote
// is synced first.
func (s *Store) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	var errs []error
	for account, a := range s.active {
		a.mu.Lock()
		if a.w != nil && !a.sealed {
			a.syncMu.Lock()
			if a.synced < a.written.Load() {
				errs = append(errs, a.w.Sync())
			}
			a.synced = a.written.Load()
			a.syncMu.Unlock()
			errs = append(errs, a.w.Close())
		}
		a.sealed = true
		a.mu.Unlock()
		delete(s.active, account)
	}
	return errors.Join(errs...)
}

func marks(n int) string { return strings.TrimSuffix(strings.Repeat("?, ", n), ", ") }
