// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

package segstore

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sys/unix"

	"github.com/gsid-nl/misiv-server/internal/blob"
	"github.com/gsid-nl/misiv-server/internal/segment"
)

const (
	// compactFrom is how much of a sealed segment is dead, in tenths, before it is compacted.
	compactFrom = 4
	// lastGeneration is the oldest: what lives through a compaction there stays there.
	lastGeneration = 3
	// checkEvery is how often every sealed segment is read and checked.
	checkEvery = 30 * 24 * time.Hour
	// checkPerRun is how many bytes of segments one run of Upkeep checks at most.
	checkPerRun = 256 << 20
	// orphanAge is how old a file of a segment without a row is before it goes: a new one has
	// its row a moment after its file.
	orphanAge = time.Hour
)

// Upkeep compacts the sealed segments of this server that are largely dead, removes those that
// are all dead, and checks a part of the others. It reads and writes with the lowest priority for
// the disk. The worker runs it every few minutes; each run does a part of the work.
func (s *Store) Upkeep(ctx context.Context) error {
	done := make(chan error, 1)
	go func() {
		// A thread of its own, which ends with this goroutine, so that its priority stays here.
		runtime.LockOSThread()
		idleIO()
		done <- errors.Join(s.sealLeftovers(ctx), s.compact(ctx), s.check(ctx), s.removeOrphans(ctx),
			s.upload(ctx), s.evict(ctx), s.removeRemote(ctx))
	}()
	return <-done
}

// idleIO gives the disk to this thread only when nobody else wants it. It does nothing where the
// scheduler of the disk does not know priorities.
func idleIO() {
	const whoProcess, classIdle, classShift = 1, 3, 13
	unix.Syscall(unix.SYS_IOPRIO_SET, whoProcess, 0, classIdle<<classShift)
}

// target is a segment that a compaction writes in.
type target struct {
	id, account uint64
	generation  int
	path        string
	w           *segment.Writer
}

// sealLeftovers seals the segments that a compaction was writing in when the server stopped:
// what the database knows of them is safe.
func (s *Store) sealLeftovers(ctx context.Context) error {
	rows, err := s.db.QueryContext(ctx, "SELECT id, account_id, size FROM segments WHERE server = ? AND sealed = 0 AND generation > 0", s.server)
	if err != nil {
		return err
	}
	type leftover struct {
		id, account uint64
		size        int64
	}
	var list []leftover
	if err := scanRows(rows, func() error {
		var l leftover
		err := rows.Scan(&l.id, &l.account, &l.size)
		list = append(list, l)
		return err
	}); err != nil {
		return err
	}
	for _, l := range list {
		w, err := segment.OpenWriter(s.path(l.account, l.id), l.size)
		if errors.Is(err, segment.ErrLocked) {
			// A compaction is busy with it.
			continue
		}
		if err == nil {
			err = w.Seal()
		}
		if err != nil {
			s.log.Error("a segment of a compaction that stopped cannot be sealed", "segment", l.id, "error", err)
		}
		if _, err := s.db.ExecContext(ctx, "UPDATE segments SET sealed = 1 WHERE id = ?", l.id); err != nil {
			return err
		}
	}
	return nil
}

// source is a sealed segment to compact.
type source struct {
	id, account uint64
	generation  int
}

// compact writes the live records of segments that are largely dead into new segments of the
// next generation, and removes the old ones.
func (s *Store) compact(ctx context.Context) error {
	rows, err := s.db.QueryContext(ctx, `SELECT id, account_id, generation FROM segments
		WHERE server = ? AND sealed = 1 AND dead * 10 >= size * ? ORDER BY account_id, generation, id LIMIT 100`, s.server, compactFrom)
	if err != nil {
		return err
	}
	var list []source
	if err := scanRows(rows, func() error {
		var src source
		err := rows.Scan(&src.id, &src.account, &src.generation)
		list = append(list, src)
		return err
	}); err != nil {
		return err
	}
	var t *target
	finish := func() error {
		if t == nil {
			return nil
		}
		err := s.finish(ctx, t)
		t = nil
		return err
	}
	for _, src := range list {
		if t != nil && (t.account != src.account || t.generation != min(src.generation+1, lastGeneration)) {
			if err := finish(); err != nil {
				return err
			}
		}
		if err := ctx.Err(); err != nil {
			return errors.Join(err, finish())
		}
		var err error
		t, err = s.compactOne(ctx, src, t)
		if err != nil {
			return errors.Join(err, finish())
		}
	}
	return finish()
}

// location is where a live record is.
type location struct {
	id     blob.ID
	at     segment.Location
	moveTo segment.Location
}

// compactOne writes the live records of a segment into t, or a new target when t is full or
// nil, and gives the target to go on with.
func (s *Store) compactOne(ctx context.Context, src source, t *target) (*target, error) {
	rows, err := s.db.QueryContext(ctx, "SELECT hash, position, length FROM blob_locations WHERE segment_id = ? ORDER BY position", src.id)
	if err != nil {
		return t, err
	}
	var live []location
	var bytes int64
	if err := scanRows(rows, func() error {
		var l location
		var hash []byte
		err := rows.Scan(&hash, &l.at.Offset, &l.at.Length)
		l.id = blob.ID(hash)
		live = append(live, l)
		bytes += l.at.Length
		return err
	}); err != nil {
		return t, err
	}
	path := s.path(src.account, src.id)
	if len(live) == 0 {
		return t, s.removeSegment(ctx, src.id, path)
	}
	if t != nil && t.w.Size()+bytes > s.maxSize {
		if err := s.finish(ctx, t); err != nil {
			return nil, err
		}
		t = nil
	}
	if t == nil {
		if t, err = s.newTarget(ctx, src.account, min(src.generation+1, lastGeneration)); err != nil {
			return nil, err
		}
	}
	seg, err := s.openSeg(ctx, src.id)
	if err != nil {
		return t, err
	}
	defer seg.Close()
	for i := range live {
		at, _, err := t.w.AppendRecord(seg, live[i].at.Offset)
		if errors.Is(err, segment.ErrRemoved) {
			// Removed since it was read; the move skips it.
			continue
		}
		if err != nil {
			// The segment stays as it is, for the check to report.
			s.log.Error("a segment cannot be compacted", "segment", src.id, "record", live[i].at.Offset, "error", err)
			return t, nil
		}
		live[i].moveTo = at
	}
	if err := t.w.Sync(); err != nil {
		return t, err
	}
	return t, s.move(ctx, src, t, live)
}

// newTarget makes a segment for a compaction. Its generation keeps it from being written in as an
// active segment, and its lock from another compaction.
func (s *Store) newTarget(ctx context.Context, account uint64, generation int) (*target, error) {
	created := s.now()
	res, err := s.db.ExecContext(ctx, "INSERT INTO segments (account_id, server, size, created_at, generation) VALUES (?, ?, ?, ?, ?)",
		account, s.server, segment.HeaderSize, created, generation)
	if err != nil {
		return nil, err
	}
	id, err := res.LastInsertId()
	if err != nil {
		return nil, err
	}
	t := &target{id: uint64(id), account: account, generation: generation, path: s.path(account, uint64(id))}
	if t.w, err = segment.Create(t.path, segment.Info{ID: t.id, Account: account, Created: created.UnixNano()}); err != nil {
		s.db.ExecContext(ctx, "UPDATE segments SET sealed = 1 WHERE id = ?", t.id)
		return nil, err
	}
	return t, nil
}

// move gives the records their places in the target, and removes the segment they were in. A
// record that was removed meanwhile is dead in the target.
func (s *Store) move(ctx context.Context, src source, t *target, live []location) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	// The old segment first, as Delete does: a blob is either removed there or moved here.
	if _, err := tx.ExecContext(ctx, "UPDATE segments SET dead = dead WHERE id = ?", src.id); err != nil {
		return err
	}
	for start := 0; start < len(live); start += 500 {
		var (
			positions, lengths strings.Builder
			args, more, in     []any
		)
		for _, l := range live[start:min(start+500, len(live))] {
			if l.moveTo.Length == 0 {
				continue
			}
			positions.WriteString(" WHEN ? THEN ?")
			lengths.WriteString(" WHEN ? THEN ?")
			args = append(args, l.id[:], l.moveTo.Offset)
			more = append(more, l.id[:], l.moveTo.Length)
			in = append(in, l.id[:])
		}
		if len(in) == 0 {
			continue
		}
		query := "UPDATE blob_locations SET segment_id = ?, position = CASE hash" + positions.String() + " END, length = CASE hash" + lengths.String() +
			" END WHERE segment_id = ? AND hash IN (" + marks(len(in)) + ")"
		if _, err := tx.ExecContext(ctx, query, append(append(append(append([]any{t.id}, args...), more...), src.id), in...)...); err != nil {
			return err
		}
	}
	// What the target has that nobody uses is dead: counted again from what is live in it.
	var used int64
	if err := tx.QueryRowContext(ctx, "SELECT COALESCE(SUM(length), 0) FROM blob_locations WHERE segment_id = ?", t.id).Scan(&used); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, "UPDATE segments SET size = ?, dead = ? WHERE id = ?", t.w.Size(), t.w.Size()-segment.HeaderSize-used, t.id); err != nil {
		return err
	}
	if err := s.forget(ctx, tx, src.id); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, "DELETE FROM segments WHERE id = ?", src.id); err != nil {
		return fmt.Errorf("segment %d: %w", src.id, err)
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	// A reader that has the file open goes on reading it.
	return removeFile(s.path(src.account, src.id))
}

// finish seals a target.
func (s *Store) finish(ctx context.Context, t *target) error {
	if err := t.w.Seal(); err != nil {
		return err
	}
	_, err := s.db.ExecContext(ctx, "UPDATE segments SET sealed = 1 WHERE id = ?", t.id)
	return err
}

// removeSegment removes a segment without a live record.
func (s *Store) removeSegment(ctx context.Context, id uint64, path string) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err := s.forget(ctx, tx, id); err != nil {
		return err
	}
	// The foreign key of the places keeps it when a record is live after all.
	if _, err := tx.ExecContext(ctx, "DELETE FROM segments WHERE id = ?", id); err != nil {
		return fmt.Errorf("segment %d: %w", id, err)
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	return removeFile(path)
}

func removeFile(path string) error {
	if err := os.Remove(path); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	return nil
}

// check reads sealed segments that were not checked for a while: the CRC of every record, and
// whether the places in the database point to the records they name. What does not match is
// said in the log. Once segments are kept in more than one place, it is repaired from another.
func (s *Store) check(ctx context.Context) error {
	rows, err := s.db.QueryContext(ctx, `SELECT id, account_id, size FROM segments WHERE server = ? AND sealed = 1
		AND (checked_at IS NULL OR checked_at < ?) ORDER BY checked_at IS NOT NULL, checked_at, id LIMIT 100`, s.server, s.now().Add(-checkEvery))
	if err != nil {
		return err
	}
	type due struct {
		id, account uint64
		size        int64
	}
	var list []due
	if err := scanRows(rows, func() error {
		var d due
		err := rows.Scan(&d.id, &d.account, &d.size)
		list = append(list, d)
		return err
	}); err != nil {
		return err
	}
	var done int64
	for _, d := range list {
		if done >= checkPerRun || ctx.Err() != nil {
			break
		}
		done += d.size
		if bad, err := s.checkOne(ctx, d.id, d.account); err != nil {
			s.log.Error("a segment cannot be checked", "segment", d.id, "error", err)
		} else if bad > 0 {
			s.log.Error("a segment has records that are not as they were written", "segment", d.id, "records", bad)
		}
		if _, err := s.db.ExecContext(ctx, "UPDATE segments SET checked_at = ? WHERE id = ?", s.now(), d.id); err != nil {
			return err
		}
	}
	return nil
}

// checkOne checks a segment and tells how many of its records are wrong.
func (s *Store) checkOne(ctx context.Context, id, account uint64) (int, error) {
	seg, err := segment.Open(s.path(account, id))
	if errors.Is(err, fs.ErrNotExist) && s.remote != nil {
		// Only in object storage: reading all of it back costs too much, so only that it is there.
		if _, err := s.remote.Size(ctx, objectName(account, id)); err != nil {
			s.log.Error("a segment is not here, and not in object storage either", "segment", id, "error", err)
			return 1, nil
		}
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	defer seg.Close()
	bad := 0
	err = seg.Walk(func(at segment.Location, h segment.Header) error {
		if h.Removed() {
			return ctx.Err()
		}
		if _, err := seg.Check(at.Offset); err != nil {
			s.log.Error("a record of a segment is not as it was written", "segment", id, "record", at.Offset, "blob", h.ID, "error", err)
			bad++
		}
		return ctx.Err()
	})
	if err != nil {
		return bad, err
	}
	rows, err := s.db.QueryContext(ctx, "SELECT hash, position FROM blob_locations WHERE segment_id = ?", id)
	if err != nil {
		return bad, err
	}
	return bad, scanRows(rows, func() error {
		var hash []byte
		var position int64
		if err := rows.Scan(&hash, &position); err != nil {
			return err
		}
		if h, err := seg.Header(position); err != nil || h.Removed() || h.ID != blob.ID(hash) {
			s.log.Error("the database has a place in a segment without that blob", "segment", id, "record", position, "blob", blob.ID(hash), "error", err)
			bad++
		}
		return nil
	})
}

// removeOrphans removes the files of segments that the database does not know, once a day: a
// compaction or a new segment that stopped halfway leaves them.
func (s *Store) removeOrphans(ctx context.Context) error {
	if s.now().Sub(s.orphansAt) < 24*time.Hour {
		return nil
	}
	s.orphansAt = s.now()
	files, err := filepath.Glob(filepath.Join(s.dir, "??", "*", "*.seg"))
	if err != nil {
		return err
	}
	for start := 0; start < len(files); start += 500 {
		part := files[start:min(start+500, len(files))]
		ids := map[uint64]string{}
		var args []any
		for _, name := range part {
			id, err := strconv.ParseUint(strings.TrimSuffix(filepath.Base(name), ".seg"), 10, 64)
			if err == nil {
				ids[id] = name
				args = append(args, id)
			}
		}
		if len(args) == 0 {
			continue
		}
		rows, err := s.db.QueryContext(ctx, "SELECT id FROM segments WHERE id IN ("+marks(len(args))+")", args...)
		if err != nil {
			return err
		}
		if err := scanRows(rows, func() error {
			var id uint64
			err := rows.Scan(&id)
			delete(ids, id)
			return err
		}); err != nil {
			return err
		}
		for _, name := range ids {
			if info, err := os.Stat(name); err == nil && s.now().Sub(info.ModTime()) > orphanAge {
				s.log.Warn("a segment the database does not know is removed", "file", name)
				if err := removeFile(name); err != nil {
					return err
				}
			}
		}
	}
	return nil
}
