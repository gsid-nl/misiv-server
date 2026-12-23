// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

package segstore

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"time"

	"github.com/gsid-nl/misiv-server/internal/objstore"
	"github.com/gsid-nl/misiv-server/internal/segment"
)

// Segments in object storage, see docs/mailstore.md: Upkeep copies a sealed segment there, and its
// file here is a cache from then on, which Upkeep removes when the cache is full, oldest first. A
// segment without its file here is read from object storage, a record at a time. A segment that a
// compaction removed goes from object storage a while later.

// removeAfter is how long the copy of a removed segment stays: who read its place before goes on
// reading it.
const removeAfter = 10 * time.Minute

// SetRemote makes Upkeep copy sealed segments to remote, and keep at most cache bytes of files of
// those here; with cache < 0 it keeps all of them.
func (s *Store) SetRemote(remote objstore.Store, cache int64) {
	s.remote, s.cache = remote, cache
}

// objectName is the name of the copy of a segment.
func objectName(account, id uint64) string {
	return fmt.Sprintf("segments/%02x/%d/%d.seg", account&0xff, account, id)
}

// openSeg opens a segment: its file here, or its copy in object storage. One that is gone is an
// error of fs.ErrNotExist.
func (s *Store) openSeg(ctx context.Context, id uint64) (*segment.Segment, error) {
	path, err := s.segmentPath(ctx, id)
	if err != nil {
		return nil, err
	}
	seg, err := segment.Open(path)
	if !errors.Is(err, fs.ErrNotExist) || s.remote == nil {
		return seg, err
	}
	var account uint64
	var remote sql.NullTime
	switch qerr := s.db.QueryRowContext(ctx, "SELECT account_id, remote_at FROM segments WHERE id = ?", id).Scan(&account, &remote); {
	case errors.Is(qerr, sql.ErrNoRows) || qerr == nil && !remote.Valid:
		return nil, err
	case qerr != nil:
		return nil, qerr
	}
	// Its header was checked when it was written; reading it again would be a request more.
	return segment.OpenKnown(objstore.NewReader(ctx, s.remote, objectName(account, id)), segment.Info{ID: id, Account: account}), nil
}

// upload copies the sealed segments of this server that are not in object storage yet there.
func (s *Store) upload(ctx context.Context) error {
	if s.remote == nil {
		return nil
	}
	rows, err := s.db.QueryContext(ctx, "SELECT id, account_id FROM segments WHERE server = ? AND sealed = 1 AND remote_at IS NULL ORDER BY id LIMIT 100", s.server)
	if err != nil {
		return err
	}
	type sealed struct{ id, account uint64 }
	var list []sealed
	if err := scanRows(rows, func() error {
		var one sealed
		err := rows.Scan(&one.id, &one.account)
		list = append(list, one)
		return err
	}); err != nil {
		return err
	}
	for _, one := range list {
		if err := s.uploadOne(ctx, one.id, one.account); err != nil {
			return fmt.Errorf("segment %d to object storage: %w", one.id, err)
		}
	}
	return nil
}

func (s *Store) uploadOne(ctx context.Context, id, account uint64) error {
	f, err := os.Open(s.path(account, id))
	if errors.Is(err, fs.ErrNotExist) {
		// Removed meanwhile.
		return nil
	}
	if err != nil {
		return err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return err
	}
	if err := s.remote.Put(ctx, objectName(account, id), f, info.Size()); err != nil {
		return err
	}
	_, err = s.db.ExecContext(ctx, "UPDATE segments SET remote_at = ? WHERE id = ?", s.now(), id)
	return err
}

// evict removes the files here of segments that are in object storage, the oldest first, until
// they take no more than the cache.
func (s *Store) evict(ctx context.Context) error {
	if s.remote == nil || s.cache < 0 {
		return nil
	}
	rows, err := s.db.QueryContext(ctx, "SELECT id, account_id FROM segments WHERE server = ? AND remote_at IS NOT NULL ORDER BY created_at DESC, id DESC", s.server)
	if err != nil {
		return err
	}
	var paths []string
	if err := scanRows(rows, func() error {
		var id, account uint64
		err := rows.Scan(&id, &account)
		paths = append(paths, s.path(account, id))
		return err
	}); err != nil {
		return err
	}
	var used int64
	for _, path := range paths {
		info, err := os.Stat(path)
		if err != nil {
			continue
		}
		if used+info.Size() <= s.cache {
			used += info.Size()
			continue
		}
		// A reader that has it open goes on reading it.
		if err := removeFile(path); err != nil {
			return err
		}
	}
	return nil
}

// forget notes, in the transaction that removes a segment, that its copy in object storage has to
// go. With object storage, also when the database does not know of a copy: a server that stopped
// between copying and noting that leaves one.
func (s *Store) forget(ctx context.Context, tx *sql.Tx, id uint64) error {
	_, err := tx.ExecContext(ctx, `INSERT INTO segment_removals (segment_id, account_id, removed_at)
		SELECT id, account_id, ? FROM segments WHERE id = ? AND (remote_at IS NOT NULL OR ? = 1)`, s.now(), id, s.remote != nil)
	return err
}

// removeRemote removes the copies of segments that were removed a while ago.
func (s *Store) removeRemote(ctx context.Context) error {
	if s.remote == nil {
		return nil
	}
	rows, err := s.db.QueryContext(ctx, "SELECT segment_id, account_id FROM segment_removals WHERE removed_at < ? ORDER BY removed_at LIMIT 500",
		s.now().Add(-removeAfter))
	if err != nil {
		return err
	}
	type removed struct{ id, account uint64 }
	var list []removed
	if err := scanRows(rows, func() error {
		var one removed
		err := rows.Scan(&one.id, &one.account)
		list = append(list, one)
		return err
	}); err != nil {
		return err
	}
	for _, one := range list {
		if err := s.remote.Delete(ctx, objectName(one.account, one.id)); err != nil {
			return err
		}
		if _, err := s.db.ExecContext(ctx, "DELETE FROM segment_removals WHERE segment_id = ?", one.id); err != nil {
			return err
		}
	}
	return nil
}
