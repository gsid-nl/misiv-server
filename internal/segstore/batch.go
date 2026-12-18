// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

package segstore

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"strings"
	"sync"

	"github.com/gsid-nl/misiv-server/internal/blob"
	"github.com/gsid-nl/misiv-server/internal/segment"
)

// batchQuery is how many places one query looks up.
const batchQuery = 1000

// place is where a blob is.
type place struct {
	segment uint64
	at      segment.Location
}

// batch opens many blobs: their places come from one query per thousand, and a segment stays open
// while the blobs after each other are in it, as mail that came in after each other is.
type batch struct {
	s      *Store
	places map[blob.ID]place

	mu   sync.Mutex
	last *shared
}

// shared is a segment that the batch and the files of its blobs use.
type shared struct {
	b    *batch
	seg  *segment.Segment
	id   uint64
	refs int
}

// Batch looks up where the blobs are.
func (s *Store) Batch(ctx context.Context, ids []blob.ID) (blob.Batch, error) {
	b := &batch{s: s, places: make(map[blob.ID]place, len(ids))}
	for len(ids) > 0 {
		part := ids[:min(len(ids), batchQuery)]
		ids = ids[len(part):]
		args := make([]any, len(part))
		for i := range part {
			args[i] = part[i][:]
		}
		rows, err := s.db.QueryContext(ctx, "SELECT hash, segment_id, position, length FROM blob_locations WHERE hash IN (?"+
			strings.Repeat(",?", len(part)-1)+")", args...)
		if err != nil {
			return nil, err
		}
		if err := scanRows(rows, func() error {
			var hash []byte
			var p place
			if err := rows.Scan(&hash, &p.segment, &p.at.Offset, &p.at.Length); err != nil {
				return err
			}
			var id blob.ID
			if len(hash) != len(id) {
				return fmt.Errorf("a hash of %d bytes in blob_locations", len(hash))
			}
			copy(id[:], hash)
			b.places[id] = p
			return nil
		}); err != nil {
			return nil, err
		}
	}
	return b, nil
}

// Open opens a blob of the batch, or gives blob.ErrNotFound when it is not where the batch looked:
// not in a segment, or moved by a compaction since.
func (b *batch) Open(ctx context.Context, id blob.ID) (blob.File, error) {
	p, ok := b.places[id]
	if !ok {
		return nil, blob.ErrNotFound
	}
	sh, err := b.segment(ctx, p.segment)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			err = blob.ErrNotFound
		}
		return nil, err
	}
	f, h, err := sh.seg.Open(p.at.Offset)
	if err == nil && h.ID != id || errors.Is(err, segment.ErrRemoved) {
		err = blob.ErrNotFound
	}
	if err != nil {
		if f != nil {
			f.Close()
		}
		sh.release()
		return nil, err
	}
	return file{f, sh}, nil
}

// segment gives the segment id open, the one of the blob before when that was in it too.
func (b *batch) segment(ctx context.Context, id uint64) (*shared, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.last != nil && b.last.id == id {
		b.last.refs++
		return b.last, nil
	}
	seg, err := b.s.openSeg(ctx, id)
	if err != nil {
		return nil, err
	}
	if b.last != nil {
		b.last.unref()
	}
	// One for the batch, one for the file.
	b.last = &shared{b: b, seg: seg, id: id, refs: 2}
	return b.last, nil
}

// release is for a file of the segment that is closed.
func (sh *shared) release() error {
	sh.b.mu.Lock()
	defer sh.b.mu.Unlock()
	return sh.unref()
}

func (sh *shared) unref() error {
	if sh.refs--; sh.refs == 0 {
		return sh.seg.Close()
	}
	return nil
}

func (sh *shared) Close() error { return sh.release() }

// Close closes the segment it has open, once its files are closed too.
func (b *batch) Close() error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.last == nil {
		return nil
	}
	err := b.last.unref()
	b.last = nil
	return err
}
