// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

package segstore

import (
	"bytes"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gsid-nl/misiv-server/internal/blob"
	"github.com/gsid-nl/misiv-server/internal/segment"
)

func TestCompact(t *testing.T) {
	f := newFixture(t)
	f.maxSize = 40 << 10
	var kept, removed []blob.ID
	for i := range 60 {
		// Some large enough to get a hole punched.
		data := message(3000, uint64(i))
		if i%10 == 0 {
			data = noise(punchFrom+100, uint64(i))
		}
		id := f.put(5, data)
		if i%5 < 3 {
			removed = append(removed, id)
		} else {
			kept = append(kept, id)
		}
	}
	// A segment of which nothing lives.
	for i := range 20 {
		removed = append(removed, f.put(6, noise(3000, uint64(100+i))))
	}
	before := f.count("SELECT COUNT(*) FROM segments WHERE sealed = 1")
	for _, id := range removed {
		if err := f.Delete(f.ctx, id); err != nil {
			t.Fatal(err)
		}
	}
	want := map[blob.ID][]byte{}
	for _, id := range kept {
		want[id] = f.read(id)
	}
	if err := f.Upkeep(f.ctx); err != nil {
		t.Fatal(err)
	}
	after := f.count("SELECT COUNT(*) FROM segments WHERE sealed = 1 AND generation = 0")
	if after >= before || f.count("SELECT COUNT(*) FROM segments WHERE generation = 1 AND sealed = 0") != 0 {
		t.Fatalf("sealed segments of generation 0: %d before, %d after", before, after)
	}
	if n := f.count("SELECT COUNT(*) FROM segments WHERE generation = 1 AND dead > 0"); n != 0 {
		t.Errorf("%d compacted segments with dead bytes", n)
	}
	if n := f.count("SELECT COUNT(*) FROM segments WHERE account_id = 6 AND sealed = 1"); n != 0 {
		t.Errorf("account 6 keeps %d sealed segments without a live record", n)
	}
	for id, data := range want {
		if got := f.read(id); !bytes.Equal(got, data) {
			t.Fatalf("blob %s after compaction", id)
		}
	}
	for _, id := range removed {
		if _, err := f.Open(f.ctx, id); !errors.Is(err, blob.ErrNotFound) {
			t.Fatalf("removed blob %s: %v", id, err)
		}
	}
	// Only files the database knows are left.
	files, _ := filepath.Glob(filepath.Join(f.dir, "??", "*", "*.seg"))
	if n := f.count("SELECT COUNT(*) FROM segments"); n != len(files) {
		t.Errorf("%d files for %d segments", len(files), n)
	}
	// Removing in a compacted segment works as in any other.
	if err := f.Delete(f.ctx, kept[0]); err != nil {
		t.Fatal(err)
	}
	if _, err := f.Open(f.ctx, kept[0]); !errors.Is(err, blob.ErrNotFound) {
		t.Fatalf("after removing it from a compacted segment: %v", err)
	}
	if n := f.count("SELECT COUNT(*) FROM segments WHERE generation = 1 AND dead > 0"); n != 1 {
		t.Errorf("%d compacted segments with dead bytes after a removal", n)
	}
}

// A blob whose place a compaction moves after Delete read it is still removed.
func TestDeleteWhileCompacting(t *testing.T) {
	f := newFixture(t)
	f.maxSize = 20 << 10
	var ids []blob.ID
	for i := range 20 {
		ids = append(ids, f.put(7, noise(3000, uint64(i))))
	}
	// Seven fit in a segment: the second keeps two.
	for _, id := range ids[:12] {
		if err := f.Delete(f.ctx, id); err != nil {
			t.Fatal(err)
		}
	}
	// What a Delete that read the old place before the compaction finds.
	old, at, err := f.location(f.ctx, ids[13])
	if err != nil {
		t.Fatal(err)
	}
	if err := f.Upkeep(f.ctx); err != nil {
		t.Fatal(err)
	}
	if now, _, _ := f.location(f.ctx, ids[13]); now == old {
		t.Fatal("the segment of the blob was not compacted")
	}
	_, _, removed, err := f.delete(f.ctx, ids[13])
	if err != nil || !removed {
		// The place moved; the real Delete reads it again.
		if err := f.Delete(f.ctx, ids[13]); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := f.Open(f.ctx, ids[13]); !errors.Is(err, blob.ErrNotFound) {
		t.Fatalf("after Delete: %v (was in segment %d at %d)", err, old, at.Offset)
	}
}

func TestCheck(t *testing.T) {
	f := newFixture(t)
	var logged bytes.Buffer
	f.log = slog.New(slog.NewTextHandler(&logged, nil))
	f.maxSize = 20 << 10
	var ids []blob.ID
	for i := range 12 {
		ids = append(ids, f.put(8, noise(3000, uint64(i))))
	}
	segmentID, at, err := f.location(f.ctx, ids[0])
	if err != nil {
		t.Fatal(err)
	}
	// A byte that the disk changed.
	file, err := os.OpenFile(f.path(8, segmentID), os.O_RDWR, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := file.WriteAt([]byte{'!'}, at.Offset+segment.RecordHeaderSize+10); err != nil {
		t.Fatal(err)
	}
	file.Close()
	// And a file that nobody knows, left by a server that stopped.
	orphan := f.path(8, 999999)
	if err := os.WriteFile(orphan, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	old := time.Now().Add(-2 * orphanAge)
	os.Chtimes(orphan, old, old)

	if err := f.Upkeep(f.ctx); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(logged.String(), "not as it was written") || !strings.Contains(logged.String(), "records=1") {
		t.Errorf("the check said: %s", logged.String())
	}
	if n := f.count("SELECT COUNT(*) FROM segments WHERE sealed = 1 AND checked_at IS NULL"); n != 0 {
		t.Errorf("%d sealed segments not checked", n)
	}
	if _, err := os.Stat(orphan); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("orphan: %v", err)
	}
	// Checked ones wait for their turn again.
	logged.Reset()
	if err := f.Upkeep(f.ctx); err != nil {
		t.Fatal(err)
	}
	if logged.Len() != 0 {
		t.Errorf("checked again at once: %s", logged.String())
	}
}

// Two processes of one server write blobs of the same account: each in a segment of its own.
func TestTwoWriters(t *testing.T) {
	f := newFixture(t)
	other, err := New(f.db, f.dir, "test", slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	first := f.put(9, message(2000, 1))
	mine := f.Store
	f.Store = other
	second := f.put(9, message(2000, 2))
	f.Store = mine
	a, _, _ := f.location(f.ctx, first)
	b, _, _ := f.location(f.ctx, second)
	if a == b {
		t.Fatal("two processes wrote in one segment")
	}
	if !bytes.Equal(f.read(second), message(2000, 2)) || !bytes.Equal(f.read(first), message(2000, 1)) {
		t.Fatal("blobs differ")
	}
	// The segment of a process that stopped is taken over.
	if err := other.Close(); err != nil {
		t.Fatal(err)
	}
	third, err := New(f.db, f.dir, "test", slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	defer third.Close()
	f.Store = third
	next := f.put(9, message(2000, 3))
	f.Store = mine
	if c, _, _ := f.location(f.ctx, next); c != b {
		t.Errorf("segment %d, not the free one %d", c, b)
	}
}
