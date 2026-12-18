// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

package segstore

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gsid-nl/misiv-server/internal/blob"
	"github.com/gsid-nl/misiv-server/internal/objstore"
)

// memory is object storage in memory.
type memory struct {
	mu      sync.Mutex
	objects map[string][]byte
	reads   atomic.Int64
}

func newMemory() *memory { return &memory{objects: map[string][]byte{}} }

func (m *memory) Put(_ context.Context, name string, body io.Reader, size int64) error {
	data, err := io.ReadAll(body)
	if err != nil {
		return err
	}
	if int64(len(data)) != size {
		return errors.New("not the size it said")
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.objects[name] = data
	return nil
}

func (m *memory) ReadAt(_ context.Context, name string, p []byte, off int64) (int, error) {
	m.reads.Add(1)
	m.mu.Lock()
	defer m.mu.Unlock()
	data, ok := m.objects[name]
	if !ok {
		return 0, objstore.ErrNotFound
	}
	if off >= int64(len(data)) {
		return 0, io.EOF
	}
	n := copy(p, data[off:])
	if n < len(p) {
		return n, io.EOF
	}
	return n, nil
}

func (m *memory) Size(_ context.Context, name string) (int64, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	data, ok := m.objects[name]
	if !ok {
		return 0, objstore.ErrNotFound
	}
	return int64(len(data)), nil
}

func (m *memory) Delete(_ context.Context, name string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.objects, name)
	return nil
}

func (m *memory) names() []string {
	m.mu.Lock()
	defer m.mu.Unlock()
	var names []string
	for name := range m.objects {
		names = append(names, name)
	}
	return names
}

func (f *fixture) segmentFiles() int {
	files, _ := filepath.Glob(filepath.Join(f.dir, "??", "*", "*.seg"))
	return len(files)
}

func TestRemote(t *testing.T) {
	f := newFixture(t)
	f.maxSize = 20 << 10
	remote := newMemory()
	f.SetRemote(remote, 0)
	var ids []blob.ID
	want := map[blob.ID][]byte{}
	for i := range 40 {
		data := noise(3000, uint64(i))
		id := f.put(5, data)
		ids = append(ids, id)
		want[id] = data
	}
	sealed := f.count("SELECT COUNT(*) FROM segments WHERE sealed = 1")
	if sealed < 3 {
		t.Fatalf("%d sealed segments", sealed)
	}
	// The sealed ones go, their files here not, with a cache of nothing: only the active one stays.
	if err := f.Upkeep(f.ctx); err != nil {
		t.Fatal(err)
	}
	if n := len(remote.names()); n != sealed {
		t.Fatalf("%d objects for %d sealed segments", n, sealed)
	}
	if n := f.count("SELECT COUNT(*) FROM segments WHERE remote_at IS NULL AND sealed = 1"); n != 0 {
		t.Fatalf("%d sealed segments not in object storage", n)
	}
	if n := f.segmentFiles(); n != 1 {
		t.Fatalf("%d files here", n)
	}
	for id, data := range want {
		if got := f.read(id); !bytes.Equal(got, data) {
			t.Fatalf("blob %s from object storage", id)
		}
	}
	if remote.reads.Load() == 0 {
		t.Fatal("nothing was read from object storage")
	}
	remote.reads.Store(0)
	f.read(ids[3])
	if n := remote.reads.Load(); n != 1 {
		t.Errorf("a message in %d requests", n)
	}
	// A backup reads a record there too.
	seg, offset, err := f.Record(f.ctx, ids[0])
	if err != nil {
		t.Fatal(err)
	}
	if _, err := seg.Check(offset); err != nil {
		t.Fatal(err)
	}
	seg.Close()

	// Removing is only in the database then; a compaction copies what lives to a new segment.
	for _, id := range ids[:30] {
		if err := f.Delete(f.ctx, id); err != nil {
			t.Fatal(err)
		}
		delete(want, id)
	}
	if err := f.Upkeep(f.ctx); err != nil {
		t.Fatal(err)
	}
	removals := f.count("SELECT COUNT(*) FROM segment_removals")
	if removals == 0 {
		t.Fatal("no removed segments to remove in object storage")
	}
	for id, data := range want {
		if got := f.read(id); !bytes.Equal(got, data) {
			t.Fatalf("blob %s after compaction", id)
		}
	}
	// The copies of removed segments stay a while, for who read their place before.
	before := len(remote.names())
	f.now = func() time.Time { return time.Now().UTC().Add(removeAfter + time.Minute) }
	if err := f.Upkeep(f.ctx); err != nil {
		t.Fatal(err)
	}
	if n := f.count("SELECT COUNT(*) FROM segment_removals"); n != 0 {
		t.Errorf("%d removals left", n)
	}
	if n := len(remote.names()); n != before-removals {
		t.Errorf("%d objects, %d before and %d removed", n, before, removals)
	}
	for _, name := range remote.names() {
		var id uint64
		var account uint64
		var part uint64
		if _, err := fmt.Sscanf(name, "segments/%x/%d/%d.seg", &part, &account, &id); err != nil {
			t.Fatal(err)
		}
		if f.count("SELECT COUNT(*) FROM segments WHERE id = ?", id) != 1 {
			t.Errorf("object %s without a segment", name)
		}
	}
	for id, data := range want {
		if got := f.read(id); !bytes.Equal(got, data) {
			t.Fatalf("blob %s at the end", id)
		}
	}
}

// The newest segments stay as files, as many as fit in the cache.
func TestRemoteCache(t *testing.T) {
	f := newFixture(t)
	f.maxSize = 20 << 10
	remote := newMemory()
	for i := range 40 {
		f.put(5, noise(3000, uint64(i)))
	}
	if err := f.Upkeep(f.ctx); err != nil {
		t.Fatal(err)
	}
	if len(remote.names()) != 0 {
		t.Fatal("copied without a remote")
	}
	files := f.segmentFiles()
	// Room for two sealed ones.
	var newest []uint64
	rows, err := f.db.QueryContext(f.ctx, "SELECT id FROM segments WHERE sealed = 1 ORDER BY created_at DESC, id DESC LIMIT 2")
	if err != nil {
		t.Fatal(err)
	}
	var cache int64
	if err := scanRows(rows, func() error {
		var id uint64
		err := rows.Scan(&id)
		newest = append(newest, id)
		info, statErr := os.Stat(f.path(5, id))
		if statErr == nil {
			cache += info.Size()
		}
		return errors.Join(err, statErr)
	}); err != nil {
		t.Fatal(err)
	}
	f.SetRemote(remote, cache)
	if err := f.Upkeep(f.ctx); err != nil {
		t.Fatal(err)
	}
	if n := f.segmentFiles(); n != 3 || files <= 3 {
		t.Fatalf("%d files of %d", n, files)
	}
	for _, id := range newest {
		if _, err := os.Stat(f.path(5, id)); err != nil {
			t.Errorf("newest segment %d: %v", id, err)
		}
	}
}

// The check of a segment that is only in object storage asks whether it is there.
func TestRemoteCheck(t *testing.T) {
	f := newFixture(t)
	var logged bytes.Buffer
	f.log = slog.New(slog.NewTextHandler(&logged, nil))
	f.maxSize = 20 << 10
	remote := newMemory()
	f.SetRemote(remote, 0)
	for i := range 12 {
		f.put(8, noise(3000, uint64(i)))
	}
	if err := f.Upkeep(f.ctx); err != nil {
		t.Fatal(err)
	}
	names := remote.names()
	if len(names) == 0 {
		t.Fatal("nothing copied")
	}
	remote.Delete(f.ctx, names[0])
	f.db.ExecContext(f.ctx, "UPDATE segments SET checked_at = NULL")
	if err := f.Upkeep(f.ctx); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(logged.String(), "not in object storage either") {
		t.Errorf("the check said: %s", logged.String())
	}
}
