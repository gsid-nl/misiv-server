// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

package segstore

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/rand/v2"
	"os"
	"path/filepath"
	"sync"
	"testing"

	"github.com/gsid-nl/misiv-server/internal/blob"
	"github.com/gsid-nl/misiv-server/internal/segment"
	"github.com/gsid-nl/misiv-server/internal/testdb"
)

type fixture struct {
	*Store
	t       *testing.T
	ctx     context.Context
	spooler *blob.Spooler
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	dir := t.TempDir()
	s, err := New(testdb.New(t), filepath.Join(dir, "store"), "test", slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	spooler, err := blob.NewSpooler(filepath.Join(dir, "spool"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	return &fixture{Store: s, t: t, ctx: context.Background(), spooler: spooler}
}

func message(n int, seed uint64) []byte {
	r := rand.New(rand.NewPCG(seed, 3))
	var b bytes.Buffer
	fmt.Fprintf(&b, "Subject: message %d\r\n\r\n", seed)
	for b.Len() < n {
		fmt.Fprintf(&b, "line %d of a message that is not very interesting\r\n", r.IntN(1000))
	}
	return b.Bytes()[:n]
}

func noise(n int, seed uint64) []byte {
	r := rand.New(rand.NewPCG(seed, 4))
	b := make([]byte, n)
	for i := range b {
		b[i] = byte(r.Uint32())
	}
	return b
}

func (f *fixture) put(account uint64, data []byte) blob.ID {
	f.t.Helper()
	spool := f.spooler.New(int64(len(data)))
	if _, err := spool.Write(data); err != nil {
		f.t.Fatal(err)
	}
	if err := spool.Flush(); err != nil {
		f.t.Fatal(err)
	}
	if err := f.Put(blob.ForAccount(f.ctx, account), spool); err != nil {
		f.t.Fatal(err)
	}
	return blob.ID(sha256.Sum256(data))
}

func (f *fixture) read(id blob.ID) []byte {
	f.t.Helper()
	file, err := f.Open(f.ctx, id)
	if err != nil {
		f.t.Fatalf("open %s: %v", id, err)
	}
	defer file.Close()
	data, err := io.ReadAll(file)
	if err != nil {
		f.t.Fatal(err)
	}
	return data
}

func (f *fixture) count(query string, args ...any) int {
	f.t.Helper()
	var n int
	if err := f.db.QueryRowContext(f.ctx, query, args...).Scan(&n); err != nil {
		f.t.Fatal(err)
	}
	return n
}

func TestPutOpenDelete(t *testing.T) {
	f := newFixture(t)
	small, large := message(4000, 1), noise(400<<10, 2)
	a := f.put(5, small)
	b := f.put(5, large)
	c := f.put(9, message(800, 3))
	if again := f.put(9, small); again != a {
		t.Fatal("the same bytes, another ID")
	}
	if n := f.count("SELECT COUNT(*) FROM blob_locations"); n != 3 {
		t.Fatalf("%d places for 3 blobs", n)
	}
	if !bytes.Equal(f.read(a), small) || !bytes.Equal(f.read(b), large) {
		t.Fatal("not the bytes that were put")
	}
	// Each account has a segment of its own, in its own directory.
	if n := f.count("SELECT COUNT(*) FROM segments WHERE account_id IN (5, 9) AND sealed = 0"); n != 2 {
		t.Fatalf("%d segments for 2 accounts", n)
	}
	if _, err := os.Stat(f.path(5, 1)); err != nil {
		t.Fatal(err)
	}
	refs, err := f.List(f.ctx, c[0])
	if err != nil || len(refs) == 0 || !containsRef(refs, c) {
		t.Fatalf("list of part %02x: %v %v", c[0], refs, err)
	}
	for _, id := range []blob.ID{a, b} {
		if err := f.Delete(f.ctx, id); err != nil {
			t.Fatal(err)
		}
		if _, err := f.Open(f.ctx, id); !errors.Is(err, blob.ErrNotFound) {
			t.Fatalf("open after delete: %v", err)
		}
	}
	if err := f.Delete(f.ctx, a); err != nil {
		t.Fatalf("deleting twice: %v", err)
	}
	var dead int64
	f.db.QueryRowContext(f.ctx, "SELECT dead FROM segments WHERE account_id = 5").Scan(&dead)
	if dead < int64(len(large)) {
		t.Fatalf("%d dead bytes after removing %d", dead, len(small)+len(large))
	}
	// The large one got a hole: its record says so.
	seg, err := segment.Open(f.path(5, 1))
	if err != nil {
		t.Fatal(err)
	}
	defer seg.Close()
	removed := 0
	seg.Walk(func(_ segment.Location, h segment.Header) error {
		if h.Removed() {
			removed++
		}
		return nil
	})
	if removed != 1 {
		t.Fatalf("%d records marked removed, not 1", removed)
	}
	if !bytes.Equal(f.read(c), message(800, 3)) {
		t.Fatal("the blob of the other account")
	}
}

func containsRef(refs []blob.Ref, id blob.ID) bool {
	for _, r := range refs {
		if r.ID == id {
			return true
		}
	}
	return false
}

func TestPutAll(t *testing.T) {
	f := newFixture(t)
	var blobs []blob.Blob
	for i := range 50 {
		data := message(500+i*10, uint64(i))
		blobs = append(blobs, blob.Blob{ID: blob.ID(sha256.Sum256(data)), Data: data})
	}
	if err := f.PutAll(f.ctx, blobs); err != nil {
		t.Fatal(err)
	}
	if err := f.PutAll(f.ctx, blobs[:10]); err != nil {
		t.Fatal(err)
	}
	for _, b := range blobs {
		if !bytes.Equal(f.read(b.ID), b.Data) {
			t.Fatal("not the bytes that were put")
		}
	}
	// Nobody has them, so they are in the segment of account 0.
	if n := f.count("SELECT COUNT(*) FROM blob_locations l JOIN segments s ON s.id = l.segment_id WHERE s.account_id = 0"); n != 50 {
		t.Fatalf("%d of 50 for account 0", n)
	}
}

func TestSealAndRestart(t *testing.T) {
	f := newFixture(t)
	f.maxSize = 20 << 10
	var ids []blob.ID
	for i := range 30 {
		ids = append(ids, f.put(3, noise(3000, uint64(i))))
	}
	sealed := f.count("SELECT COUNT(*) FROM segments WHERE account_id = 3 AND sealed = 1")
	if sealed < 3 || f.count("SELECT COUNT(*) FROM segments WHERE account_id = 3 AND sealed = 0") != 1 {
		t.Fatalf("%d sealed segments", sealed)
	}
	var open uint64
	var size int64
	f.db.QueryRowContext(f.ctx, "SELECT id, size FROM segments WHERE account_id = 3 AND sealed = 0").Scan(&open, &size)
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	// A record the database never heard of: the server stopped before it could say.
	w, err := segment.OpenWriter(f.path(3, open), size)
	if err != nil {
		t.Fatal(err)
	}
	lost := noise(5000, 99)
	if _, err := w.Append(segment.Message, blob.ID(sha256.Sum256(lost)), int64(len(lost)), bytes.NewReader(lost)); err != nil {
		t.Fatal(err)
	}
	w.Close()

	// The same server again.
	again, err := New(f.db, f.dir, "test", slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	f.Store = again
	last := f.put(3, noise(1000, 100))
	if stat, _ := os.Stat(f.path(3, open)); stat == nil {
		t.Fatal("the open segment is gone")
	}
	var lastSegment uint64
	f.db.QueryRowContext(f.ctx, "SELECT segment_id FROM blob_locations WHERE hash = ?", last[:]).Scan(&lastSegment)
	if lastSegment != open {
		t.Fatalf("after a restart the server wrote in segment %d, not in %d", lastSegment, open)
	}
	for i, id := range append(ids, last) {
		if _, err := f.Open(f.ctx, id); err != nil {
			t.Fatalf("blob %d: %v", i, err)
		}
	}
	// Another server makes segments of its own.
	other, err := New(f.db, f.dir, "other", slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	f.Store = other
	f.put(3, noise(1000, 101))
	if n := f.count("SELECT COUNT(*) FROM segments WHERE account_id = 3 AND sealed = 0"); n != 2 {
		t.Fatalf("%d open segments for two servers", n)
	}
	again.Close()
}

func TestAtTheSameTime(t *testing.T) {
	f := newFixture(t)
	f.maxSize = 64 << 10
	var wg sync.WaitGroup
	ids := make([][]blob.ID, 8)
	for g := range 8 {
		wg.Go(func() {
			for i := range 25 {
				data := message(1000+i*37, uint64(g*100+i))
				spool := f.spooler.New(int64(len(data)))
				spool.Write(data)
				spool.Flush()
				if err := f.Put(blob.ForAccount(f.ctx, uint64(g%3)), spool); err != nil {
					t.Error(err)
					return
				}
				ids[g] = append(ids[g], blob.ID(sha256.Sum256(data)))
			}
		})
	}
	wg.Wait()
	for g := range ids {
		for i, id := range ids[g] {
			if !bytes.Equal(f.read(id), message(1000+i*37, uint64(g*100+i))) {
				t.Fatalf("blob %d of %d", i, g)
			}
		}
	}
}

// SyncDeferred finds segments that are being opened right then, for accounts that write their
// first record. With -race this found that open wrote what syncTo read.
func TestSyncWhileOpening(t *testing.T) {
	f := newFixture(t)
	done := make(chan struct{})
	synced := make(chan error, 1)
	go func() {
		for {
			select {
			case <-done:
				synced <- nil
				return
			default:
			}
			if err := f.SyncDeferred(); err != nil {
				synced <- err
				return
			}
		}
	}()
	var wg sync.WaitGroup
	for g := range 8 {
		wg.Go(func() {
			for i := range 5 {
				data := message(500+i, uint64(g*100+i))
				spool := f.spooler.New(int64(len(data)))
				spool.Write(data)
				spool.Flush()
				if err := f.PutDeferred(blob.ForAccount(f.ctx, uint64(100+g*5+i)), spool); err != nil {
					t.Error(err)
					return
				}
			}
		})
	}
	wg.Wait()
	close(done)
	if err := <-synced; err != nil {
		t.Fatal(err)
	}
	if err := f.SyncDeferred(); err != nil {
		t.Fatal(err)
	}
}

// PutDeferred writes without a sync, and SyncDeferred syncs. After the machine stopped before the
// sync, a blob that the database knows without its bytes is written again when it comes again
// from the queue folder.
func TestPutDeferred(t *testing.T) {
	f := newFixture(t)
	putDeferred := func(data []byte) blob.ID {
		t.Helper()
		spool := f.spooler.New(int64(len(data)))
		spool.Write(data)
		if err := spool.Flush(); err != nil {
			t.Fatal(err)
		}
		if err := f.PutDeferred(blob.ForAccount(f.ctx, 5), spool); err != nil {
			t.Fatal(err)
		}
		return blob.ID(sha256.Sum256(data))
	}
	first, second := noise(3000, 1), noise(5000, 2)
	a, b := putDeferred(first), putDeferred(second)
	active := f.active[5]
	if active.synced >= active.written.Load() {
		t.Fatal("synced before SyncDeferred")
	}
	if err := f.SyncDeferred(); err != nil {
		t.Fatal(err)
	}
	if active.synced != active.written.Load() {
		t.Fatalf("synced up to %d of %d", active.synced, active.written.Load())
	}
	if !bytes.Equal(f.read(a), first) || !bytes.Equal(f.read(b), second) {
		t.Fatal("not what was written")
	}
	var old uint64
	var at, length int64
	f.db.QueryRowContext(f.ctx, "SELECT segment_id, position, length FROM blob_locations WHERE hash = ?", a[:]).Scan(&old, &at, &length)
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}

	// What reached the disk: a byte of a is wrong, and b is not there at all.
	path := f.path(5, old)
	file, err := os.OpenFile(path, os.O_RDWR, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := file.WriteAt([]byte{0xff}, at+segment.RecordHeaderSize+100); err != nil {
		t.Fatal(err)
	}
	var bAt int64
	f.db.QueryRowContext(f.ctx, "SELECT position FROM blob_locations WHERE hash = ?", b[:]).Scan(&bAt)
	if err := file.Truncate(bAt + 10); err != nil {
		t.Fatal(err)
	}
	file.Close()

	again, err := New(f.db, f.dir, "test", slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	f.Store = again
	if putDeferred(first) != a || putDeferred(second) != b {
		t.Fatal("other blobs")
	}
	if err := f.SyncDeferred(); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(f.read(a), first) || !bytes.Equal(f.read(b), second) {
		t.Fatal("not written again")
	}
	if n := f.count("SELECT COUNT(*) FROM blob_locations WHERE segment_id = ?", old); n != 0 {
		t.Errorf("%d blobs still have their place in the segment that lost them", n)
	}
	if n := f.count("SELECT dead FROM segments WHERE id = ?", old); n < int(length) {
		t.Errorf("%d dead bytes in the segment that lost them", n)
	}
	// A whole one stays where it is.
	var now uint64
	f.db.QueryRowContext(f.ctx, "SELECT segment_id FROM blob_locations WHERE hash = ?", a[:]).Scan(&now)
	putDeferred(first)
	if n := f.count("SELECT COUNT(*) FROM blob_locations WHERE hash = ? AND segment_id = ?", a[:], now); n != 1 {
		t.Error("a whole record was written again")
	}
	if n := f.count("SELECT COUNT(*) FROM segments WHERE account_id = 5"); n != 2 {
		t.Errorf("%d segments", n)
	}
}
