// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

package blob

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"

	"golang.org/x/sys/unix"
)

func newDisk(t *testing.T) *Disk {
	t.Helper()
	d, err := NewDisk(filepath.Join(t.TempDir(), "blobs"))
	if err != nil {
		t.Fatal(err)
	}
	return d
}

func spoolOf(t *testing.T, dir string, body []byte) *Spool {
	t.Helper()
	s := &Spool{dir: dir, limit: int64(len(body))}
	t.Cleanup(func() { s.Close() })
	if _, err := s.Write(body); err != nil {
		t.Error(err)
	}
	return s
}

func TestDisk(t *testing.T) {
	d, ctx := newDisk(t), context.Background()
	body := []byte("Subject: hello\r\n\r\nhello\r\n")
	id := ID(sha256.Sum256(body))

	if _, err := d.Open(ctx, id); !errors.Is(err, ErrNotFound) {
		t.Fatalf("before Put: %v", err)
	}
	// The same message for many accounts arrives at the same time.
	dir := t.TempDir()
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			if err := d.Put(ctx, spoolOf(t, dir, body)); err != nil {
				t.Error(err)
			}
		})
	}
	wg.Wait()
	f, err := d.Open(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	part := make([]byte, 5)
	if _, err := f.ReadAt(part, 9); err != nil || string(part) != "hello" {
		t.Errorf("a part: %q, %v", part, err)
	}
	if got, err := io.ReadAll(f); err != nil || !bytes.Equal(got, body) {
		t.Errorf("got %q, %v", got, err)
	}
	for range 2 {
		if err := d.Delete(ctx, id); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := d.Open(ctx, id); !errors.Is(err, ErrNotFound) {
		t.Errorf("after Delete: %v", err)
	}
	if err := d.Check(ctx); err != nil {
		t.Error(err)
	}
	if left, _ := os.ReadDir(d.tmp()); len(left) != 0 {
		t.Errorf("%d files are left in tmp", len(left))
	}
}

// A large message is not copied when the spool is on the same file system, and is when it is
// on another one.
func TestDiskPutLarge(t *testing.T) {
	d, ctx := newDisk(t), context.Background()
	dirs := map[string]string{"same": t.TempDir()}
	if other, err := os.MkdirTemp("/dev/shm", "misiv-test-"); err == nil {
		t.Cleanup(func() { os.RemoveAll(other) })
		dirs["other"] = other
	}
	for name, dir := range dirs {
		body := make([]byte, 2*spoolMemory)
		rand.Read(body)
		content := spoolOf(t, dir, body)
		var before, after syscall.Stat_t
		if err := syscall.Fstat(int(content.file.Fd()), &before); err != nil {
			t.Fatal(err)
		}
		for range 2 {
			if err := d.Put(ctx, content); err != nil {
				t.Fatal(err)
			}
		}
		content.Close()
		id := ID(sha256.Sum256(body))
		if got, err := os.ReadFile(d.path(id)); err != nil || !bytes.Equal(got, body) {
			t.Errorf("%s file system: read %d bytes, %v", name, len(got), err)
		}
		if err := syscall.Stat(d.path(id), &after); err != nil || name == "same" && after.Ino != before.Ino || after.Nlink != 1 {
			t.Errorf("%s file system: %d links, copied: %v, %v", name, after.Nlink, after.Ino != before.Ino, err)
		}
	}
	if left, _ := os.ReadDir(d.tmp()); len(left) != 0 {
		t.Errorf("%d files are left in tmp", len(left))
	}
}

func TestSpoolFill(t *testing.T) {
	for _, size := range []int{100, 3 * spoolMemory} {
		body := make([]byte, size)
		rand.Read(body)
		spool := &Spool{dir: t.TempDir(), limit: 1 << 30}
		defer spool.Close()
		err := spool.Fill(int64(size), func(w io.Writer) error {
			_, err := io.Copy(w, bytes.NewReader(body))
			return err
		})
		if err != nil {
			t.Fatal(err)
		}
		if ref, err := spool.Ref(); err != nil || ref != (Ref{ID: sha256.Sum256(body), Size: int64(size)}) {
			t.Errorf("%d bytes: ref %v, %v", size, ref, err)
		}
		if got, err := io.ReadAll(spool.Reader()); err != nil || !bytes.Equal(got, body) {
			t.Errorf("%d bytes: read back %d, %v", size, len(got), err)
		}
		broken := errors.New("disk is broken")
		failing := &Spool{dir: t.TempDir(), limit: 1 << 30}
		defer failing.Close()
		if err := failing.Fill(int64(size), func(io.Writer) error { return broken }); !errors.Is(err, broken) {
			t.Errorf("%d bytes: %v", size, err)
		}
	}
	// Not the same bytes twice, as when both read from one reader: Fill notices.
	body := make([]byte, 3*spoolMemory)
	rand.Read(body)
	var calls atomic.Int32
	spool := &Spool{dir: t.TempDir(), limit: 1 << 30}
	defer spool.Close()
	err := spool.Fill(int64(len(body)), func(w io.Writer) error {
		_, err := w.Write(body[:len(body)-int(calls.Add(1))])
		return err
	})
	if err == nil {
		t.Error("filled from one reader")
	}
}

// After a power failure a file can be there without its bytes. Put does not trust it.
func TestDiskPutOverBroken(t *testing.T) {
	d, ctx := newDisk(t), context.Background()
	body := []byte("a whole message")
	ref := Ref{ID: sha256.Sum256(body), Size: int64(len(body))}
	if err := os.WriteFile(d.path(ref.ID), []byte("a who\x00\x00"), 0o600); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if err := d.Put(ctx, spoolOf(t, t.TempDir(), body)); err != nil {
			t.Fatal(err)
		}
		if got, err := os.ReadFile(d.path(ref.ID)); err != nil || !bytes.Equal(got, body) {
			t.Errorf("got %q, %v", got, err)
		}
	}
	if list, err := d.List(ctx, ref.ID[0]); err != nil || !slices.Equal(list, []Ref{ref}) {
		t.Errorf("listed %v, %v", list, err)
	}
	if list, err := d.List(ctx, ref.ID[0]+1); err != nil || len(list) != 0 {
		t.Errorf("listed %v, %v", list, err)
	}
	if left, _ := os.ReadDir(d.tmp()); len(left) != 0 {
		t.Errorf("%d files are left in tmp", len(left))
	}
}

// A placed blob can be read before it is synced, and Verify finds a broken one.
func TestDiskPlace(t *testing.T) {
	d, ctx := newDisk(t), context.Background()
	var _ Placer = d
	body := []byte("a message that is placed")
	id := ID(sha256.Sum256(body))
	if ok, err := d.Verify(ctx, id); ok || err != nil {
		t.Errorf("before it is there: %t, %v", ok, err)
	}
	sync, err := d.Place(ctx, spoolOf(t, t.TempDir(), body))
	if err != nil {
		t.Fatal(err)
	}
	if got, err := os.ReadFile(d.path(id)); err != nil || !bytes.Equal(got, body) {
		t.Errorf("before the sync: %q, %v", got, err)
	}
	if left, _ := os.ReadDir(d.tmp()); len(left) != 1 {
		t.Errorf("%d files in tmp before the sync", len(left))
	}
	if err := sync(); err != nil {
		t.Fatal(err)
	}
	if left, _ := os.ReadDir(d.tmp()); len(left) != 0 {
		t.Errorf("%d files are left in tmp", len(left))
	}
	if ok, err := d.Verify(ctx, id); !ok || err != nil {
		t.Errorf("whole: %t, %v", ok, err)
	}
	// What a power failure can leave.
	if err := os.WriteFile(d.path(id), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if ok, err := d.Verify(ctx, id); ok || err != nil {
		t.Errorf("broken: %t, %v", ok, err)
	}
	// Placing it again replaces it at once.
	if sync, err = d.Place(ctx, spoolOf(t, t.TempDir(), body)); err != nil {
		t.Fatal(err)
	}
	if left, _ := os.ReadDir(d.tmp()); len(left) != 0 {
		t.Errorf("%d files in tmp after replacing a broken one", len(left))
	}
	if ok, err := d.Verify(ctx, id); !ok || err != nil || sync() != nil {
		t.Errorf("replaced: %t, %v", ok, err)
	}
}

func TestDiskPutAll(t *testing.T) {
	d, ctx := newDisk(t), context.Background()
	var blobs []Blob
	for i := range 300 {
		data := []byte{byte(i), byte(i >> 8)}
		blobs = append(blobs, Blob{ID: sha256.Sum256(data), Data: data})
	}
	blobs = append(blobs, blobs[0])
	for range 2 {
		if err := d.PutAll(ctx, blobs); err != nil {
			t.Fatal(err)
		}
	}
	for _, b := range blobs {
		f, err := d.Open(ctx, b.ID)
		if err != nil {
			t.Fatal(err)
		}
		if got, err := io.ReadAll(f); err != nil || !bytes.Equal(got, b.Data) {
			t.Errorf("got %q, %v", got, err)
		}
		f.Close()
	}
	other := Blob{ID: ID(sha256.Sum256([]byte("one"))), Data: []byte("one")}
	if err := d.PutAll(ctx, []Blob{other, {ID: blobs[0].ID, Data: []byte("two")}}); !errors.Is(err, ErrCorrupt) {
		t.Errorf("other bytes: %v", err)
	}
	if _, err := d.Open(ctx, other.ID); !errors.Is(err, ErrNotFound) {
		t.Errorf("a failed PutAll left a blob: %v", err)
	}
	if left, _ := os.ReadDir(d.tmp()); len(left) != 0 {
		t.Errorf("%d files are left in tmp", len(left))
	}
}

func TestSpool(t *testing.T) {
	dir := t.TempDir()
	spooler, err := NewSpooler(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, size := range []int{0, 100, spoolMemory, spoolMemory + 1, 3 * spoolMemory} {
		body := make([]byte, size)
		rand.Read(body)
		spool := spooler.New(int64(size))
		if _, err := io.CopyBuffer(struct{ io.Writer }{spool}, struct{ io.Reader }{bytes.NewReader(body)}, make([]byte, 1000)); err != nil {
			t.Fatal(err)
		}
		if _, err := spool.Write([]byte{0}); !errors.Is(err, ErrTooLarge) {
			t.Errorf("%d bytes: past the limit: %v", size, err)
		}
		if ref, err := spool.Ref(); err != nil || ref != (Ref{ID: sha256.Sum256(body), Size: int64(size)}) {
			t.Errorf("%d bytes: ref %v, %v", size, ref, err)
		}
		if data, ok := spool.Bytes(); ok != (size <= spoolMemory) || ok && !bytes.Equal(data, body) {
			t.Errorf("%d bytes: %d in memory, %v", size, len(data), ok)
		}
		if got, err := io.ReadAll(spool.Reader()); err != nil || !bytes.Equal(got, body) {
			t.Errorf("%d bytes: read back %d, %v", size, len(got), err)
		}
		if (spool.file != nil) != (size > spoolMemory) {
			t.Errorf("%d bytes: in a file: %v", size, spool.file != nil)
		}
		if err := spool.Close(); err != nil {
			t.Error(err)
		}
	}
	if left, _ := os.ReadDir(dir); len(left) != 0 {
		t.Errorf("%d files are left", len(left))
	}
}

// A file that is safe already becomes a blob without a copy, and stays as it is when the blob
// is there already.
func TestAdopt(t *testing.T) {
	d, err := NewDisk(filepath.Join(t.TempDir(), "blobs"))
	if err != nil {
		t.Fatal(err)
	}
	content := []byte("From: a@example.com\r\n\r\nhi\r\n")
	path := filepath.Join(t.TempDir(), "queued")
	if err := os.WriteFile(path, content, 0o600); err != nil {
		t.Fatal(err)
	}
	id := ID(sha256.Sum256(content))
	for range 2 {
		if err := d.Adopt(path, id); err != nil {
			t.Fatal(err)
		}
	}
	if err := d.SyncAdopted(); err != nil {
		t.Fatal(err)
	}
	queued, _ := os.Stat(path)
	adopted, err := os.Stat(d.path(id))
	if err != nil || !os.SameFile(queued, adopted) {
		t.Fatalf("not the same file: %v", err)
	}
	if ok, err := d.Verify(context.Background(), id); !ok || err != nil {
		t.Fatalf("verify: %v, %v", ok, err)
	}
	// ext4 and XFS write names in the order they were made, so there is nothing to wait for.
	// Elsewhere the whole file system is synced.
	var fileSystem unix.Statfs_t
	if err := unix.Statfs(d.dir, &fileSystem); err != nil {
		t.Fatal(err)
	}
	if ordered := fileSystem.Type == unix.EXT4_SUPER_MAGIC || fileSystem.Type == unix.XFS_SUPER_MAGIC; d.ordered != ordered {
		t.Errorf("ordered is %v on file system %#x", d.ordered, fileSystem.Type)
	}
	d.ordered = false
	if err := d.SyncAdopted(); err != nil {
		t.Fatal(err)
	}
}
