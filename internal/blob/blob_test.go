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
	"strings"
	"sync"
	"testing"
)

func newDisk(t *testing.T) *Disk {
	t.Helper()
	d, err := NewDisk(filepath.Join(t.TempDir(), "blobs"))
	if err != nil {
		t.Fatal(err)
	}
	return d
}

func TestDisk(t *testing.T) {
	d, ctx := newDisk(t), context.Background()
	body := []byte("Subject: hello\r\n\r\nhello\r\n")
	id := ID(sha256.Sum256(body))

	if _, err := d.Open(ctx, id); !errors.Is(err, ErrNotFound) {
		t.Fatalf("before Put: %v", err)
	}
	// The same message for many accounts arrives at the same time.
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			if err := d.Put(ctx, id, bytes.NewReader(body)); err != nil {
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

// Bytes that are not the ones the hash stands for, or that stop halfway, leave nothing.
func TestDiskPutFails(t *testing.T) {
	d, ctx := newDisk(t), context.Background()
	id := ID(sha256.Sum256([]byte("one")))
	if err := d.Put(ctx, id, strings.NewReader("two")); !errors.Is(err, ErrCorrupt) {
		t.Errorf("other bytes: %v", err)
	}
	broken := errors.New("connection reset")
	if err := d.Put(ctx, id, io.MultiReader(strings.NewReader("on"), &failing{broken})); !errors.Is(err, broken) {
		t.Errorf("half a message: %v", err)
	}
	if _, err := d.Open(ctx, id); !errors.Is(err, ErrNotFound) {
		t.Errorf("a failed Put left a blob: %v", err)
	}
	if left, _ := os.ReadDir(d.tmp()); len(left) != 0 {
		t.Errorf("%d files are left in tmp", len(left))
	}
}

type failing struct{ err error }

func (f *failing) Read([]byte) (int, error) { return 0, f.err }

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
		if want := (Ref{ID: sha256.Sum256(body), Size: int64(size)}); spool.Ref() != want {
			t.Errorf("%d bytes: ref %v, want %v", size, spool.Ref(), want)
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
