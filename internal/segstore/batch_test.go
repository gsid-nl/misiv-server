// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

package segstore

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"io"
	"testing"

	"github.com/gsid-nl/misiv-server/internal/blob"
)

func TestBatch(t *testing.T) {
	f := newFixture(t)
	f.maxSize = 40 << 10
	var ids []blob.ID
	want := map[blob.ID][]byte{}
	for i := range 40 {
		data := message(3000, uint64(i))
		if i == 7 {
			data = noise(punchFrom+100, 7)
		}
		id := f.put(5, data)
		ids = append(ids, id)
		want[id] = data
	}
	unknown := blob.ID(sha256.Sum256([]byte("not there")))
	b, err := f.Batch(f.ctx, append(ids, unknown))
	if err != nil {
		t.Fatal(err)
	}
	readAll := func(file blob.File) []byte {
		t.Helper()
		data, err := io.ReadAll(file)
		if err != nil {
			t.Fatal(err)
		}
		return data
	}
	// A file stays readable after the next one is opened and after the batch is closed.
	first, err := b.Open(f.ctx, ids[0])
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range ids[1:20] {
		file, err := b.Open(f.ctx, id)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(readAll(file), want[id]) {
			t.Fatalf("blob %s", id)
		}
		file.Close()
	}
	if _, err := b.Open(f.ctx, unknown); !errors.Is(err, blob.ErrNotFound) {
		t.Errorf("unknown blob: %v", err)
	}
	// Removed after the batch looked: a large one is marked so, and not found then.
	if err := f.Delete(f.ctx, ids[7]); err != nil {
		t.Fatal(err)
	}
	if _, err := b.Open(f.ctx, ids[7]); !errors.Is(err, blob.ErrNotFound) {
		t.Errorf("removed blob: %v", err)
	}
	// Moved by a compaction: the old segment is gone, so open it from the store.
	for _, id := range ids[20:35] {
		if err := f.Delete(f.ctx, id); err != nil {
			t.Fatal(err)
		}
	}
	if err := f.Upkeep(f.ctx); err != nil {
		t.Fatal(err)
	}
	for _, id := range ids[35:] {
		file, err := b.Open(f.ctx, id)
		if errors.Is(err, blob.ErrNotFound) {
			file, err = f.Open(f.ctx, id)
		}
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(readAll(file), want[id]) {
			t.Fatalf("blob %s after compaction", id)
		}
		file.Close()
	}
	if err := b.Close(); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(readAll(first), want[ids[0]]) {
		t.Fatal("the first blob after the batch was closed")
	}
	first.Close()
}
