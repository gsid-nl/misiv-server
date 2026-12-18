// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

package diskorder

import (
	"bytes"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"testing"

	"golang.org/x/sys/unix"
)

func TestRead(t *testing.T) {
	dir := t.TempDir()
	var names []string
	for i := range 10 {
		name := filepath.Join(dir, strconv.Itoa(i))
		if i != 3 {
			if err := os.WriteFile(name, bytes.Repeat([]byte{byte('a' + i)}, 100*i), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		names = append(names, name)
	}
	// All fit, the one that is not there has its error, the empty one has no bytes but is read.
	files := Read(names, 1<<20)
	if len(files) != 10 {
		t.Fatalf("%d files", len(files))
	}
	for i, f := range files {
		switch {
		case i == 3:
			if !errors.Is(f.Err, fs.ErrNotExist) {
				t.Errorf("3: %v", f.Err)
			}
		case f.Err != nil || f.Data == nil || !bytes.Equal(f.Data, bytes.Repeat([]byte{byte('a' + i)}, 100*i)):
			t.Errorf("%d: %d bytes, %v", i, len(f.Data), f.Err)
		}
	}
	// Up to the limit: 0+100+200 fit in 350, the one that is not there is passed, 400 bytes more
	// do not fit.
	if files := Read(names, 350); len(files) != 4 || string(files[2].Data[:1]) != "c" || files[3].Err == nil {
		t.Errorf("up to the limit: %d files", len(files))
	}
	// A first file larger than the limit comes without its bytes, for the caller to read.
	if files := Read(names[9:], 10); len(files) != 1 || files[0].Data != nil || files[0].Err != nil {
		t.Errorf("too large: %v", files)
	}
	// A larger one after others waits for the next call.
	if files := Read(names[1:], 250); len(files) != 1 || len(files[0].Data) != 100 {
		t.Errorf("large one after: %d files", len(files))
	}
}

// The first block of a file, on a file system that tells it.
func TestFirstBlock(t *testing.T) {
	f, err := os.CreateTemp("", "diskorder-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.Remove(f.Name())
	defer f.Close()
	if _, err := f.Write(bytes.Repeat([]byte("x"), 1<<16)); err != nil {
		t.Fatal(err)
	}
	if err := f.Sync(); err != nil {
		t.Fatal(err)
	}
	var st unix.Statfs_t
	if err := unix.Fstatfs(int(f.Fd()), &st); err != nil {
		t.Fatal(err)
	}
	block := firstBlock(f)
	switch st.Type {
	case unix.EXT4_SUPER_MAGIC, unix.XFS_SUPER_MAGIC, unix.BTRFS_SUPER_MAGIC:
		if block == 0 {
			t.Errorf("no first block on file system %x", st.Type)
		}
	default:
		t.Logf("file system %x: first block %d", st.Type, block)
	}
}
