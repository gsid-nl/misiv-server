// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

package blob

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"io"
	"math/rand/v2"
	"os"
	"path/filepath"
	"testing"
)

// crlf is what OpenLF gives for a file.
func crlf(b []byte) []byte {
	var out []byte
	for i, c := range b {
		if c == '\n' && (i == 0 || b[i-1] != '\r') {
			out = append(out, '\r')
		}
		out = append(out, c)
	}
	return out
}

func writeFile(t *testing.T, content []byte) *os.File {
	t.Helper()
	name := filepath.Join(t.TempDir(), "message")
	if err := os.WriteFile(name, content, 0o600); err != nil {
		t.Fatal(err)
	}
	f, err := os.Open(name)
	if err != nil {
		t.Fatal(err)
	}
	return f
}

func TestOpenLF(t *testing.T) {
	r := rand.New(rand.NewPCG(1, 2))
	// Lines of LF, CRLF, a CR alone, and one at the end without either; past a mark too.
	var content []byte
	for len(content) < 3*lfStep+1000 {
		line := bytes.Repeat([]byte{'a' + byte(r.IntN(26))}, r.IntN(90))
		switch r.IntN(4) {
		case 0:
			line = append(line, '\r', '\n')
		case 1:
			line = append(line, '\r')
		default:
			line = append(line, '\n')
		}
		content = append(content, line...)
	}
	// A CR at the end of the bytes before a mark, and a LF right after it.
	content[lfStep-1], content[lfStep], content[2*lfStep-1], content[2*lfStep] = '\r', '\n', 'x', '\n'
	content = append(content, "last"...)
	want := crlf(content)

	f, err := OpenLF(writeFile(t, content))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if size, _ := f.Seek(0, io.SeekEnd); size != int64(len(want)) {
		t.Fatalf("size %d, want %d", size, len(want))
	}
	f.Seek(0, io.SeekStart)
	got, err := io.ReadAll(f)
	if err != nil || !bytes.Equal(got, want) {
		t.Fatalf("read all: %v, %d bytes, want %d", err, len(got), len(want))
	}
	for range 2000 {
		off := r.IntN(len(want) + 10)
		p := make([]byte, r.IntN(3*lfStep))
		n, err := f.ReadAt(p, int64(off))
		end := min(off+len(p), len(want))
		if off >= len(want) {
			if n != 0 || !errors.Is(err, io.EOF) {
				t.Fatalf("at %d past the end: %d, %v", off, n, err)
			}
			continue
		}
		if !bytes.Equal(p[:n], want[off:end]) || n != end-off {
			t.Fatalf("at %d, %d bytes: got %d that differ", off, len(p), n)
		}
		if (n < len(p)) != (err != nil) {
			t.Fatalf("at %d, %d bytes: %d and %v", off, len(p), n, err)
		}
	}
	// Every place a CR comes in, by one byte.
	for off := range 300 {
		p := make([]byte, 1)
		if _, err := f.ReadAt(p, int64(off)); err != nil || p[0] != want[off] {
			t.Fatalf("byte %d: %q, %v", off, p, err)
		}
	}
}

func TestOpenLFWithCRLF(t *testing.T) {
	f, err := OpenLF(writeFile(t, []byte("Subject: hi\r\n\r\nhi\r\n")))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if _, ok := f.(*os.File); !ok {
		t.Errorf("a file with CRLF is read through %T", f)
	}
}

func TestAdoptLF(t *testing.T) {
	d, ctx := newDisk(t), context.Background()
	content := []byte("From: a@example.com\nSubject: hi\n\nhi\n")
	want := crlf(content)
	id := ID(sha256.Sum256(want))
	path := filepath.Join(t.TempDir(), "1700000000.M1P2.host,S=36:2,S")
	if err := os.WriteFile(path, content, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := d.Path(id); !errors.Is(err, ErrNotFound) {
		t.Fatalf("path before: %v", err)
	}
	for range 2 {
		if err := d.AdoptLF(path, id); err != nil {
			t.Fatal(err)
		}
	}
	name, lf, err := d.Path(id)
	if err != nil || !lf {
		t.Fatalf("path: %v, %v", lf, err)
	}
	maildir, _ := os.Stat(path)
	if adopted, err := os.Stat(name); err != nil || !os.SameFile(maildir, adopted) {
		t.Fatalf("not the same file: %v", err)
	}
	f, err := d.Open(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	got, _ := io.ReadAll(f)
	f.Close()
	if !bytes.Equal(got, want) {
		t.Errorf("read %q", got)
	}
	list, err := d.List(ctx, id[0])
	if err != nil || len(list) != 1 || list[0] != (Ref{ID: id, Size: int64(len(want))}) {
		t.Errorf("list: %v, %v", list, err)
	}
	if err := d.Delete(ctx, id); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Open(ctx, id); !errors.Is(err, ErrNotFound) {
		t.Errorf("after delete: %v", err)
	}
	if _, err := os.Stat(path); err != nil {
		t.Errorf("the maildir lost its file: %v", err)
	}
}
