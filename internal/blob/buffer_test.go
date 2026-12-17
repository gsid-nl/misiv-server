// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

package blob

import (
	"bytes"
	"io"
	"testing"
)

// A message larger than the buffer goes to the file a buffer at a time, and reads the same
// before and after the rest is flushed.
func TestBuffer(t *testing.T) {
	var want []byte
	s := &Spool{dir: t.TempDir(), limit: 1 << 30}
	defer s.Close()
	for i := range 400 {
		p := bytes.Repeat([]byte{byte('a' + i%26)}, (i%7+1)*1500)
		if i == 300 {
			p = bytes.Repeat([]byte("z"), spoolMemory+10) // larger than the buffer
		}
		want = append(want, p...)
		if _, err := s.Write(p); err != nil {
			t.Fatal(err)
		}
	}
	if s.written == 0 || len(s.memory) == 0 || len(s.memory) > spoolMemory || s.written+int64(len(s.memory)) != int64(len(want)) {
		t.Fatalf("written %d, in memory %d", s.written, len(s.memory))
	}
	if _, ok := s.Bytes(); ok {
		t.Error("the bytes of a message that has a file")
	}
	for _, at := range []int64{0, 3, s.written - 2, s.written, int64(len(want)) - 1} {
		got, err := io.ReadAll(io.NewSectionReader(s.Reader(), at, 1<<30))
		if err != nil || !bytes.Equal(got, want[at:]) {
			t.Fatalf("from %d: %d bytes, %v", at, len(got), err)
		}
	}
	f, err := s.File()
	if err != nil {
		t.Fatal(err)
	}
	got, err := io.ReadAll(io.NewSectionReader(f, 0, 1<<30))
	if err != nil || !bytes.Equal(got, want) || len(s.memory) != 0 {
		t.Fatalf("file: %d bytes, %v", len(got), err)
	}
	if got, _ := io.ReadAll(s.Reader()); !bytes.Equal(got, want) {
		t.Fatalf("after the flush: %d bytes", len(got))
	}
	if ref, err := s.Ref(); err != nil || ref.Size != int64(len(want)) {
		t.Fatalf("ref %v, %v", ref, err)
	}
}
