// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

package segment

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/gsid-nl/misiv-server/internal/blob"
)

// text is a message that compresses well.
func text(n int, seed uint64) []byte {
	r := rand.New(rand.NewPCG(seed, 1))
	words := []string{"Received: from mail.example.com", "Subject: the meeting", "Hello Guido,", "thanks", "for",
		"the", "invoice", "of", "December", "\r\n", "Kind regards", "Content-Type: text/plain; charset=utf-8"}
	var b bytes.Buffer
	for b.Len() < n {
		b.WriteString(words[r.IntN(len(words))])
		b.WriteByte(' ')
	}
	return b.Bytes()[:n]
}

// noise is a message that does not compress, such as one with a JPEG in it.
func noise(n int, seed uint64) []byte {
	r := rand.New(rand.NewPCG(seed, 2))
	b := make([]byte, n)
	for i := range b {
		b[i] = byte(r.Uint32())
	}
	return b
}

func idOf(b []byte) blob.ID { return blob.ID(sha256.Sum256(b)) }

func create(t *testing.T) (*Writer, string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "7", "1.seg")
	w, err := Create(path, Info{ID: 1, Account: 7, Created: 1766000000})
	if err != nil {
		t.Fatal(err)
	}
	return w, path
}

func appendBlob(t *testing.T, w *Writer, data []byte) Location {
	t.Helper()
	at, err := w.Append(Message, idOf(data), int64(len(data)), bytes.NewReader(data))
	if err != nil {
		t.Fatalf("append of %d bytes: %v", len(data), err)
	}
	return at
}

func readBlob(t *testing.T, s *Segment, at int64) []byte {
	t.Helper()
	f, _, err := s.Open(at)
	if err != nil {
		t.Fatalf("open record at %d: %v", at, err)
	}
	defer f.Close()
	b, err := io.ReadAll(f)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestRoundTrip(t *testing.T) {
	mixed := append(text(frameSize+300, 3), noise(frameSize, 4)...)
	mixed = append(mixed, text(frameSize/2, 5)...)
	blobs := [][]byte{
		{},
		text(5000, 1),
		noise(5000, 2),
		text(frameSize, 6),
		noise(frameSize+1, 7),
		mixed,
	}
	w, path := create(t)
	var places []Location
	for _, b := range blobs {
		places = append(places, appendBlob(t, w, b))
	}
	if err := w.Sync(); err != nil {
		t.Fatal(err)
	}
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if s.Info() != (Info{ID: 1, Account: 7, Created: 1766000000}) {
		t.Errorf("info %+v", s.Info())
	}
	r := rand.New(rand.NewPCG(9, 9))
	for i, b := range blobs {
		if got := readBlob(t, s, places[i].Offset); !bytes.Equal(got, b) {
			t.Fatalf("blob %d: %d bytes back, not the %d written", i, len(got), len(b))
		}
		h, err := s.Check(places[i].Offset)
		if err != nil || h.ID != idOf(b) || int(h.Size) != len(b) || h.Length() != places[i].Length {
			t.Fatalf("check of blob %d: %+v %v", i, h, err)
		}
		f, _, err := s.Open(places[i].Offset)
		if err != nil {
			t.Fatal(err)
		}
		// Parts, also across the edges of frames.
		for range 20 {
			if len(b) == 0 {
				break
			}
			from := r.IntN(len(b))
			n := min(r.IntN(3*frameSize/2)+1, len(b)-from)
			part := make([]byte, n)
			if _, err := f.ReadAt(part, int64(from)); err != nil && !errors.Is(err, io.EOF) {
				t.Fatalf("blob %d at %d: %v", i, from, err)
			}
			if !bytes.Equal(part, b[from:from+n]) {
				t.Fatalf("blob %d: bytes %d to %d differ", i, from, from+n)
			}
		}
		if len(b) > 10 {
			if _, err := f.Seek(int64(len(b)-10), io.SeekStart); err != nil {
				t.Fatal(err)
			}
			tail, _ := io.ReadAll(f)
			if !bytes.Equal(tail, b[len(b)-10:]) {
				t.Fatalf("blob %d: seek and read", i)
			}
		}
		f.Close()
	}
	// The kinds of data that were chosen.
	kinds := []uint8{compressNone, compressZstd, compressNone, compressZstd, compressFrames, compressFrames}
	for i, at := range places {
		h, _ := s.Header(at.Offset)
		if h.compression != kinds[i] {
			t.Errorf("blob %d kept as %d, not %d", i, h.compression, kinds[i])
		}
	}
	if h, _ := s.Header(places[1].Offset); h.DataLength*3 > h.Size {
		t.Errorf("text of %d bytes became %d", h.Size, h.DataLength)
	}
	var walked []int64
	if err := s.Walk(func(at Location, h Header) error {
		walked = append(walked, at.Offset)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if fmt.Sprint(walked) != fmt.Sprint(offsets(places)) {
		t.Errorf("walk found %v, not %v", walked, offsets(places))
	}
}

func offsets(places []Location) []int64 {
	var list []int64
	for _, p := range places {
		list = append(list, p.Offset)
	}
	return list
}

func TestWrongID(t *testing.T) {
	w, path := create(t)
	good := text(3000, 1)
	bad := text(3000, 2)
	before := w.Size()
	if _, err := w.Append(Message, idOf(good), int64(len(bad)), bytes.NewReader(bad)); !errors.Is(err, blob.ErrCorrupt) {
		t.Fatalf("append with the ID of other bytes: %v", err)
	}
	if w.Size() != before || w.Records() != 0 {
		t.Fatalf("size %d, %d records after a failed append", w.Size(), w.Records())
	}
	at := appendBlob(t, w, good)
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if !bytes.Equal(readBlob(t, s, at.Offset), good) {
		t.Fatal("the next append was not read back")
	}
	short := text(100, 3)
	if _, err := w.Append(Message, idOf(short), 200, bytes.NewReader(short)); err == nil {
		t.Fatal("append of fewer bytes than said worked")
	}
}

// Only one Writer at a time, also in another process: flock does not tell them apart.
func TestLocked(t *testing.T) {
	w, path := create(t)
	appendBlob(t, w, text(100, 1))
	if err := w.Sync(); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenWriter(path, w.Size()); !errors.Is(err, ErrLocked) {
		t.Fatalf("while another writes: %v", err)
	}
	// Readers do not wait.
	r, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	r.Close()
	size := w.Size()
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	w, err = OpenWriter(path, size)
	if err != nil {
		t.Fatalf("after Close: %v", err)
	}
	if err := w.Seal(); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenWriter(path, size); errors.Is(err, ErrLocked) {
		t.Fatalf("after Seal: %v", err)
	}
}

func TestCutBack(t *testing.T) {
	w, path := create(t)
	for i := range 3 {
		appendBlob(t, w, text(2000, uint64(i)))
	}
	if err := w.Sync(); err != nil {
		t.Fatal(err)
	}
	safe := w.Size()
	// These two never got into the database: the server stopped.
	appendBlob(t, w, text(2000, 10))
	appendBlob(t, w, noise(frameSize+5, 11))
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	w, err := OpenWriter(path, safe)
	if err != nil {
		t.Fatal(err)
	}
	if w.Size() != safe || w.Records() != 3 {
		t.Fatalf("size %d with %d records, not %d with 3", w.Size(), w.Records(), safe)
	}
	if stat, _ := os.Stat(path); stat.Size() != safe {
		t.Fatalf("file of %d bytes, not %d", stat.Size(), safe)
	}
	last := text(700, 12)
	at := appendBlob(t, w, last)
	if at.Offset != safe {
		t.Fatalf("next record at %d, not %d", at.Offset, safe)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenWriter(path, at.End()+1); !errors.Is(err, ErrCorrupt) {
		t.Fatalf("a segment shorter than the database knows: %v", err)
	}
	if _, err := OpenWriter(path, safe-1); !errors.Is(err, ErrCorrupt) {
		t.Fatalf("a size in the middle of a record: %v", err)
	}
	if stat, _ := os.Stat(path); stat.Size() != at.End() {
		t.Fatalf("a wrong size cut the segment to %d bytes", stat.Size())
	}
}

func TestSeal(t *testing.T) {
	w, path := create(t)
	var ids []blob.ID
	var places []Location
	for i := range 5 {
		b := text(1000+i*700, uint64(i))
		ids = append(ids, idOf(b))
		places = append(places, appendBlob(t, w, b))
	}
	end := w.Size()
	if err := w.Seal(); err != nil {
		t.Fatal(err)
	}
	if _, err := w.Append(Message, ids[0], 1, strings.NewReader("x")); !errors.Is(err, ErrSealed) {
		t.Fatalf("append after seal: %v", err)
	}
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	list, err := s.List()
	if err != nil || len(list) != 5 {
		t.Fatalf("list %v, %v", list, err)
	}
	for i, e := range list {
		if e.Offset != places[i].Offset || e.ID != ids[i] {
			t.Errorf("entry %d: %+v", i, e)
		}
	}
	n := 0
	if err := s.Walk(func(Location, Header) error { n++; return nil }); err != nil || n != 5 {
		t.Fatalf("walk of a sealed segment: %d records, %v", n, err)
	}
	if got, _ := s.end(); got != end {
		t.Fatalf("records end at %d, not %d", got, end)
	}
	stat, _ := os.Stat(path)
	if want := end + 5*entrySize + trailerSize; stat.Size() != want {
		t.Fatalf("sealed segment of %d bytes, not %d", stat.Size(), want)
	}

	// One that is not sealed has no list.
	w2, path2 := create(t)
	appendBlob(t, w2, text(100, 1))
	s2, _ := Open(path2)
	defer s2.Close()
	if list, err := s2.List(); list != nil || err != nil {
		t.Fatalf("list of an open segment: %v %v", list, err)
	}
}

func TestRemove(t *testing.T) {
	w, path := create(t)
	small := text(3000, 1)
	large := noise(300<<10, 2)
	after := text(4000, 3)
	a := appendBlob(t, w, small)
	b := appendBlob(t, w, large)
	c := appendBlob(t, w, after)
	w.Sync()
	for _, at := range []Location{a, b} {
		if err := Remove(path, at.Offset); err != nil {
			t.Fatal(err)
		}
	}
	if err := Remove(path, b.Offset); err != nil {
		t.Fatalf("removing twice: %v", err)
	}
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	for _, at := range []Location{a, b} {
		if _, _, err := s.Open(at.Offset); !errors.Is(err, ErrRemoved) {
			t.Errorf("open of a removed record: %v", err)
		}
		if _, err := s.Check(at.Offset); !errors.Is(err, ErrRemoved) {
			t.Errorf("check of a removed record: %v", err)
		}
	}
	if !bytes.Equal(readBlob(t, s, c.Offset), after) {
		t.Fatal("the record after them")
	}
	removed := 0
	s.Walk(func(_ Location, h Header) error {
		if h.Removed() {
			removed++
		}
		return nil
	})
	if removed != 2 {
		t.Fatalf("walk found %d removed records", removed)
	}
	// The large one is a hole now.
	hole := make([]byte, 4096)
	if _, err := s.f.ReadAt(hole, b.Offset+8192); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(hole, make([]byte, 4096)) {
		t.Error("the data of the large record is still there")
	}
	// A new writer after a restart sees them all.
	w.Close()
	w, err = OpenWriter(path, c.End())
	if err != nil || w.Records() != 3 {
		t.Fatalf("open writer: %d records, %v", w.Records(), err)
	}
	w.Close()
}

func TestCorrupt(t *testing.T) {
	w, path := create(t)
	packed := appendBlob(t, w, text(5000, 1))
	raw := appendBlob(t, w, noise(5000, 2))
	framed := appendBlob(t, w, text(frameSize*2, 3))
	w.Close()
	flip := func(at int64) {
		f, err := os.OpenFile(path, os.O_RDWR, 0)
		if err != nil {
			t.Fatal(err)
		}
		b := make([]byte, 1)
		f.ReadAt(b, at)
		b[0] ^= 0x40
		f.WriteAt(b, at)
		f.Close()
	}
	flip(packed.Offset + RecordHeaderSize + 100)
	flip(raw.Offset + RecordHeaderSize + 100)
	flip(framed.Offset + RecordHeaderSize + 100)
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	for _, at := range []Location{packed, raw, framed} {
		if _, err := s.Check(at.Offset); !errors.Is(err, ErrCorrupt) {
			t.Errorf("check of a changed record at %d: %v", at.Offset, err)
		}
	}
	if _, _, err := s.Open(packed.Offset); !errors.Is(err, ErrCorrupt) {
		t.Errorf("open of a changed compressed record: %v", err)
	}
	f, _, err := s.Open(framed.Offset)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadAll(f); !errors.Is(err, ErrCorrupt) {
		t.Errorf("read of a changed frame: %v", err)
	}
	flip(5)
	if _, err := Open(path); !errors.Is(err, ErrCorrupt) {
		t.Errorf("open with a changed header: %v", err)
	}
}

func TestAppendRecord(t *testing.T) {
	from, fromPath := create(t)
	blobs := [][]byte{text(9000, 1), noise(frameSize+10, 2), {}}
	var places []Location
	for _, b := range blobs {
		places = append(places, appendBlob(t, from, b))
	}
	gone := appendBlob(t, from, text(100, 4))
	from.Sync()
	if err := Remove(fromPath, gone.Offset); err != nil {
		t.Fatal(err)
	}
	src, err := Open(fromPath)
	if err != nil {
		t.Fatal(err)
	}
	defer src.Close()
	to, toPath := create(t)
	appendBlob(t, to, text(500, 5))
	var copies []Location
	for _, at := range places {
		c, h, err := to.AppendRecord(src, at.Offset)
		if err != nil {
			t.Fatal(err)
		}
		if c.Length != at.Length || h.Length() != at.Length {
			t.Fatalf("copy of %d bytes, not %d", c.Length, at.Length)
		}
		copies = append(copies, c)
	}
	if _, _, err := to.AppendRecord(src, gone.Offset); !errors.Is(err, ErrRemoved) {
		t.Fatalf("copy of a removed record: %v", err)
	}
	if err := to.Seal(); err != nil {
		t.Fatal(err)
	}
	dst, err := Open(toPath)
	if err != nil {
		t.Fatal(err)
	}
	defer dst.Close()
	for i, c := range copies {
		if !bytes.Equal(readBlob(t, dst, c.Offset), blobs[i]) {
			t.Fatalf("copy %d differs", i)
		}
	}
	if list, _ := dst.List(); len(list) != 4 || list[1].ID != idOf(blobs[0]) {
		t.Fatalf("list of the copies: %+v", list)
	}
}
