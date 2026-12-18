// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

package segment

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"hash/crc32"
	"io"
	"os"
	"sync"

	"github.com/gsid-nl/misiv-server/internal/blob"
)

// Segment is a segment open for reading. Many goroutines can read it at the same time, also while
// a Writer adds records to it.
type Segment struct {
	f    Source
	info Info
}

// Source is where a segment is read from: its file, or a copy elsewhere.
type Source interface {
	io.ReaderAt
	io.Closer
	// Size is the length of the segment.
	Size() (int64, error)
}

type fileSource struct{ *os.File }

func (f fileSource) Size() (int64, error) {
	info, err := f.Stat()
	if err != nil {
		return 0, err
	}
	return info.Size(), nil
}

// Open opens a segment to read it.
func Open(path string) (*Segment, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	return OpenSource(fileSource{f}, path)
}

// OpenSource opens a segment to read it from src, which name names in errors. Closing the segment
// closes src.
func OpenSource(src Source, name string) (*Segment, error) {
	head := make([]byte, headerSize)
	if _, err := src.ReadAt(head, 0); err != nil {
		src.Close()
		return nil, fmt.Errorf("%s: %w", name, err)
	}
	info, err := parseFileHeader(head)
	if err != nil {
		src.Close()
		return nil, fmt.Errorf("%s: %w", name, err)
	}
	return &Segment{f: src, info: info}, nil
}

// OpenKnown opens a segment whose header was checked before, such as one that is copied to object
// storage, without reading it again: a record has checks of its own.
func OpenKnown(src Source, info Info) *Segment { return &Segment{f: src, info: info} }

// Info gives what the header of the segment says.
func (s *Segment) Info() Info { return s.info }

// Close closes the segment.
func (s *Segment) Close() error { return s.f.Close() }

// Header reads the header of the record at offset.
func (s *Segment) Header(offset int64) (Header, error) {
	return readHeader(s.f, offset)
}

func readHeader(r io.ReaderAt, offset int64) (Header, error) {
	b := make([]byte, RecordHeaderSize)
	if _, err := r.ReadAt(b, offset); err != nil {
		return Header{}, fmt.Errorf("%w: record at %d: %v", ErrCorrupt, offset, err)
	}
	return parseHeader(b)
}

// Open opens the blob of the record at offset.
func (s *Segment) Open(offset int64) (blob.File, Header, error) {
	h, err := s.Header(offset)
	if err != nil {
		return nil, Header{}, err
	}
	if h.Removed() {
		return nil, h, ErrRemoved
	}
	data := offset + RecordHeaderSize
	switch h.compression {
	case compressNone:
		return sectionFile{io.NewSectionReader(s.f, data, int64(h.Size))}, h, nil
	case compressZstd:
		packed := make([]byte, h.DataLength)
		if _, err := s.f.ReadAt(packed, data); err != nil {
			return nil, h, err
		}
		if h.sum(crc32.Checksum(packed, castagnoli)) != h.crc {
			return nil, h, fmt.Errorf("%w: record at %d", ErrCorrupt, offset)
		}
		_, dec, err := zstdCodecs()
		if err != nil {
			return nil, h, err
		}
		raw, err := dec.DecodeAll(packed, make([]byte, 0, h.Size))
		if err != nil || len(raw) != int(h.Size) {
			return nil, h, fmt.Errorf("%w: record at %d: %v", ErrCorrupt, offset, err)
		}
		return memoryFile{bytes.NewReader(raw)}, h, nil
	default:
		fr, err := s.frames(offset, h)
		if err != nil {
			return nil, h, err
		}
		return sectionFile{io.NewSectionReader(fr, 0, int64(h.Size))}, h, nil
	}
}

// Raw gives the record at offset as it is, with its header, to copy it.
func (s *Segment) Raw(offset int64) (*io.SectionReader, Header, error) {
	h, err := s.Header(offset)
	if err != nil {
		return nil, Header{}, err
	}
	if h.Removed() {
		return nil, h, ErrRemoved
	}
	return io.NewSectionReader(s.f, offset, h.Length()), h, nil
}

// Check reads the whole record at offset and checks its CRC. It returns ErrRemoved for one that
// was removed.
func (s *Segment) Check(offset int64) (Header, error) {
	h, err := s.Header(offset)
	if err != nil || h.Removed() {
		if err == nil {
			err = ErrRemoved
		}
		return h, err
	}
	sum := uint32(0)
	buf := make([]byte, min(int64(h.DataLength), frameSize))
	for done := int64(0); done < int64(h.DataLength); {
		n := min(int64(len(buf)), int64(h.DataLength)-done)
		if _, err := s.f.ReadAt(buf[:n], offset+RecordHeaderSize+done); err != nil {
			return h, err
		}
		sum = crc32.Update(sum, castagnoli, buf[:n])
		done += n
	}
	if h.sum(sum) != h.crc {
		return h, fmt.Errorf("%w: record at %d", ErrCorrupt, offset)
	}
	return h, nil
}

// Walk calls found for every record, in order, removed ones included. A segment that is sealed
// ends at its list of records; one that is not, at the end of the file as it is now.
func (s *Segment) Walk(found func(Location, Header) error) error {
	end, err := s.end()
	if err != nil {
		return err
	}
	return walk(s.f, headerSize, end, found)
}

func walk(r io.ReaderAt, from, end int64, found func(Location, Header) error) error {
	for at := from; at < end; {
		h, err := readHeader(r, at)
		if err != nil {
			return err
		}
		if at+h.Length() > end {
			return fmt.Errorf("%w: record at %d goes past the end", ErrCorrupt, at)
		}
		if err := found(Location{Offset: at, Length: h.Length()}, h); err != nil {
			return err
		}
		at += h.Length()
	}
	return nil
}

// end is where the records end.
func (s *Segment) end() (int64, error) {
	list, end, err := s.list()
	if err == nil && list != nil {
		return end, nil
	}
	return s.f.Size()
}

// List gives the list of records of a sealed segment, or nil for one that is not sealed.
func (s *Segment) List() ([]Entry, error) {
	list, _, err := s.list()
	return list, err
}

func (s *Segment) list() ([]Entry, int64, error) {
	size, err := s.f.Size()
	if err != nil {
		return nil, 0, err
	}
	if size < headerSize+trailerSize {
		return nil, 0, nil
	}
	trailer := make([]byte, trailerSize)
	if _, err := s.f.ReadAt(trailer, size-trailerSize); err != nil {
		return nil, 0, err
	}
	if string(trailer[:8]) != endMagic {
		return nil, 0, nil
	}
	count := int64(binary.LittleEndian.Uint64(trailer[8:]))
	start := int64(binary.LittleEndian.Uint64(trailer[16:]))
	if start < headerSize || start+count*entrySize+trailerSize != size {
		// A record can end in these bytes as well.
		return nil, 0, nil
	}
	b := make([]byte, count*entrySize+trailerSize)
	if _, err := s.f.ReadAt(b, start); err != nil {
		return nil, 0, err
	}
	if crc32.Checksum(b[:len(b)-4], castagnoli) != binary.LittleEndian.Uint32(b[len(b)-4:]) {
		return nil, 0, nil
	}
	list := make([]Entry, count)
	for i := range list {
		list[i].Offset = int64(binary.LittleEndian.Uint64(b[i*entrySize:]))
		copy(list[i].ID[:], b[i*entrySize+8:])
	}
	return list, start, nil
}

// frameReader reads a blob that is kept in frames, unpacking only the frames it needs.
type frameReader struct {
	f      io.ReaderAt
	starts []int64
	sizes  []uint32
	size   int64

	mu    sync.Mutex
	index int
	frame []byte
}

func (s *Segment) frames(offset int64, h Header) (*frameReader, error) {
	count := frames(int64(h.Size))
	table := make([]byte, 4*count)
	data := offset + RecordHeaderSize
	if _, err := s.f.ReadAt(table, data+int64(h.DataLength)-int64(len(table))); err != nil {
		return nil, err
	}
	fr := &frameReader{f: s.f, starts: make([]int64, count), sizes: make([]uint32, count), size: int64(h.Size), index: -1}
	at := data
	for i := range count {
		fr.starts[i] = at
		fr.sizes[i] = binary.LittleEndian.Uint32(table[4*i:])
		at += int64(fr.sizes[i] &^ rawFrame)
	}
	if at != data+int64(h.DataLength)-int64(len(table)) {
		return nil, fmt.Errorf("%w: record at %d: its frames", ErrCorrupt, offset)
	}
	return fr, nil
}

func (fr *frameReader) ReadAt(p []byte, off int64) (int, error) {
	if off < 0 {
		return 0, fmt.Errorf("segment: read at %d", off)
	}
	done := 0
	for done < len(p) && off < fr.size {
		i := int(off / frameSize)
		fr.mu.Lock()
		frame, err := fr.load(i)
		if err != nil {
			fr.mu.Unlock()
			return done, err
		}
		n := copy(p[done:], frame[off-int64(i)*frameSize:])
		fr.mu.Unlock()
		done += n
		off += int64(n)
	}
	if done < len(p) {
		return done, io.EOF
	}
	return done, nil
}

// load gives frame i, from the one kept or from the disk. The caller holds mu.
func (fr *frameReader) load(i int) ([]byte, error) {
	if fr.index == i {
		return fr.frame, nil
	}
	length := fr.sizes[i] &^ rawFrame
	want := min(fr.size-int64(i)*frameSize, frameSize)
	b := make([]byte, length)
	if _, err := fr.f.ReadAt(b, fr.starts[i]); err != nil {
		return nil, err
	}
	if fr.sizes[i]&rawFrame == 0 {
		_, dec, err := zstdCodecs()
		if err != nil {
			return nil, err
		}
		if b, err = dec.DecodeAll(b, make([]byte, 0, want)); err != nil {
			return nil, fmt.Errorf("%w: frame %d: %v", ErrCorrupt, i, err)
		}
	}
	if int64(len(b)) != want {
		return nil, fmt.Errorf("%w: frame %d has %d bytes, not %d", ErrCorrupt, i, len(b), want)
	}
	fr.index, fr.frame = i, b
	return b, nil
}

type sectionFile struct{ *io.SectionReader }

func (sectionFile) Close() error { return nil }

type memoryFile struct{ *bytes.Reader }

func (memoryFile) Close() error { return nil }
