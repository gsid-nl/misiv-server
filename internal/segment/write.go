// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

package segment

import (
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"os"
	"path/filepath"

	"golang.org/x/sys/unix"

	"github.com/gsid-nl/misiv-server/internal/blob"
)

const (
	// firstAllocation is the space a new segment gets at once; it doubles from there.
	firstAllocation = 1 << 20
	// maxAllocation is the most it grows by at a time.
	maxAllocation = 64 << 20
)

// Entry is a record in the list at the end of a sealed segment.
type Entry struct {
	Offset int64
	ID     blob.ID
}

// Writer writes records at the end of a segment that is not sealed. One goroutine uses it at a
// time. Others can read the segment at the same time with Open.
type Writer struct {
	f         *os.File
	info      Info
	size      int64
	allocated int64
	records   []Entry
	sealed    bool
}

// Create makes a new segment and its directory, and syncs both before it returns, so that from
// then on only Sync is needed for its records.
func Create(path string, info Info) (*Writer, error) {
	dir := filepath.Dir(path)
	if _, err := os.Stat(dir); errors.Is(err, os.ErrNotExist) {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return nil, err
		}
		if err := syncDir(filepath.Dir(dir)); err != nil {
			return nil, err
		}
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_RDWR, 0o600)
	if err != nil {
		return nil, err
	}
	w := &Writer{f: f, info: info, size: headerSize}
	err = lock(f)
	if err == nil {
		err = w.allocate(0)
	}
	if err == nil {
		_, err = f.WriteAt(fileHeader(info.ID, info.Account, info.Created), 0)
	}
	if err == nil {
		err = f.Sync()
	}
	if err == nil {
		err = syncDir(dir)
	}
	if err != nil {
		f.Close()
		os.Remove(path)
		return nil, err
	}
	return w, nil
}

// OpenWriter opens a segment that is not sealed to write more records in it. size is the length
// it had when its records were last known to be safe: what is after that is cut off.
func OpenWriter(path string, size int64) (*Writer, error) {
	f, err := os.OpenFile(path, os.O_RDWR, 0)
	if err != nil {
		return nil, err
	}
	if err := lock(f); err != nil {
		f.Close()
		return nil, err
	}
	w := &Writer{f: f, size: size, allocated: size}
	if err := w.open(); err != nil {
		f.Close()
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return w, nil
}

// lock makes a Writer the only one, also among processes, until its file is closed.
func lock(f *os.File) error {
	err := unix.Flock(int(f.Fd()), unix.LOCK_EX|unix.LOCK_NB)
	if errors.Is(err, unix.EWOULDBLOCK) {
		return fmt.Errorf("%s: %w", f.Name(), ErrLocked)
	}
	return err
}

func (w *Writer) open() error {
	head := make([]byte, headerSize)
	if _, err := w.f.ReadAt(head, 0); err != nil {
		return err
	}
	info, err := parseFileHeader(head)
	if err != nil {
		return err
	}
	w.info = info
	stat, err := w.f.Stat()
	if err != nil {
		return err
	}
	if w.size < headerSize || stat.Size() < w.size {
		return fmt.Errorf("%w: %d bytes, %d were written", ErrCorrupt, stat.Size(), w.size)
	}
	// First the records, so that a size that is wrong cuts nothing off.
	if err := walk(w.f, headerSize, w.size, func(at Location, h Header) error {
		w.records = append(w.records, Entry{at.Offset, h.ID})
		return nil
	}); err != nil {
		return err
	}
	if stat.Size() > w.size {
		if err := w.f.Truncate(w.size); err != nil {
			return err
		}
		return unix.Fdatasync(int(w.f.Fd()))
	}
	return nil
}

// Info gives what the header of the segment says.
func (w *Writer) Info() Info { return w.info }

// Size is the length of the segment: where the next record goes.
func (w *Writer) Size() int64 { return w.size }

// Records is the number of records in the segment.
func (w *Writer) Records() int { return len(w.records) }

// Append writes a blob of size bytes from r as a record, after it checked that its SHA-256 is id.
// The record is safe once Sync returns.
func (w *Writer) Append(kind Kind, id blob.ID, size int64, r io.Reader) (Location, error) {
	if w.sealed {
		return Location{}, ErrSealed
	}
	if size < 0 || size > MaxSize {
		return Location{}, fmt.Errorf("segment: a blob of %d bytes is too large", size)
	}
	enc, _, err := zstdCodecs()
	if err != nil {
		return Location{}, err
	}
	h := Header{Kind: kind, Size: uint32(size), ID: id}
	at := w.size
	data := at + RecordHeaderSize
	hash := sha256.New()
	var dataCRC uint32
	if size <= frameSize {
		raw := make([]byte, size)
		if _, err := io.ReadFull(r, raw); err != nil {
			return Location{}, err
		}
		hash.Write(raw)
		body := raw
		if size > 0 {
			if packed := enc.EncodeAll(raw, nil); len(packed) < len(raw) {
				body, h.compression = packed, compressZstd
			}
		}
		h.DataLength = uint32(len(body))
		dataCRC = crc32.Checksum(body, castagnoli)
		if err := w.allocate(h.Length()); err != nil {
			return Location{}, err
		}
		if _, err := w.f.WriteAt(body, data); err != nil {
			return Location{}, err
		}
	} else {
		h.compression = compressFrames
		count := frames(size)
		table := make([]byte, 4*count)
		raw := make([]byte, frameSize)
		var packed []byte
		written := int64(0)
		for i := range count {
			n := min(size-int64(i)*frameSize, frameSize)
			if _, err := io.ReadFull(r, raw[:n]); err != nil {
				return Location{}, err
			}
			hash.Write(raw[:n])
			body := raw[:n]
			length := uint32(n) | rawFrame
			if packed = enc.EncodeAll(raw[:n], packed[:0]); len(packed) < int(n) {
				body, length = packed, uint32(len(packed))
			}
			binary.LittleEndian.PutUint32(table[4*i:], length)
			if err := w.allocate(RecordHeaderSize + written + int64(len(body)) + int64(len(table))); err != nil {
				return Location{}, err
			}
			if _, err := w.f.WriteAt(body, data+written); err != nil {
				return Location{}, err
			}
			dataCRC = crc32.Update(dataCRC, castagnoli, body)
			written += int64(len(body))
		}
		if _, err := w.f.WriteAt(table, data+written); err != nil {
			return Location{}, err
		}
		dataCRC = crc32.Update(dataCRC, castagnoli, table)
		h.DataLength = uint32(written + int64(len(table)))
	}
	if blob.ID(hash.Sum(nil)) != id {
		return Location{}, blob.ErrCorrupt
	}
	h.crc = h.sum(dataCRC)
	if _, err := w.f.WriteAt(h.bytes(), at); err != nil {
		return Location{}, err
	}
	return w.added(at, h), nil
}

// AppendRecord copies a record as it is from another segment, after it checked its CRC.
func (w *Writer) AppendRecord(from *Segment, offset int64) (Location, Header, error) {
	if w.sealed {
		return Location{}, Header{}, ErrSealed
	}
	h, err := from.Header(offset)
	if err != nil {
		return Location{}, Header{}, err
	}
	if h.Removed() {
		return Location{}, Header{}, ErrRemoved
	}
	if err := w.allocate(h.Length()); err != nil {
		return Location{}, Header{}, err
	}
	at := w.size
	dataCRC := uint32(0)
	buf := make([]byte, min(int64(h.DataLength), frameSize))
	for done := int64(0); done < int64(h.DataLength); {
		n := min(int64(len(buf)), int64(h.DataLength)-done)
		if _, err := from.f.ReadAt(buf[:n], offset+RecordHeaderSize+done); err != nil {
			return Location{}, Header{}, err
		}
		dataCRC = crc32.Update(dataCRC, castagnoli, buf[:n])
		if _, err := w.f.WriteAt(buf[:n], at+RecordHeaderSize+done); err != nil {
			return Location{}, Header{}, err
		}
		done += n
	}
	if h.sum(dataCRC) != h.crc {
		return Location{}, Header{}, fmt.Errorf("%w: record at %d", ErrCorrupt, offset)
	}
	if _, err := w.f.WriteAt(h.bytes(), at); err != nil {
		return Location{}, Header{}, err
	}
	return w.added(at, h), h, nil
}

func (w *Writer) added(at int64, h Header) Location {
	w.size = at + h.Length()
	w.records = append(w.records, Entry{at, h.ID})
	return Location{Offset: at, Length: h.Length()}
}

// Sync makes the records written so far safe.
func (w *Writer) Sync() error { return unix.Fdatasync(int(w.f.Fd())) }

// Seal writes the list of records at the end, syncs, gives back the space that was not used, and
// closes the segment. After that it never changes again, except that records are removed from it.
func (w *Writer) Seal() error {
	if w.sealed {
		return ErrSealed
	}
	list := make([]byte, len(w.records)*entrySize+trailerSize)
	for i, e := range w.records {
		binary.LittleEndian.PutUint64(list[i*entrySize:], uint64(e.Offset))
		copy(list[i*entrySize+8:], e.ID[:])
	}
	trailer := list[len(w.records)*entrySize:]
	copy(trailer, endMagic)
	binary.LittleEndian.PutUint64(trailer[8:], uint64(len(w.records)))
	binary.LittleEndian.PutUint64(trailer[16:], uint64(w.size))
	binary.LittleEndian.PutUint32(trailer[28:], crc32.Checksum(list[:len(list)-4], castagnoli))
	end := w.size + int64(len(list))
	if _, err := w.f.WriteAt(list, w.size); err != nil {
		return err
	}
	// Space after the end that fallocate gave stays with the file until it gets shorter.
	err := w.f.Truncate(end + 1)
	if err == nil {
		err = w.f.Truncate(end)
	}
	if err == nil {
		err = unix.Fdatasync(int(w.f.Fd()))
	}
	if err != nil {
		return err
	}
	w.sealed = true
	return w.f.Close()
}

// Close closes the segment without sealing it, as a server does when it stops.
func (w *Writer) Close() error {
	if w.sealed {
		return nil
	}
	w.sealed = true
	return w.f.Close()
}

// allocate makes sure there is space for n bytes after the end, so that the segment is in one
// piece on the disk also when many grow at the same time.
func (w *Writer) allocate(n int64) error {
	need := w.size + n
	if need <= w.allocated && w.allocated > 0 {
		return nil
	}
	grow := min(max(w.allocated, firstAllocation), maxAllocation)
	target := max(w.allocated+grow, need)
	err := unix.Fallocate(int(w.f.Fd()), unix.FALLOC_FL_KEEP_SIZE, w.allocated, target-w.allocated)
	if err != nil && !errors.Is(err, unix.EOPNOTSUPP) && !errors.Is(err, unix.ENOSYS) {
		return err
	}
	w.allocated = target
	return nil
}

func syncDir(path string) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	return errors.Join(f.Sync(), f.Close())
}

// Remove marks a record as removed and gives its space back to the file system when it is large
// enough. The header stays, so that the records after it can still be found.
func Remove(path string, offset int64) error {
	f, err := os.OpenFile(path, os.O_RDWR, 0)
	if err != nil {
		return err
	}
	defer f.Close()
	head := make([]byte, RecordHeaderSize)
	if _, err := f.ReadAt(head, offset); err != nil {
		return err
	}
	h, err := parseHeader(head)
	if err != nil {
		return err
	}
	if h.Removed() {
		return nil
	}
	if _, err := f.WriteAt([]byte{h.flags | flagRemoved}, offset+flagsAt); err != nil {
		return err
	}
	// The mark is on the disk before the hole is, or the record looks broken after a crash.
	if err := unix.Fdatasync(int(f.Fd())); err != nil {
		return err
	}
	const page = 4096
	from := (offset + RecordHeaderSize + page - 1) / page * page
	to := (offset + h.Length()) / page * page
	if to-from < page {
		return nil
	}
	err = unix.Fallocate(int(f.Fd()), unix.FALLOC_FL_PUNCH_HOLE|unix.FALLOC_FL_KEEP_SIZE, from, to-from)
	if errors.Is(err, unix.EOPNOTSUPP) || errors.Is(err, unix.ENOSYS) {
		return nil
	}
	return err
}
