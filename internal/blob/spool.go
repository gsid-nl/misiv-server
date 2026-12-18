// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

package blob

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"
	"hash"
	"io"
	"os"
	"time"

	"golang.org/x/sys/unix"

	"github.com/gsid-nl/misiv-server/internal/group"
)

// spoolMemory is how much of a message stays in memory, so that it is written once, when it is
// all there. A larger one goes to a file this much at a time.
const spoolMemory = 1 << 20

// ErrTooLarge: more bytes than the spool takes.
var ErrTooLarge = errors.New("message is too large")

// Spooler holds messages while they come in, before anything is known about them: their
// hash, and whether they are accepted at all.
type Spooler struct {
	dir string
}

// NewSpooler uses dir for large messages and makes it when it is not there. Nothing in it
// outlives the server, so what an earlier run left is removed.
func NewSpooler(dir string) (*Spooler, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	return &Spooler{dir: dir}, removeOld(dir, 24*time.Hour)
}

// New starts an empty spool that takes at most limit bytes.
func (s *Spooler) New(limit int64) *Spool {
	return &Spool{dir: s.dir, limit: limit}
}

// Passing starts an empty spool for a message that is not stored as it is: what is stored is made
// of it. So the disk does not have to write it, which only happens when it stays for long.
func (s *Spooler) Passing(limit int64) *Spool {
	return &Spool{dir: s.dir, limit: limit, passing: true}
}

// Spool is one message: written once from start to end, then read as often as needed.
// Close it when done.
type Spool struct {
	dir     string
	limit   int64
	passing bool
	size    int64
	// memory has all of the message while there is no file, and otherwise what is not in the
	// file yet: the first written bytes are there.
	memory []byte
	file   *os.File
	// written is how much of the message is in the file.
	written int64
	// started is how much of the file is on its way to the disk.
	started int64
	ref     *Ref
	// at has the message when it is somewhere else already, see ReaderSpool; closer goes with it.
	at     io.ReaderAt
	closer io.Closer
}

// unnamed makes a file without a name, so it is gone when it is closed, also when the
// server is killed. Disk can still give it one, unless the file system does not know such
// files and it had a name before.
func unnamed(dir string) (*os.File, error) {
	if f, err := os.OpenFile(dir, unix.O_TMPFILE|os.O_RDWR, 0o600); err == nil {
		return f, nil
	}
	f, err := os.CreateTemp(dir, "message-")
	if err != nil {
		return nil, err
	}
	if err := os.Remove(f.Name()); err != nil {
		f.Close()
		return nil, err
	}
	return f, nil
}

// Fill writes a whole message to an empty spool with fill, which must write the same bytes
// each time it is called: for a large message (size says about how large) it is called twice
// at the same time, once for the spool and once for the hash.
func (s *Spool) Fill(size int64, fill func(io.Writer) error) error {
	if size <= spoolMemory {
		return fill(s)
	}
	h := &countingHash{Hash: sha256.New()}
	hashed := make(chan error, 1)
	go func() { hashed <- group.Try(func() error { return fill(h) }) }()
	if err := errors.Join(fill(s), <-hashed); err != nil {
		return err
	}
	if h.n != s.size {
		// Both read from one reader, each getting a part.
		return fmt.Errorf("spool: fill wrote %d bytes and then %d: not the same bytes twice", s.size, h.n)
	}
	s.ref = &Ref{ID: ID(h.Sum(nil)), Size: s.size}
	return nil
}

type countingHash struct {
	hash.Hash
	n int64
}

func (c *countingHash) Write(p []byte) (int, error) {
	c.n += int64(len(p))
	return c.Hash.Write(p)
}

// Write adds bytes, or returns ErrTooLarge and adds nothing.
func (s *Spool) Write(p []byte) (int, error) {
	s.ref = nil
	if s.size+int64(len(p)) > s.limit {
		return 0, ErrTooLarge
	}
	if len(s.memory)+len(p) > spoolMemory {
		// The buffer is full: it goes to the file in one write, and fills again.
		if err := s.Flush(); err != nil {
			return 0, err
		}
		if len(p) > spoolMemory {
			if n, err := s.file.Write(p); err != nil {
				return n, err
			}
			s.written += int64(len(p))
			s.size += int64(len(p))
			s.startDisk()
			return len(p), nil
		}
	}
	s.memory = append(s.memory, p...)
	s.size += int64(len(p))
	return len(p), nil
}

// Flush writes what is in memory to the file, which it makes when there is none yet.
func (s *Spool) Flush() error {
	if s.file == nil {
		f, err := unnamed(s.dir)
		if err != nil {
			return err
		}
		s.file = f
	}
	if len(s.memory) == 0 {
		return nil
	}
	if _, err := s.file.Write(s.memory); err != nil {
		return err
	}
	s.written += int64(len(s.memory))
	s.memory = s.memory[:0]
	s.startDisk()
	return nil
}

// startDisk lets the disk begin with what is in the file while the rest comes in: nearly every
// message is kept. Whoever syncs the file waits for it, and hears of errors.
func (s *Spool) startDisk() {
	if !s.passing && s.written > s.started {
		unix.SyncFileRange(int(s.file.Fd()), s.started, s.written-s.started, unix.SYNC_FILE_RANGE_WRITE)
		s.started = s.written
	}
}

// Size is how many bytes were written.
func (s *Spool) Size() int64 { return s.size }

// Ref gives the hash and the size of what was written. The first time it reads all of it.
func (s *Spool) Ref() (Ref, error) {
	if s.ref == nil {
		h := sha256.New()
		if _, err := io.Copy(h, s.Reader()); err != nil {
			return Ref{}, err
		}
		s.ref = &Ref{ID: ID(h.Sum(nil)), Size: s.size}
	}
	return *s.ref, nil
}

// Bytes gives the message when it is small enough to be in memory.
func (s *Spool) Bytes() (data []byte, ok bool) { return s.memory, s.file == nil && s.at == nil }

// Reader reads the message from its start. Several readers can be in use together.
func (s *Spool) Reader() *io.SectionReader {
	if s.at != nil {
		return io.NewSectionReader(s.at, 0, s.size)
	}
	if s.file != nil {
		return io.NewSectionReader(&parts{s.file, s.written, s.memory}, 0, s.size)
	}
	return io.NewSectionReader(bytes.NewReader(s.memory), 0, s.size)
}

// parts reads a message of which the first part is in a file, and the rest in memory.
type parts struct {
	file    io.ReaderAt
	written int64
	memory  []byte
}

func (p *parts) ReadAt(b []byte, at int64) (int, error) {
	n := 0
	if at < p.written {
		end := min(int64(len(b)), p.written-at)
		m, err := p.file.ReadAt(b[:end], at)
		n += m
		if err != nil {
			return n, err
		}
		b, at = b[end:], at+end
	}
	if len(b) == 0 {
		return n, nil
	}
	if at-p.written >= int64(len(p.memory)) {
		return n, io.EOF
	}
	m := copy(b, p.memory[at-p.written:])
	if n += m; m < len(b) {
		return n, io.EOF
	}
	return n, nil
}

// File gives the file of a spool with all of the message in it, or nil when the message is in
// memory.
func (s *Spool) File() (*os.File, error) {
	if s.file == nil {
		return nil, nil
	}
	return s.file, s.Flush()
}

// FileSpool reads a message that is in a file already, with the hash and size it has. Closing
// it closes the file.
func FileSpool(f *os.File, ref Ref) *Spool {
	return &Spool{file: f, size: ref.Size, written: ref.Size, limit: ref.Size, ref: &ref}
}

// ReaderSpool reads a message that is somewhere else already, such as in a log, with the hash and
// size it has. Closing it closes c.
func ReaderSpool(r io.ReaderAt, c io.Closer, ref Ref) *Spool {
	return &Spool{at: r, closer: c, size: ref.Size, written: ref.Size, limit: ref.Size, ref: &ref}
}

// Close frees the memory or the file.
func (s *Spool) Close() error {
	if s.closer != nil {
		return s.closer.Close()
	}
	s.memory = nil
	if s.file != nil {
		return s.file.Close()
	}
	return nil
}
