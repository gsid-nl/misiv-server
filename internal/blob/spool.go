// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

package blob

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"io"
	"os"
	"time"

	"golang.org/x/sys/unix"

	"github.com/gsid-nl/misiv-server/internal/group"
)

// spoolMemory is how much of a message stays in memory; a larger one goes to a file.
const spoolMemory = 256 << 10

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
	memory  []byte
	file    *os.File
	// started is how much of the file is on its way to the disk.
	started int64
	ref     *Ref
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
	h := sha256.New()
	hashed := make(chan error, 1)
	go func() { hashed <- group.Try(func() error { return fill(h) }) }()
	if err := errors.Join(fill(s), <-hashed); err != nil {
		return err
	}
	s.ref = &Ref{ID: ID(h.Sum(nil)), Size: s.size}
	return nil
}

// Write adds bytes, or returns ErrTooLarge and adds nothing.
func (s *Spool) Write(p []byte) (int, error) {
	s.ref = nil
	if s.size+int64(len(p)) > s.limit {
		return 0, ErrTooLarge
	}
	if s.file == nil && s.size+int64(len(p)) > spoolMemory {
		f, err := unnamed(s.dir)
		if err != nil {
			return 0, err
		}
		if _, err := f.Write(s.memory); err != nil {
			f.Close()
			return 0, err
		}
		s.file, s.memory = f, nil
	}
	if s.file != nil {
		if n, err := s.file.Write(p); err != nil {
			return n, err
		}
	} else {
		s.memory = append(s.memory, p...)
	}
	s.size += int64(len(p))
	if s.file != nil && !s.passing && s.size-s.started >= spoolMemory {
		// Nearly every message is kept, so the disk can begin while the rest comes in. Whoever
		// syncs the file waits for it, and hears of errors.
		unix.SyncFileRange(int(s.file.Fd()), s.started, s.size-s.started, unix.SYNC_FILE_RANGE_WRITE)
		s.started = s.size
	}
	return len(p), nil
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
func (s *Spool) Bytes() (data []byte, ok bool) { return s.memory, s.file == nil }

// Reader reads the message from its start. Several readers can be in use together.
func (s *Spool) Reader() *io.SectionReader {
	if s.file != nil {
		return io.NewSectionReader(s.file, 0, s.size)
	}
	return io.NewSectionReader(bytes.NewReader(s.memory), 0, s.size)
}

// Close frees the memory or the file.
func (s *Spool) Close() error {
	s.memory = nil
	if s.file != nil {
		return s.file.Close()
	}
	return nil
}
