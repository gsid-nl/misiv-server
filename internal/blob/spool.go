// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

package blob

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"hash"
	"io"
	"os"
	"path/filepath"
	"time"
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
	return &Spool{dir: s.dir, limit: limit, hash: sha256.New()}
}

// Spool is one message: written once from start to end, then read as often as needed.
// Close it when done.
type Spool struct {
	dir    string
	limit  int64
	hash   hash.Hash
	size   int64
	memory []byte
	file   *os.File
}

// Write adds bytes, or returns ErrTooLarge and adds nothing.
func (s *Spool) Write(p []byte) (int, error) {
	if s.size+int64(len(p)) > s.limit {
		return 0, ErrTooLarge
	}
	if s.file == nil && s.size+int64(len(p)) > spoolMemory {
		f, err := os.CreateTemp(s.dir, "message-")
		if err != nil {
			return 0, err
		}
		// Without a name it is gone when it is closed, also when the server is killed.
		if err := os.Remove(filepath.Clean(f.Name())); err != nil {
			f.Close()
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
	s.hash.Write(p)
	s.size += int64(len(p))
	return len(p), nil
}

// Ref is the hash and the size of what was written.
func (s *Spool) Ref() Ref {
	return Ref{ID: ID(s.hash.Sum(nil)), Size: s.size}
}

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
