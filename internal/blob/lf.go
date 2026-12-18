// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

package blob

import (
	"errors"
	"io"
	"os"
	"sort"
)

// lfStep is how far apart the marks of an lfFile are, in bytes of the file.
const lfStep = 64 << 10

// lfFile reads a file whose lines end in LF as if they ended in CRLF, as Dovecot keeps messages
// in a maildir and IMAP gives them: a LF without a CR before it gets one. Its size and the
// places of its bytes are those with the CRs.
type lfFile struct {
	f    *os.File
	size int64
	// marks are where every lfStep bytes of the file are with the CRs.
	marks []lfMark
	at    int64
}

type lfMark struct {
	file, crlf int64
	// cr: the byte before it is a CR.
	cr bool
}

// OpenLF reads a file that can have lines that end in LF alone. It reads the whole file once,
// for its size with the CRs. A file without such a line is given as it is.
func OpenLF(f *os.File) (File, error) {
	size, marks, err := scanLF(f)
	if err != nil {
		f.Close()
		return nil, err
	}
	if info, err := f.Stat(); err != nil || info.Size() == size {
		return f, err
	}
	return &lfFile{f: f, size: size, marks: marks}, nil
}

// SizeLF gives the size that a file has with a CR before every LF that does not have one.
func SizeLF(f *os.File) (int64, error) {
	size, _, err := scanLF(f)
	return size, err
}

func scanLF(f *os.File) (int64, []lfMark, error) {
	buf := make([]byte, lfStep)
	var (
		marks     []lfMark
		pos, crlf int64
		cr        bool
	)
	for {
		marks = append(marks, lfMark{pos, crlf, cr})
		n, err := io.ReadFull(io.NewSectionReader(f, pos, lfStep), buf)
		for _, b := range buf[:n] {
			if b == '\n' && !cr {
				crlf++
			}
			cr = b == '\r'
		}
		pos += int64(n)
		crlf += int64(n)
		if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
			return crlf, marks, nil
		}
		if err != nil {
			return 0, nil, err
		}
	}
}

func (l *lfFile) ReadAt(p []byte, off int64) (int, error) {
	if off < 0 {
		return 0, errors.New("blob: a negative offset")
	}
	if off >= l.size {
		return 0, io.EOF
	}
	if len(p) == 0 {
		return 0, nil
	}
	i := sort.Search(len(l.marks), func(i int) bool { return l.marks[i].crlf > off }) - 1
	pos, crlf, cr := l.marks[i].file, l.marks[i].crlf, l.marks[i].cr
	buf := make([]byte, min(lfStep, max(len(p), 4<<10)))
	n := 0
	put := func(b byte) bool {
		if crlf >= off {
			p[n] = b
			n++
		}
		crlf++
		return n == len(p)
	}
	for {
		k, err := l.f.ReadAt(buf, pos)
		for _, b := range buf[:k] {
			if b == '\n' && !cr && put('\r') || put(b) {
				return n, nil
			}
			cr = b == '\r'
		}
		pos += int64(k)
		if errors.Is(err, io.EOF) {
			return n, io.EOF
		}
		if err != nil {
			return n, err
		}
	}
}

func (l *lfFile) Read(p []byte) (int, error) {
	n, err := l.ReadAt(p, l.at)
	l.at += int64(n)
	if n > 0 && errors.Is(err, io.EOF) {
		err = nil
	}
	return n, err
}

func (l *lfFile) Seek(offset int64, whence int) (int64, error) {
	switch whence {
	case io.SeekCurrent:
		offset += l.at
	case io.SeekEnd:
		offset += l.size
	}
	if offset < 0 {
		return 0, errors.New("blob: a negative offset")
	}
	l.at = offset
	return offset, nil
}

func (l *lfFile) Close() error { return l.f.Close() }
