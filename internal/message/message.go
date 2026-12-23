// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

// Package message reads the header of a message without changing a byte of it, which
// signatures need, and refuses what two programs could read in two ways.
package message

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"net/mail"
	"regexp"
	"strings"
)

// maxHeader is the most bytes a header may have. Postfix stops at 100 KB.
const maxHeader = 512 << 10

// ErrHeader: the header cannot be read for certain.
var ErrHeader = errors.New("malformed header")

// Field is one field of a header.
type Field struct {
	Name string
	// Raw is the whole field: the name, the line breaks in it and the last CRLF.
	Raw []byte
}

// Value is what comes after the colon, on one line.
func (f Field) Value() string {
	_, value, _ := bytes.Cut(f.Raw, []byte(":"))
	return strings.TrimSpace(strings.ReplaceAll(string(value), "\r\n", ""))
}

// Header is the fields of a message, from top to bottom.
type Header []Field

// ReadHeader reads the header of a message with CRLF line ends, and the empty line below
// it. size is how many bytes that is, so where the body starts.
func ReadHeader(r io.Reader) (h Header, size int64, err error) {
	buffered := bufio.NewReader(io.LimitReader(r, maxHeader+1))
	for {
		line, err := buffered.ReadBytes('\n')
		size += int64(len(line))
		if size > maxHeader {
			return nil, 0, fmt.Errorf("%w: larger than %d KB", ErrHeader, maxHeader>>10)
		}
		if err != nil && !errors.Is(err, io.EOF) {
			return nil, 0, err
		}
		atEnd := err != nil
		if len(line) == 0 || string(line) == "\r\n" {
			return h, size, nil
		}
		if atEnd {
			return nil, 0, fmt.Errorf("%w: the last line has no end", ErrHeader)
		}
		if line[0] == ' ' || line[0] == '\t' {
			if len(h) == 0 {
				return nil, 0, fmt.Errorf("%w: it starts with a space", ErrHeader)
			}
			last := &h[len(h)-1]
			last.Raw = append(last.Raw, line...)
			continue
		}
		name, _, found := bytes.Cut(line, []byte(":"))
		name = bytes.TrimRight(name, " \t")
		if !found || len(name) == 0 || bytes.ContainsFunc(name, func(r rune) bool { return r <= ' ' || r > '~' }) {
			return nil, 0, fmt.Errorf("%w: a line that is not a field", ErrHeader)
		}
		h = append(h, Field{Name: string(name), Raw: line})
	}
}

// All gives the fields with a name, from top to bottom.
func (h Header) All(name string) []Field {
	var list []Field
	for _, f := range h {
		if strings.EqualFold(f.Name, name) {
			list = append(list, f)
		}
	}
	return list
}

// ErrAuthor: the message does not say who wrote it in a way every program reads the same.
var ErrAuthor = errors.New("the message must have one From field with one valid address")

var bracketed = regexp.MustCompile(`<([^<>\s"]+@[^<>\s"@]+)>`)

// Author gives the address in From. DMARC protects that address, so a message with two of
// them, or none, is refused: each program would show another one.
func (h Header) Author() (string, error) {
	fields := h.All("From")
	if len(fields) != 1 {
		return "", ErrAuthor
	}
	value := fields[0].Value()
	if list, err := mail.ParseAddressList(value); err == nil {
		if len(list) != 1 {
			return "", ErrAuthor
		}
		return list[0].Address, nil
	}
	// A name that should have been quoted, such as: Smith, John <john@example.com>.
	if found := bracketed.FindAllStringSubmatch(value, -1); len(found) == 1 && strings.Count(value, "<") == 1 {
		return found[0][1], nil
	}
	return "", ErrAuthor
}

// Normalizer passes a message on with every line ending in CRLF: a bare LF becomes CRLF and
// a bare CR a space. What is stored and sent on then has one reading, so nobody can hide a
// second message in the first (SMTP smuggling).
type Normalizer struct {
	w   io.Writer
	out []byte
	// cr: the last byte was a CR, and what comes after it decides what it becomes.
	cr bool
	// Changed tells whether something was not right, once Flush is done.
	Changed bool
}

// normalizerBuffer is how much is written at once, at least.
const normalizerBuffer = 16 << 10

// NewNormalizer makes a normalizer that writes to w. Call Flush after the last byte.
func NewNormalizer(w io.Writer) *Normalizer { return &Normalizer{w: w} }

// Normalize copies a whole message.
func Normalize(w io.Writer, r io.Reader) error {
	n := NewNormalizer(w)
	if _, err := io.Copy(n, r); err != nil {
		return err
	}
	return n.Flush()
}

// Write takes the next part of the message. A line can go on in the part after it.
func (n *Normalizer) Write(p []byte) (int, error) {
	text := p
	if n.cr && len(text) > 0 {
		n.cr = false
		if text[0] == '\n' {
			n.out, text = append(n.out, "\r\n"...), text[1:]
		} else {
			n.out, n.Changed = append(n.out, ' '), true
		}
	}
	// Most messages have nothing to change, so what is right goes on in one piece:
	// text[start:at].
	start := 0
	for at := 0; at < len(text); {
		from, line := at, text[at:]
		end := bytes.IndexByte(line, '\n')
		if end >= 0 {
			line = line[:end]
		}
		cr := bytes.IndexByte(line, '\r')
		at += len(line)
		if end >= 0 {
			at++
			if cr >= 0 && cr == len(line)-1 {
				continue
			}
		} else if cr < 0 {
			break
		}
		if err := n.put(text[start:from]); err != nil {
			return 0, err
		}
		n.repair(line, end >= 0)
		start = at
	}
	if err := n.put(text[start:]); err != nil {
		return 0, err
	}
	return len(p), nil
}

// repair adds a line that is not as it should be. It comes without its LF, if it has one.
func (n *Normalizer) repair(line []byte, ended bool) {
	if i := len(line) - 1; i >= 0 && line[i] == '\r' {
		line = line[:i]
		n.cr = !ended
	} else if ended {
		n.Changed = true
	}
	from := len(n.out)
	n.out = append(n.out, line...)
	for i, c := range n.out[from:] {
		if c == '\r' {
			n.out[from+i], n.Changed = ' ', true
		}
	}
	if ended {
		n.out = append(n.out, "\r\n"...)
	}
}

// put passes text on: at once when there is much of it, and otherwise together with more.
func (n *Normalizer) put(text []byte) error {
	if len(n.out) == 0 && len(text) >= normalizerBuffer {
		_, err := n.w.Write(text)
		return err
	}
	n.out = append(n.out, text...)
	if len(n.out) < normalizerBuffer {
		return nil
	}
	return n.write()
}

func (n *Normalizer) write() error {
	_, err := n.w.Write(n.out)
	n.out = n.out[:0]
	return err
}

// Flush passes on what is left, at the end of the message.
func (n *Normalizer) Flush() error {
	if n.cr {
		n.cr = false
		n.out, n.Changed = append(n.out, ' '), true
	}
	if len(n.out) == 0 {
		return nil
	}
	return n.write()
}

// CRLF gives a message whose lines end in LF, or in CRLF already, with CRLF line ends.
func CRLF(content []byte) []byte {
	return bytes.ReplaceAll(bytes.ReplaceAll(content, []byte("\r\n"), []byte("\n")), []byte("\n"), []byte("\r\n"))
}
