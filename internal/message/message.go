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

// NewNormalizer reads r with every line ending in CRLF: a bare LF becomes CRLF and a bare
// CR a space. What is stored and sent on then has one reading, so nobody can hide a second
// message in the first (SMTP smuggling).
func NewNormalizer(r io.Reader) io.Reader {
	return &normalizer{r: bufio.NewReaderSize(r, 32<<10)}
}

type normalizer struct {
	r  *bufio.Reader
	lf bool // an LF is due, after the CR that was put before it
}

func (n *normalizer) Read(p []byte) (int, error) {
	count := 0
	for count < len(p) {
		if n.lf {
			p[count] = '\n'
			count++
			n.lf = false
			continue
		}
		if n.r.Buffered() == 0 {
			// Return what there is instead of waiting for more.
			if count > 0 {
				return count, nil
			}
			if _, err := n.r.Peek(1); err != nil {
				return 0, err
			}
		}
		// Most messages have nothing to change, and most of any message has not.
		text, _ := n.r.Peek(min(n.r.Buffered(), len(p)-count))
		if normal := normalLines(text); normal > 0 {
			count += copy(p[count:], text[:normal])
			n.r.Discard(normal)
			continue
		}
		if i := bytes.IndexByte(text, '\r'); i >= 0 {
			text = text[:i]
		}
		if i := bytes.IndexByte(text, '\n'); i >= 0 {
			text = text[:i]
		}
		if len(text) > 0 {
			count += copy(p[count:], text)
			n.r.Discard(len(text))
			continue
		}
		c, _ := n.r.ReadByte()
		if c == '\n' {
			c, n.lf = '\r', true
		} else {
			next, err := n.r.Peek(1)
			if err != nil && !errors.Is(err, io.EOF) {
				return count, err
			}
			if len(next) == 1 && next[0] == '\n' {
				n.r.Discard(1)
				n.lf = true
			} else {
				c = ' '
			}
		}
		p[count] = c
		count++
	}
	return count, nil
}

// normalLines gives the length of the whole lines at the start of text, when CR and LF are
// only together in all of them, and otherwise 0.
func normalLines(text []byte) int {
	length, lines := 0, 0
	for {
		i := bytes.IndexByte(text[length:], '\n')
		if i < 0 {
			break
		}
		if i == 0 || text[length+i-1] != '\r' {
			return 0
		}
		length += i + 1
		lines++
	}
	if bytes.Count(text[:length], []byte{'\r'}) != lines {
		return 0
	}
	return length
}
