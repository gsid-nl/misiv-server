// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

package smtpserver

import (
	"bytes"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/gsid-nl/misiv-server/internal/message"
)

// maxLine is the longest line in a message. The standard says 1000 bytes; newsletters have
// the whole page on one line.
const maxLine = 1 << 20

// errUnfinished is for a message the other side gave up halfway, with another command.
var errUnfinished = fmt.Errorf("another command came before the last part: %w", io.ErrUnexpectedEOF)

// Content is the content of a message that is coming in. It is read once.
type Content struct {
	c    *Conn
	size int64
	// line is the length so far of the line that is coming in.
	line int
	done bool

	// With DATA the end is a line with only a dot. before has the two bytes before what is
	// in the buffer.
	before [2]byte

	// With BDAT (RFC 3030) the content comes in chunks, which can have everything. left is
	// what is still to come of this one, and last tells whether there will be another.
	chunked bool
	left    int64
	last    bool
}

// CopyTo writes the content to w, with every line ending in CRLF. That can make it twice as
// large as what came in, which is what the limit of the server is about.
func (m *Content) CopyTo(w io.Writer) error {
	n := message.NewNormalizer(w)
	if err := m.read(n); err != nil {
		return err
	}
	return n.Flush()
}

// read passes the content on as it came in.
func (m *Content) read(w io.Writer) error {
	for !m.done {
		unread := m.c.in.unread()
		var text []byte
		var used int
		if m.chunked {
			if m.left == 0 {
				if m.done = m.last; m.done {
					break
				}
				if err := m.nextChunk(); err != nil {
					return err
				}
				continue
			}
			text = unread[:min(int64(len(unread)), m.left)]
			used = len(text)
			m.left -= int64(used)
		} else {
			text, used = m.text(unread)
		}
		m.c.in.skip(used)
		if err := m.check(text); err != nil {
			return err
		}
		if _, err := w.Write(text); err != nil {
			return err
		}
		if used == len(text) && !m.done && (m.left > 0 || !m.chunked) {
			if err := m.c.more(); err != nil {
				return err
			}
		}
	}
	return nil
}

// end is what ends a message after the end of a line. Only with CRLF on both sides: servers
// that also take a bare LF let people hide a second message in the first (SMTP smuggling).
var end = []byte(".\r\n")

// text gives the text at the start of b, up to a dot that begins a line, and how much of b
// that is together with the dot. They are the same when the rest can only be judged with
// more of the content.
func (m *Content) text(b []byte) (text []byte, used int) {
	dot := m.dot(b)
	if dot < 0 {
		text, used = b, len(b)
	} else {
		text = b[:dot]
		switch rest := b[dot:]; {
		case bytes.HasPrefix(rest, end):
			m.done = true
			return text, dot + len(end)
		case bytes.HasPrefix(end, rest):
			used = dot
		default:
			// The other side put this dot before a line that began with one.
			used = dot + 1
		}
	}
	switch {
	case used >= 2:
		m.before = [2]byte(b[used-2 : used])
	case used == 1:
		m.before = [2]byte{m.before[1], b[0]}
	}
	return text, used
}

// dot gives the place of the first dot at the start of a line, or -1. There are fewer dots
// in a message than ends of lines, and none in a file in base64.
func (m *Content) dot(b []byte) int {
	for i := 0; ; i++ {
		next := bytes.IndexByte(b[i:], '.')
		if next < 0 {
			return -1
		}
		i += next
		one, two := m.before[0], m.before[1]
		if i == 1 {
			one, two = two, b[0]
		} else if i > 1 {
			one, two = b[i-2], b[i-1]
		}
		if one == '\r' && two == '\n' {
			return i
		}
	}
}

// check watches the limits.
func (m *Content) check(text []byte) error {
	if m.size += int64(len(text)); m.size > m.c.server.MaxMessageBytes {
		return ErrTooLarge
	}
	// A line within the buffer is not too long, so only the first and the last one count.
	first := bytes.IndexByte(text, '\n')
	if first < 0 {
		first = len(text)
	}
	if m.line+first > maxLine {
		return ErrLongLine
	}
	if last := bytes.LastIndexByte(text, '\n'); last >= 0 {
		m.line = len(text) - last - 1
	} else {
		m.line += len(text)
	}
	return nil
}

// nextChunk answers for a chunk and waits for the next. Another command gives up the
// message.
func (m *Content) nextChunk() error {
	m.c.reply(250, "2.0.0", "Go on")
	for {
		line, err := m.c.readLine()
		if err != nil {
			return err
		}
		verb, rest, _ := strings.Cut(line, " ")
		switch strings.ToUpper(verb) {
		case "NOOP":
			m.c.reply(250, "2.0.0", "OK")
			continue
		case "BDAT":
			if size, last, ok := parseChunk(rest); ok {
				m.left, m.last = size, last
				return nil
			}
		}
		m.c.again = &line
		return errUnfinished
	}
}

// discard reads what is left after the server refused the message: all of it, or for BDAT
// only this chunk.
func (m *Content) discard() error {
	m.last = true
	for !m.done {
		unread := m.c.in.unread()
		used := int(min(int64(len(unread)), m.left))
		text := unread[:used]
		if m.chunked {
			m.left -= int64(used)
			m.done = m.left == 0
		} else {
			text, used = m.text(unread)
		}
		m.c.in.skip(used)
		if used == len(text) && !m.done {
			if err := m.c.more(); err != nil {
				return err
			}
		}
	}
	return nil
}

// parseChunk reads what comes after BDAT: a size, and LAST for the last one.
func parseChunk(s string) (size int64, last, ok bool) {
	fields := strings.Fields(s)
	if len(fields) == 0 || len(fields) > 2 {
		return 0, false, false
	}
	last = len(fields) == 2
	if last && !strings.EqualFold(fields[1], "LAST") {
		return 0, false, false
	}
	size, ok = number(fields[0])
	return size, last, ok
}

// ready tells whether the content of a message can come.
func (c *Conn) ready() *Answer {
	switch {
	case !c.mail:
		return errNoMail
	case c.recipients == 0:
		return errNoRcpt
	}
	return nil
}

func (c *Conn) data() error {
	if refused := c.ready(); refused != nil {
		return refused
	}
	c.out = append(c.out, "354 Send the message, and end it with a line that has only a dot\r\n"...)
	return c.receive(&Content{c: c, before: [2]byte{'\r', '\n'}})
}

func (c *Conn) chunk(rest string) error {
	size, last, ok := parseChunk(rest)
	if !ok {
		// Where the chunk ends is not known, so it would be read as commands.
		c.hangUp = true
		return errSyntax
	}
	m := &Content{c: c, chunked: true, left: size, last: last}
	if refused := c.ready(); refused != nil {
		c.until = time.Now().Add(c.server.messageTimeout)
		defer func() { c.until = time.Time{} }()
		if err := m.discard(); err != nil {
			return err
		}
		// After a chunk that was refused the rest can still follow, so this is no mistake.
		c.refuse(refused)
		return nil
	}
	return c.receive(m)
}

// receive has the session take the content, and answers for the whole message.
func (c *Conn) receive(m *Content) error {
	c.until = time.Now().Add(c.server.messageTimeout)
	c.in.grow()
	id, err := c.session.Data(m)
	if c.again == nil {
		if discarded := m.discard(); discarded != nil {
			return discarded
		}
	}
	c.until = time.Time{}
	c.in.shrink()
	c.reset()
	switch {
	case c.again != nil:
	case err != nil:
		return c.failed("DATA", err)
	default:
		c.reply(250, "2.0.0", "Received as "+id)
	}
	return nil
}
