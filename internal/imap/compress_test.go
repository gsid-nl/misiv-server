// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

package imap

import (
	"bufio"
	"bytes"
	"compress/flate"
	"fmt"
	"io"
	"net"
	"strings"
	"testing"
	"time"
)

// flated is a connection with Go's own compression on it. It counts the bytes that come in.
type flated struct {
	net.Conn
	r    io.Reader
	w    *flate.Writer
	read int
}

func (c *flated) Read(p []byte) (int, error) { return c.r.Read(p) }

func (c *flated) Write(p []byte) (int, error) {
	if _, err := c.w.Write(p); err != nil {
		return 0, err
	}
	return len(p), c.w.Flush()
}

type counted struct{ c *flated }

func (r counted) Read(p []byte) (int, error) {
	n, err := r.c.Conn.Read(p)
	r.c.read += n
	return n, err
}

// compress turns the compression on.
func (c *client) compress() *flated {
	c.t.Helper()
	c.ok("COMPRESS deflate")
	if c.r.Buffered() > 0 {
		c.t.Fatal("something came after the answer to COMPRESS")
	}
	f := &flated{Conn: c.conn}
	f.r = flate.NewReader(bufio.NewReader(counted{f}))
	f.w, _ = flate.NewWriter(c.conn, 6)
	c.conn, c.r = f, bufio.NewReader(f)
	return f
}

func TestCompress(t *testing.T) {
	f := newFixture(t, nil)
	long := "Subject: long\n\n" + strings.Repeat("The same line all the time.\n", 20_000)
	random := "Subject: random\n\n" + strings.Repeat("x", 100) + words(300_000)
	for range 20 {
		f.deliver(long)
	}
	f.deliver(random)
	c, plain := f.dial(), f.logIn()
	if line := c.do("COMPRESS DEFLATE"); !strings.HasPrefix(line[0], "BAD") {
		t.Errorf("before the login: %q", line)
	}
	if line := c.ok("LOGIN ada@example.com secret"); len(line) > 0 {
		t.Errorf("got %q", line)
	}
	if line := c.ok("CAPABILITY"); !strings.Contains(line[0]+" ", " COMPRESS=DEFLATE ") {
		t.Errorf("got %q", line)
	}
	c.expect("COMPRESS", "BAD")
	c.expect("COMPRESS LZMA", "BAD")
	c.expect("COMPRESS DEFLATE now", "BAD")
	conn := c.compress()
	c.expect("COMPRESS DEFLATE", "BAD")
	if line := c.ok("CAPABILITY"); strings.Contains(line[0], "COMPRESS") {
		t.Errorf("got %q", line)
	}
	c.open("INBOX")
	plain.open("INBOX")
	for _, command := range []string{"FETCH 1:* (UID FLAGS ENVELOPE)", "FETCH 1:* (BODY.PEEK[])", "SEARCH ALL", "FETCH 21 (RFC822.SIZE BODY.PEEK[TEXT]<100.200000>)"} {
		before := conn.read
		got, want := strings.Join(c.ok(command), "\n"), strings.Join(plain.ok(command), "\n")
		if got != want {
			t.Errorf("%s: %d bytes, not %d", command, len(got), len(want))
		}
		if used := conn.read - before; strings.HasPrefix(command, "FETCH 1:*") && used > len(want)/2 {
			t.Errorf("%s: %d bytes for %d", command, used, len(want))
		}
	}

	// What comes in, also as more than one read of the server.
	text := strings.ReplaceAll(random, "\n", "\r\n")
	c.ok(fmt.Sprintf("APPEND Archive {%d+}\r\n%s", len(text), text))
	plain.open("Archive")
	if got := plain.ok("FETCH 1 (BODY.PEEK[])"); !strings.HasSuffix(got[0], text+")") {
		t.Error("the message is not what went in")
	}

	// A change ends the waiting of IDLE, and the connection goes on after that.
	for i := range 3 {
		c.send("a IDLE\r\n")
		c.read("+ ")
		f.deliver("Subject: new\n\n")
		c.read(fmt.Sprintf("* %d EXISTS", 22+i))
		c.send("DONE\r\n")
		c.read("a OK")
	}
	// The end of the compression is the end of the connection.
	c.send("b NOOP\r\n")
	c.read("b OK")
	conn.w.Close()
	if text, err := io.ReadAll(conn.Conn); err != nil || len(text) > 0 {
		t.Errorf("at the end: %q, %v", text, err)
	}
}

// What is not compressed ends the connection, and so does one that the server forgets.
func TestNotCompressed(t *testing.T) {
	f := newFixture(t, func(s *server) { s.commandTimeout = 500 * time.Millisecond })
	c := f.logIn()
	conn := c.compress()
	io.WriteString(conn.Conn, "a NOOP\r\n")
	c.read("* BYE What comes in is not compressed as it should be")

	c = f.logIn()
	c.compress()
	c.read("* BYE [UNAVAILABLE] Nothing came in for too long")

	// Commands that came too early are read as compressed.
	c = f.logIn()
	var early bytes.Buffer
	w, _ := flate.NewWriter(&early, 6)
	io.WriteString(w, "b NOOP\r\n")
	w.Flush()
	c.send("a COMPRESS DEFLATE\r\n" + early.String())
	c.read("a OK")
	c.r = bufio.NewReader(flate.NewReader(c.r))
	c.read("b OK")
}

// words is text that looks like nothing that came before, but that has only some characters.
func words(n int) string {
	b := make([]byte, n)
	state := uint32(1)
	for i := range b {
		state = state*1664525 + 1013904223
		if b[i] = "abcdefghijklmnop"[state>>28]; i%70 == 69 {
			b[i] = '\n'
		}
	}
	return string(b)
}
