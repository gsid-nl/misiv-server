// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

package imap

import (
	"bufio"
	"bytes"
	"cmp"
	"compress/flate"
	"context"
	"errors"
	"io"
	"net"
	"sync"

	"github.com/gsid-nl/misiv-server/internal/inflate"
)

var errNotCompressed = goodbye("", "What comes in is not compressed as it should be")

// compress says yes to COMPRESS (RFC 4978). It begins after that answer.
func (c *conn) compress(_ context.Context, p *parser, _ string) (string, error) {
	p.space()
	algorithm := p.keyword()
	if err := p.end(); err != nil {
		return "", err
	}
	switch {
	case algorithm != "DEFLATE":
		return "", bad("This server compresses with DEFLATE")
	case c.isCompressed():
		return "", bad("The connection is compressed already")
	}
	return "Both sides compress from here", nil
}

func (c *conn) isCompressed() bool {
	_, yes := c.conn.(*compressed)
	return yes
}

// beginCompression puts the compression between the commands and the encryption.
func (c *conn) beginCompression() {
	// A client that did not wait for the answer sent this after the command.
	early := bytes.Clone(c.in.Unread())
	c.in.Skip(len(early))
	c.conn = &compressed{Conn: c.conn, unread: early}
}

// compressed is a connection that compresses what goes out, and takes what comes in apart.
type compressed struct {
	net.Conn
	from inflate.Reader
	// unread is what came in and is still compressed, in buffer.
	unread []byte
	buffer [2 << 10]byte
	err    error
}

func (c *compressed) Read(p []byte) (int, error) {
	for c.err == nil && len(p) > 0 {
		written, read, done, err := c.from.Inflate(p, c.unread)
		c.unread = c.unread[read:]
		switch {
		case err != nil:
			c.err = errNotCompressed
		case done:
			c.err = io.EOF
		}
		if written > 0 {
			return written, nil
		}
		if c.err != nil {
			break
		}
		n, err := c.Conn.Read(c.buffer[:])
		if c.unread = c.buffer[:n]; n == 0 && err != nil {
			// Not the end: it can be that the time is up.
			return 0, err
		}
	}
	return 0, c.err
}

// deflater compresses for one connection at a time.
type deflater struct {
	*flate.Writer
	out *bufio.Writer
}

var deflaters = sync.Pool{New: func() any {
	out := bufio.NewWriterSize(nil, 32<<10)
	w, _ := flate.NewWriter(out, flate.BestSpeed)
	return &deflater{w, out}
}}

// Write sends text so that the other side can read all of it. Every time is a new start, that
// refers to nothing from before. So a connection that waits needs no memory for this, and the size
// of an answer does not tell whether something in it was in another answer too.
func (c *compressed) Write(text []byte) (int, error) {
	d := deflaters.Get().(*deflater)
	d.out.Reset(c.Conn)
	d.Reset(d.out)
	_, err := d.Write(text)
	err = cmp.Or(err, d.Flush())
	err = cmp.Or(err, d.out.Flush())
	d.out.Reset(nil)
	deflaters.Put(d)
	if err != nil {
		return 0, err
	}
	return len(text), nil
}

func (c *compressed) CloseWrite() error {
	if half, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return half.CloseWrite()
	}
	return errors.ErrUnsupported
}
