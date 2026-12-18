// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

// Package clamd asks ClamAV whether a message has a virus. clamd is a process of its own, which
// takes over a gigabyte of memory, so it is not needed: the server finds most malware itself.
package clamd

import (
	"bufio"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"time"
)

// MaxSize is how large a message can be to be looked at: clamd refuses a larger one, unless its
// StreamMaxLength is set higher.
const MaxSize = 25 << 20

// timeout is how long a scan takes at most.
const timeout = 30 * time.Second

// chunk is how much is sent at a time.
const chunk = 64 << 10

// Client is safe for use by many connections at once: each scan has a connection of its own.
type Client struct {
	network, addr string
}

// New makes a client for clamd at a Unix socket, such as /run/clamav/clamd.ctl, or at a host and
// port, such as 127.0.0.1:3310.
func New(addr string) (*Client, error) {
	switch {
	case strings.HasPrefix(addr, "/"):
		return &Client{"unix", addr}, nil
	case strings.Contains(addr, ":"):
		if _, _, err := net.SplitHostPort(addr); err != nil {
			return nil, err
		}
		return &Client{"tcp", addr}, nil
	}
	return nil, fmt.Errorf("%q is no socket (a path) and no host:port", addr)
}

// Scan gives the name of the virus in what r has, or nothing.
func (c *Client) Scan(ctx context.Context, r io.Reader) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	var d net.Dialer
	conn, err := d.DialContext(ctx, c.network, c.addr)
	if err != nil {
		return "", err
	}
	defer conn.Close()
	deadline, _ := ctx.Deadline()
	conn.SetDeadline(deadline)
	stop := context.AfterFunc(ctx, func() { conn.SetDeadline(time.Now()) })
	defer stop()
	if _, err := io.WriteString(conn, "zINSTREAM\x00"); err != nil {
		return "", err
	}
	w := bufio.NewWriterSize(conn, chunk+4)
	buf := make([]byte, chunk)
	for {
		n, err := io.ReadFull(r, buf)
		if n > 0 {
			binary.Write(w, binary.BigEndian, uint32(n))
			w.Write(buf[:n])
		}
		if err == io.EOF || err == io.ErrUnexpectedEOF {
			break
		}
		if err != nil {
			return "", err
		}
	}
	binary.Write(w, binary.BigEndian, uint32(0))
	if err := w.Flush(); err != nil {
		return "", err
	}
	reply, err := bufio.NewReader(io.LimitReader(conn, 4096)).ReadString(0)
	if err != nil {
		return "", fmt.Errorf("the answer of clamd: %w", err)
	}
	return answer(strings.TrimSuffix(reply, "\x00"))
}

// answer reads what clamd says, such as "stream: OK" or "stream: Eicar-Signature FOUND".
func answer(reply string) (string, error) {
	text := strings.TrimPrefix(reply, "stream: ")
	switch {
	case text == "OK":
		return "", nil
	case strings.HasSuffix(text, " FOUND"):
		return strings.TrimSuffix(text, " FOUND"), nil
	}
	return "", errors.New("clamd says: " + reply)
}
