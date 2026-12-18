// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

// Package testclamd is a ClamAV for tests.
package testclamd

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"io"
	"net"
	"path/filepath"
	"testing"
)

// New starts a clamd that finds a virus in what has the word EICAR, and fails on what has BROKEN.
// It gives its socket.
func New(t testing.TB) string {
	t.Helper()
	socket := filepath.Join(t.TempDir(), "clamd.ctl")
	l, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	go func() {
		for {
			conn, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				r := bufio.NewReader(conn)
				if command, err := r.ReadString(0); err != nil || command != "zINSTREAM\x00" {
					io.WriteString(conn, "UNKNOWN COMMAND\x00")
					return
				}
				var got bytes.Buffer
				for {
					var n uint32
					if err := binary.Read(r, binary.BigEndian, &n); err != nil {
						return
					}
					if n == 0 {
						break
					}
					if _, err := io.CopyN(&got, r, int64(n)); err != nil {
						return
					}
				}
				switch {
				case bytes.Contains(got.Bytes(), []byte("BROKEN")):
					io.WriteString(conn, "stream: Can't allocate memory ERROR\x00")
				case bytes.Contains(got.Bytes(), []byte("EICAR")):
					io.WriteString(conn, "stream: Eicar-Signature FOUND\x00")
				default:
					io.WriteString(conn, "stream: OK\x00")
				}
			}()
		}
	}()
	return socket
}
