// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

package netserver

import (
	"bytes"
	"context"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"
)

// crashing is a protocol with a bug: a 1 from the other side is too much for it.
type crashing struct{ net.Conn }

func (c crashing) Stop() {}

func (c crashing) Serve(context.Context) {
	b := make([]byte, 1)
	c.Read(b)
	if b[0] == '1' {
		panic("a bug")
	}
	c.Write([]byte("fine"))
	c.Close()
}

func TestCrash(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var log bytes.Buffer
	s := Server{
		Log: slog.New(slog.NewTextHandler(&log, nil)), MaxConnections: 10, MaxConnectionsPerIP: 1, StopTimeout: time.Second,
		Open: func(raw net.Conn, _ netip.Addr) Conn { return crashing{raw} },
	}
	ctx, stop := context.WithCancel(t.Context())
	stopped := make(chan error, 1)
	go func() { stopped <- s.Serve(ctx, listener) }()
	for _, test := range []struct{ say, want string }{{"1", ""}, {"2", "fine"}} {
		// Only one at a time may connect, so the one that crashed has to be gone.
		got := ""
		for range 100 {
			conn, err := net.Dial("tcp", listener.Addr().String())
			if err != nil {
				t.Fatal(err)
			}
			conn.SetDeadline(time.Now().Add(5 * time.Second))
			conn.Write([]byte(test.say))
			b, _ := io.ReadAll(conn)
			conn.Close()
			if got = string(b); got == test.want {
				break
			}
			time.Sleep(10 * time.Millisecond)
		}
		if got != test.want {
			t.Errorf("%s: got %q, want %q", test.say, got, test.want)
		}
	}
	stop()
	if err := <-stopped; err != nil || !strings.Contains(log.String(), "a bug") {
		t.Errorf("%v, and the log: %s", err, log.String())
	}
}
