// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

// Package imap is the role that shows mailboxes to mail programs, with IMAP4rev2 (RFC 9051)
// and IMAP4rev1 (RFC 3501) on ports 993 and 143. It reads from the store directly, as JMAP
// does, so a change in one shows at once in the other.
//
// Besides what is in IMAP4rev2 it knows CONDSTORE and QRESYNC (RFC 7162), to come back to a
// mailbox without reading all of it again, OBJECTID (RFC 8474) with the IDs of JMAP, PREVIEW
// (RFC 8970), QUOTA (RFC 9208), WITHIN (RFC 5032) and UTF8=ACCEPT (RFC 9755).
package imap

import (
	"context"
	"crypto/tls"
	"log/slog"
	"net"
	"net/netip"
	"runtime"
	"time"

	"github.com/gsid-nl/misiv-server/internal/auth"
	"github.com/gsid-nl/misiv-server/internal/blob"
	"github.com/gsid-nl/misiv-server/internal/changes"
	"github.com/gsid-nl/misiv-server/internal/netserver"
	"github.com/gsid-nl/misiv-server/internal/stats"
	"github.com/gsid-nl/misiv-server/internal/store"
)

const (
	// loginTimeout is how long the other side can be silent before it logs in, and
	// commandTimeout after that, which may not be less than 30 minutes.
	loginTimeout   = 2 * time.Minute
	commandTimeout = 31 * time.Minute
	// writeTimeout is for a piece of an answer that the other side does not read.
	writeTimeout = 2 * time.Minute
	// stopTimeout is how long a stopping server waits for commands that are being done.
	stopTimeout = 15 * time.Second
	// checkEvery is how often a connection looks whether its account is still there, with the
	// same password.
	checkEvery = 5 * time.Minute
	// keepAlive is after how long without a word TCP asks whether the other side is there. That
	// keeps a connection in IDLE open in routers, without waking up a telephone too often.
	keepAlive = 4 * time.Minute
)

// Options are what the role needs.
type Options struct {
	Hostname        string
	MaxMessageBytes int64
	// TLS is nil for a server that takes passwords without encryption.
	TLS     *tls.Config
	Auth    *auth.Authenticator
	Store   *store.Store
	Hub     *changes.Hub
	Spooler *blob.Spooler
	Log     *slog.Logger
	// MaxConnections and MaxConnectionsPerIP bound the connections at one time.
	MaxConnections, MaxConnectionsPerIP int
}

type server struct {
	Options
	// immediate: connections are encrypted from the start, instead of after STARTTLS.
	immediate bool
	// helpers has one for each part of a FETCH that is worked on before its turn. A server that
	// is busy already does not get more to do by them.
	helpers chan struct{}
	// pause is the least time between two looks at the mailbox in IDLE.
	loginTimeout, commandTimeout, stopTimeout, checkEvery, pause time.Duration
}

// Serve shows mailboxes until the context is done. Connections are encrypted from the start
// when immediate is true (port 993), and otherwise after STARTTLS (port 143).
func Serve(ctx context.Context, listener net.Listener, immediate bool, o Options) error {
	s := &server{
		Options: o, immediate: immediate, loginTimeout: loginTimeout, commandTimeout: commandTimeout, stopTimeout: stopTimeout,
		checkEvery: checkEvery, pause: 200 * time.Millisecond, helpers: make(chan struct{}, runtime.GOMAXPROCS(0)),
	}
	return s.serve(ctx, listener)
}

func (s *server) serve(ctx context.Context, listener net.Listener) error {
	n := &netserver.Server{
		Log: s.Log, MaxConnections: s.MaxConnections, MaxConnectionsPerIP: s.MaxConnectionsPerIP, StopTimeout: s.stopTimeout,
		Open: func(raw net.Conn, ip netip.Addr) netserver.Conn {
			if tcp, ok := raw.(*net.TCPConn); ok {
				tcp.SetKeepAliveConfig(net.KeepAliveConfig{Enable: true, Idle: keepAlive, Interval: 30 * time.Second, Count: 5})
			}
			stats.Count(stats.IMAPConnections)
			return &conn{server: s, raw: raw, conn: raw, ip: ip}
		},
	}
	if !s.immediate {
		n.Refuse = "* BYE [UNAVAILABLE] Too many connections, try again later\r\n"
	}
	return n.Serve(ctx, listener)
}
