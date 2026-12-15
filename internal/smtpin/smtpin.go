// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

// Package smtpin is the role that receives mail from other servers, on port 25.
package smtpin

import (
	"context"
	"crypto/tls"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"sync"
	"time"

	"github.com/emersion/go-smtp"

	"github.com/gsid-nl/misiv-server/internal/blob"
	"github.com/gsid-nl/misiv-server/internal/mailauth"
	"github.com/gsid-nl/misiv-server/internal/store"
)

const (
	maxRecipients = 100
	// maxRefused is how many recipients one connection may get wrong before it is closed:
	// more is somebody who tries names.
	maxRefused = 20
	// maxReceived is how many servers a message may have passed; more is a loop.
	maxReceived = 100
	// maxLine is the longest line in a message. The standard says 1000 bytes; newsletters
	// have the whole page on one line.
	maxLine = 1 << 20
	// commandTimeout is for a command, and for the whole content of a message. RFC 5321 asks
	// for at least five minutes.
	commandTimeout = 10 * time.Minute
	// handleTimeout is for what comes after the content: the checks and the storing. The
	// sender waits for at least ten minutes.
	handleTimeout = 2 * time.Minute
	// stopTimeout is how long a stopping server waits for messages that are coming in.
	stopTimeout = 15 * time.Second
)

// Options are what the role needs.
type Options struct {
	Hostname        string
	MaxMessageBytes int64
	// TLS is nil for a server without STARTTLS.
	TLS     *tls.Config
	Store   *store.Store
	Spooler *blob.Spooler
	Checker *mailauth.Checker
	Log     *slog.Logger
	// MaxConnections and MaxConnectionsPerIP bound the connections at one time; 0 is the
	// default.
	MaxConnections, MaxConnectionsPerIP int
}

// Serve receives mail until the context is done.
func Serve(ctx context.Context, listener net.Listener, o Options) error {
	if o.MaxConnections == 0 {
		o.MaxConnections = 1000
	}
	if o.MaxConnectionsPerIP == 0 {
		o.MaxConnectionsPerIP = 20
	}
	s := smtp.NewServer(smtp.BackendFunc(func(c *smtp.Conn) (smtp.Session, error) { return newSession(ctx, c, &o) }))
	s.Domain = o.Hostname
	s.MaxRecipients = maxRecipients
	s.MaxMessageBytes = o.MaxMessageBytes
	s.MaxLineLength = maxLine
	s.ReadTimeout = commandTimeout
	s.WriteTimeout = time.Minute
	s.EnableSMTPUTF8 = true
	s.TLSConfig = o.TLS
	s.ErrorLog = errorLog{o.Log}

	stopped := make(chan struct{})
	go func() {
		defer close(stopped)
		<-ctx.Done()
		deadline, cancel := context.WithTimeout(context.WithoutCancel(ctx), stopTimeout)
		defer cancel()
		if s.Shutdown(deadline) != nil {
			s.Close()
		}
	}()
	err := s.Serve(&limited{
		Listener: listener, hostname: o.Hostname, log: o.Log,
		max: o.MaxConnections, maxPerIP: o.MaxConnectionsPerIP, open: map[netip.Prefix]int{},
	})
	if ctx.Err() == nil {
		return err
	}
	<-stopped
	return nil
}

// errorLog writes what go-smtp logs: connections that broke off, and panics.
type errorLog struct{ log *slog.Logger }

func (l errorLog) Printf(format string, v ...any) { l.log.Warn("smtp: " + fmt.Sprintf(format, v...)) }
func (l errorLog) Println(v ...any)               { l.log.Warn("smtp: " + fmt.Sprint(v...)) }

// limited bounds the number of connections, in total and from one address (for IPv6 from
// one /64, which is one customer).
type limited struct {
	net.Listener
	hostname      string
	log           *slog.Logger
	max, maxPerIP int

	mu    sync.Mutex
	total int
	open  map[netip.Prefix]int
}

func (l *limited) Accept() (net.Conn, error) {
	for {
		c, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		from := network(c.RemoteAddr())
		l.mu.Lock()
		ok := l.total < l.max && l.open[from] < l.maxPerIP
		if ok {
			l.total++
			l.open[from]++
		}
		l.mu.Unlock()
		if ok {
			return &counted{Conn: c, done: func() { l.closed(from) }}, nil
		}
		l.log.Warn("connection refused: too many", "ip", from.Addr().String())
		// The answer fits in the buffer of a new connection, so this does not wait.
		c.SetWriteDeadline(time.Now().Add(time.Second))
		fmt.Fprintf(c, "421 4.7.0 %s Too many connections, try again later\r\n", l.hostname)
		c.Close()
	}
}

func (l *limited) closed(from netip.Prefix) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.total--
	if l.open[from]--; l.open[from] == 0 {
		delete(l.open, from)
	}
}

type counted struct {
	net.Conn
	once sync.Once
	done func()
}

func (c *counted) Close() error {
	c.once.Do(c.done)
	return c.Conn.Close()
}

func network(a net.Addr) netip.Prefix {
	tcp, ok := a.(*net.TCPAddr)
	if !ok {
		return netip.Prefix{}
	}
	ip := tcp.AddrPort().Addr().Unmap().WithZone("")
	bits := 32
	if ip.Is6() {
		bits = 64
	}
	prefix, _ := ip.Prefix(bits)
	return prefix
}
