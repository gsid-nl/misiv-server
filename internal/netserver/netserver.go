// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

// Package netserver accepts the connections of a protocol: not too many, also from one
// network, and with a moment to finish when the server stops.
package netserver

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"net/netip"
	"sync"
	"syscall"
	"time"

	"github.com/gsid-nl/misiv-server/internal/group"
)

// Conn is what a protocol does with one connection.
type Conn interface {
	// Serve runs the connection until it ends, and closes it.
	Serve(ctx context.Context)
	// Stop asks the connection to end as soon as it is not in the middle of something. It
	// does not wait for that.
	Stop()
}

// Server accepts connections.
type Server struct {
	Log *slog.Logger
	// MaxConnections and MaxConnectionsPerIP bound the connections at one time.
	MaxConnections, MaxConnectionsPerIP int
	// StopTimeout is how long a stopping server waits for connections that are busy.
	StopTimeout time.Duration
	// Open makes the connection of the protocol, without waiting for the other side.
	Open func(raw net.Conn, ip netip.Addr) Conn
	// Refuse is the last thing a connection hears when there are too many, or empty.
	Refuse string

	running sync.WaitGroup
	mu      sync.Mutex
	open    map[Conn]net.Conn
	perIP   map[netip.Prefix]int
}

// Serve accepts connections until the context is done. The listener is one for TCP.
func (s *Server) Serve(ctx context.Context, listener net.Listener) error {
	s.open, s.perIP = map[Conn]net.Conn{}, map[netip.Prefix]int{}
	defer context.AfterFunc(ctx, func() { listener.Close() })()
	err := s.accept(ctx, listener)
	listener.Close()
	s.stop()
	if ctx.Err() != nil {
		return nil
	}
	return err
}

func (s *Server) accept(ctx context.Context, listener net.Listener) error {
	for {
		raw, err := listener.Accept()
		var errno syscall.Errno
		switch {
		case err == nil:
		case ctx.Err() == nil && errors.As(err, &errno) && errno.Temporary():
			// Too many open files, for example. That passes when connections close.
			s.Log.Error("accepting a connection failed", "error", err)
			select {
			case <-ctx.Done():
			case <-time.After(100 * time.Millisecond):
			}
			continue
		default:
			return err
		}
		ip := address(raw)
		c := s.Open(raw, ip)
		if !s.add(c, raw, ip) {
			s.Log.Warn("connection refused: too many", "ip", ip.String())
			if s.Refuse != "" {
				// The answer fits in the buffer of a new connection, so this does not wait.
				raw.SetWriteDeadline(time.Now().Add(time.Second))
				raw.Write([]byte(s.Refuse))
			}
			raw.Close()
			continue
		}
		s.running.Go(func() {
			defer s.remove(c, ip)
			// The protocols catch most themselves, to say goodbye.
			if err := group.Try(func() error { c.Serve(ctx); return nil }); err != nil {
				s.Log.Error("handling a connection failed", "ip", ip.String(), "error", err)
				raw.Close()
			}
		})
	}
}

// add counts a connection, or tells that there are too many: in total, or from one network.
func (s *Server) add(c Conn, raw net.Conn, ip netip.Addr) bool {
	from := Network(ip)
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.open) >= s.MaxConnections || s.perIP[from] >= s.MaxConnectionsPerIP {
		return false
	}
	s.open[c] = raw
	s.perIP[from]++
	return true
}

func (s *Server) remove(c Conn, ip netip.Addr) {
	from := Network(ip)
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.open, c)
	if s.perIP[from]--; s.perIP[from] == 0 {
		delete(s.perIP, from)
	}
}

// stop ends all connections. The ones that are busy get some time to finish.
func (s *Server) stop() {
	each := func(do func(Conn, net.Conn)) {
		s.mu.Lock()
		defer s.mu.Unlock()
		for c, raw := range s.open {
			do(c, raw)
		}
	}
	each(func(c Conn, _ net.Conn) { c.Stop() })
	done := make(chan struct{})
	go func() { s.running.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(s.StopTimeout):
		each(func(_ Conn, raw net.Conn) { raw.Close() })
	}
}

// address gives the address of the other side.
func address(c net.Conn) netip.Addr {
	tcp, ok := c.RemoteAddr().(*net.TCPAddr)
	if !ok {
		return netip.Addr{}
	}
	return tcp.AddrPort().Addr().Unmap().WithZone("")
}

// Network is what counts as one address: for IPv6 a /64, which is one customer.
func Network(ip netip.Addr) netip.Prefix {
	bits := 32
	if ip.Is6() {
		bits = 64
	}
	prefix, _ := ip.Prefix(bits)
	return prefix
}
