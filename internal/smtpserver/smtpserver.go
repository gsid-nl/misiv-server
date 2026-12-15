// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

// Package smtpserver is what the roles that receive mail with SMTP share: smtpin for other
// servers, and submission for people.
package smtpserver

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"sync"
	"time"

	"github.com/emersion/go-smtp"

	"github.com/gsid-nl/misiv-server/internal/blob"
	"github.com/gsid-nl/misiv-server/internal/message"
)

const (
	// maxLine is the longest line in a message. The standard says 1000 bytes; newsletters
	// have the whole page on one line.
	maxLine = 1 << 20
	// commandTimeout is for a command, and for the whole content of a message. RFC 5321 asks
	// for at least five minutes.
	commandTimeout = 10 * time.Minute
	// stopTimeout is how long a stopping server waits for messages that are coming in.
	stopTimeout = 15 * time.Second
)

// The answers every role gives. A 4xx is one the other side tries again later, a 5xx goes
// back to the person who wrote the message, so it says what is wrong.
var (
	ErrTemporary = Reply(451, 4, 3, 0, "Temporary problem on this server, try again later")
	ErrTooLarge  = Reply(552, 5, 3, 4, "The message is too large")
	ErrLongLine  = Reply(550, 5, 6, 0, "The message has a line that is too long")
	ErrHeader    = Reply(550, 5, 6, 0, "The header of the message is malformed")
	ErrAuthor    = Reply(550, 5, 6, 0, "The message must have one From field with one valid address")
)

// Reply is an answer to a command, as an error.
func Reply(code, class, subject, detail int, text string) error {
	return &smtp.SMTPError{Code: code, EnhancedCode: smtp.EnhancedCode{class, subject, detail}, Message: text}
}

// Options are what a server needs.
type Options struct {
	Hostname        string
	MaxMessageBytes int64
	MaxRecipients   int
	// TLS is nil for a server without encryption.
	TLS *tls.Config
	// Immediate: connections are encrypted from the start, instead of after STARTTLS.
	Immediate bool
	// Login: the server takes passwords, and reports about what becomes of a message.
	Login bool
	Log   *slog.Logger
	// MaxConnections and MaxConnectionsPerIP bound the connections at one time.
	MaxConnections, MaxConnectionsPerIP int
}

// Serve receives mail until the context is done. Passwords are only taken on an encrypted
// connection, unless TLS is nil.
func Serve(ctx context.Context, listener net.Listener, o Options, session func(*smtp.Conn) (smtp.Session, error)) error {
	s := smtp.NewServer(smtp.BackendFunc(session))
	s.Domain = o.Hostname
	s.MaxRecipients = o.MaxRecipients
	s.MaxMessageBytes = o.MaxMessageBytes
	s.MaxLineLength = maxLine
	s.ReadTimeout = commandTimeout
	s.WriteTimeout = time.Minute
	s.EnableSMTPUTF8 = true
	s.EnableDSN = o.Login
	s.AllowInsecureAuth = o.TLS == nil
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
	bounded := &limited{
		Listener: listener, hostname: o.Hostname, quiet: o.Immediate, log: o.Log,
		max: o.MaxConnections, maxPerIP: o.MaxConnectionsPerIP, open: map[netip.Prefix]int{},
	}
	listener = bounded
	if o.Immediate {
		listener = tls.NewListener(bounded, o.TLS)
	}
	err := s.Serve(listener)
	if ctx.Err() == nil {
		return err
	}
	<-stopped
	return nil
}

// IP gives the address of the other side.
func IP(c *smtp.Conn) (netip.Addr, bool) {
	tcp, ok := c.Conn().RemoteAddr().(*net.TCPAddr)
	if !ok {
		return netip.Addr{}, false
	}
	return tcp.AddrPort().Addr().Unmap().WithZone(""), true
}

// ReadContent puts the content of a message in a spool, with every line ending in CRLF. The
// spool needs room for twice the size: a bare LF becomes two bytes.
func ReadContent(to *blob.Spool, r io.Reader) error {
	_, err := io.Copy(to, message.NewNormalizer(r))
	switch {
	case errors.Is(err, smtp.ErrDataTooLarge), errors.Is(err, blob.ErrTooLarge):
		return ErrTooLarge
	case errors.Is(err, smtp.ErrTooLongLine):
		return ErrLongLine
	}
	return err
}

// BrokeOff tells whether an error is a connection that ended in a message.
func BrokeOff(err error) bool {
	var broken net.Error
	return errors.Is(err, io.ErrUnexpectedEOF) || errors.As(err, &broken)
}

// errorLog writes what go-smtp logs: connections that broke off, and panics.
type errorLog struct{ log *slog.Logger }

func (l errorLog) Printf(format string, v ...any) { l.log.Warn("smtp: " + fmt.Sprintf(format, v...)) }
func (l errorLog) Println(v ...any)               { l.log.Warn("smtp: " + fmt.Sprint(v...)) }

// limited bounds the number of connections, in total and from one address (for IPv6 from
// one /64, which is one customer).
type limited struct {
	net.Listener
	hostname string
	// quiet: the other side expects TLS, so it cannot read why it is refused.
	quiet         bool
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
		if !l.quiet {
			// The answer fits in the buffer of a new connection, so this does not wait.
			c.SetWriteDeadline(time.Now().Add(time.Second))
			fmt.Fprintf(c, "421 4.7.0 %s Too many connections, try again later\r\n", l.hostname)
		}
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
