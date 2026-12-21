// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

// Package smtpserver is the server side of SMTP (RFC 5321): the commands and the answers,
// encryption, logging in and the content of messages. The roles that take mail decide what
// to do with it: smtpin for other servers, and submission for people.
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
	"time"

	"github.com/gsid-nl/misiv-server/internal/netserver"
)

const (
	// commandTimeout is how long the other side can be silent. RFC 5321 (4.5.3.2) asks for at
	// least five minutes.
	commandTimeout = 5 * time.Minute
	// messageTimeout is for the whole content of a message, however slowly it comes in.
	messageTimeout = time.Hour
	// writeTimeout is for answers: the other side does not read them.
	writeTimeout = time.Minute
	// stopTimeout is how long a stopping server waits for messages that are coming in.
	stopTimeout = 15 * time.Second
)

// Answer is what the server says to a command. As an error it is why a command is refused.
type Answer struct {
	Code int
	// Enhanced is the code of RFC 3463, such as 5.1.1.
	Enhanced string
	Text     string
}

func (a *Answer) Error() string { return fmt.Sprintf("%d %s %s", a.Code, a.Enhanced, a.Text) }

// Reply is an answer that refuses a command. After a 421 the server closes the connection.
func Reply(code, class, subject, detail int, text string) *Answer {
	return &Answer{Code: code, Enhanced: fmt.Sprintf("%d.%d.%d", class, subject, detail), Text: text}
}

// The answers every role gives. A 4xx is one the other side tries again later, a 5xx goes
// back to the person who wrote the message, so it says what is wrong.
var (
	ErrTemporary = Reply(451, 4, 3, 0, "Temporary problem on this server, try again later")
	ErrTooLarge  = Reply(552, 5, 3, 4, "The message is too large")
	ErrLongLine  = Reply(550, 5, 6, 0, "The message has a line that is too long")
	ErrHeader    = Reply(550, 5, 6, 0, "The header of the message is malformed")
	ErrAuthor    = Reply(550, 5, 6, 0, "The message must have one From field with one valid address")
)

// Session is what a role does with one connection. Mail, Rcpt for each recipient and Data
// are one message; Reset comes after it, or when the other side gives up halfway. An error
// that is not an Answer becomes ErrTemporary.
type Session interface {
	// Mail gets the address for bounces, which is empty for a message that is one itself.
	Mail(from string, o MailOptions) error
	Rcpt(to string, o RcptOptions) error
	// Data takes the content. Without an error the message is safe; the id goes to the sender,
	// to find it again.
	Data(content *Content) (id string, err error)
	Reset()
}

// Ender is a session that hears when its connection ends.
type Ender interface {
	End()
}

// Authenticator is a session of a server for people: it takes passwords, and promises
// reports about what becomes of a message (DSN, RFC 3461). Passwords are only taken on an
// encrypted connection, unless the server has no encryption.
type Authenticator interface {
	Session
	Login(username, password string) error
}

// MailOptions are the parameters of MAIL.
type MailOptions struct {
	// Size is how large the sender says the message is, or 0.
	Size int64
	// UTF8: addresses and the header can have characters outside ASCII (RFC 6531).
	UTF8 bool
	// HeaderOnly and EnvelopeID are for a bounce (RFC 3461).
	HeaderOnly bool
	EnvelopeID string
}

// RcptOptions are the parameters of RCPT.
type RcptOptions struct {
	// Notify is what the sender wants to hear, or nil when it does not say.
	Notify *Notify
	// Original is the address the sender used first, such as rfc822;ada@example.com.
	Original string
}

// Notify is what the sender wants a report of. Nothing is also a choice.
type Notify struct{ Success, Failure, Delay bool }

// Options are what a server needs.
type Options struct {
	Hostname        string
	MaxMessageBytes int64
	MaxRecipients   int
	// TLS is nil for a server without encryption.
	TLS *tls.Config
	// Immediate: connections are encrypted from the start, instead of after STARTTLS.
	Immediate bool
	Log       *slog.Logger
	// MaxConnections and MaxConnectionsPerIP bound the connections at one time.
	MaxConnections, MaxConnectionsPerIP int
}

// Serve receives mail until the context is done. A message that is coming in by then can
// still finish. The listener is one for TCP.
func Serve(ctx context.Context, listener net.Listener, o Options, session func(*Conn) Session) error {
	s := &server{Options: o, session: session, commandTimeout: commandTimeout, messageTimeout: messageTimeout, stopTimeout: stopTimeout}
	return s.serve(ctx, listener)
}

type server struct {
	Options
	session func(*Conn) Session

	commandTimeout, messageTimeout, stopTimeout time.Duration
}

func (s *server) serve(ctx context.Context, listener net.Listener) error {
	n := &netserver.Server{
		Log: s.Log, MaxConnections: s.MaxConnections, MaxConnectionsPerIP: s.MaxConnectionsPerIP, StopTimeout: s.stopTimeout,
		Open: func(raw net.Conn, ip netip.Addr) netserver.Conn { return &Conn{server: s, raw: raw, conn: raw, ip: ip} },
	}
	if !s.Immediate {
		n.Refuse = fmt.Sprintf("421 4.7.0 %s Too many connections, try again later\r\n", s.Hostname)
	}
	return n.Serve(ctx, listener)
}

// BrokeOff tells whether an error is a connection that ended in a message.
func BrokeOff(err error) bool {
	var broken net.Error
	return errors.Is(err, io.ErrUnexpectedEOF) || errors.As(err, &broken)
}
