// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

// Package submission is the role that takes mail from the mail programs of people, who log
// in with SMTP on port 465 or 587.
package submission

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"time"

	"github.com/gsid-nl/misiv-server/internal/auth"
	"github.com/gsid-nl/misiv-server/internal/blob"
	"github.com/gsid-nl/misiv-server/internal/clients"
	"github.com/gsid-nl/misiv-server/internal/message"
	"github.com/gsid-nl/misiv-server/internal/outbox"
	"github.com/gsid-nl/misiv-server/internal/smtpserver"
	"github.com/gsid-nl/misiv-server/internal/stats"
	"github.com/gsid-nl/misiv-server/internal/store"
)

const (
	maxRecipients = 1000
	// maxFailures is how many passwords one connection may get wrong before it is closed.
	maxFailures = 5
	// handleTimeout is for what comes after the content. A mail program waits for minutes.
	handleTimeout = 2 * time.Minute
	// checkEvery is how often a connection that sends more than one message looks whether its
	// account is still there, with the same password.
	checkEvery = time.Minute
)

// The answers to a mail program, besides those of smtpserver. It shows them to the person
// who writes.
var (
	errEncrypt   = smtpserver.Reply(530, 5, 7, 0, "Encrypt the connection first, with STARTTLS")
	errLogin     = smtpserver.Reply(530, 5, 7, 0, "Log in first")
	errWrong     = smtpserver.Reply(535, 5, 7, 8, "Wrong address or password")
	errBlocked   = smtpserver.Reply(454, 4, 7, 0, "Too many failed logins from your network, try again later")
	errUnchecked = smtpserver.Reply(454, 4, 7, 0, "Temporary problem on this server, try again later")
	errNoSending = smtpserver.Reply(550, 5, 7, 1, "This account cannot send mail now")
	errSender    = smtpserver.Reply(550, 5, 7, 1, "The sender is not an address of your account")
	errFrom      = smtpserver.Reply(550, 5, 7, 1, "The address in From is not an address of your account")
	errTooMany   = smtpserver.Reply(450, 4, 7, 1, "You sent to too many recipients in the last hour, try again later")
	errAddress   = smtpserver.Reply(553, 5, 1, 3, "This is not a valid address")
	errNoUser    = smtpserver.Reply(550, 5, 1, 1, "This address does not exist")
)

// Options are what the role needs.
type Options struct {
	Hostname        string
	MaxMessageBytes int64
	// TLS is nil for a server that takes passwords without encryption.
	TLS     *tls.Config
	Auth    *auth.Authenticator
	Outbox  *outbox.Outbox
	Spooler *blob.Spooler
	Log     *slog.Logger
	// MaxConnections and MaxConnectionsPerIP bound the connections at one time.
	MaxConnections, MaxConnectionsPerIP int
	// checkEvery is another one for a test.
	checkEvery time.Duration
}

// Serve takes mail until the context is done. Connections are encrypted from the start when
// immediate is true (port 465), and otherwise after STARTTLS (port 587).
func Serve(ctx context.Context, listener net.Listener, immediate bool, o Options) error {
	if o.checkEvery == 0 {
		o.checkEvery = checkEvery
	}
	return smtpserver.Serve(ctx, listener, smtpserver.Options{
		Hostname: o.Hostname, MaxMessageBytes: o.MaxMessageBytes, MaxRecipients: maxRecipients, TLS: o.TLS, Immediate: immediate, Log: o.Log,
		MaxConnections: o.MaxConnections, MaxConnectionsPerIP: o.MaxConnectionsPerIP,
	}, func(c *smtpserver.Conn) smtpserver.Session {
		return &session{Options: &o, ctx: context.WithoutCancel(ctx), conn: c, log: o.Log.With("ip", c.IP().String())}
	})
}

// session is one connection.
type session struct {
	*Options
	ctx  context.Context
	conn *smtpserver.Conn
	log  *slog.Logger

	user auth.User
	// checked is when user was seen to be right.
	checked  time.Time
	failures int

	// message is the one that is coming in.
	message outbox.Message
	// clientDue: somebody logged in, and the program is counted (package clients) with what the
	// first message says it is, or when the connection ends without one.
	clientDue bool
}

// End counts the program of a login that sent nothing.
func (s *session) End() {
	if s.clientDue {
		s.countClient("")
	}
}

// countClient counts the program that logged in, with the User-Agent or X-Mailer of its message.
func (s *session) countClient(agent string) {
	s.clientDue = false
	client := clients.Connection(clients.Submission, s.conn.IP(), s.conn.Implicit(), s.conn.TLS())
	clients.FromUserAgent(&client, agent)
	clients.Seen(s.user.Account, client)
}

// programOf gives what a message says about the program that wrote it.
func programOf(r io.Reader) string {
	h, _, err := message.ReadHeader(r)
	if err != nil {
		return ""
	}
	for _, name := range []string{"User-Agent", "X-Mailer"} {
		if fields := h.All(name); len(fields) > 0 {
			return fields[0].Value()
		}
	}
	return ""
}

func (s *session) Reset() { s.message = outbox.Message{} }

// Login checks a password.
func (s *session) Login(username, password string) error {
	ctx, cancel := context.WithTimeout(s.ctx, time.Minute)
	defer cancel()
	user, err := s.Options.Auth.Login(ctx, "submission", s.conn.IP(), username, password)
	switch {
	case err == nil && !user.MaySend():
		return errNoSending
	case err == nil:
		s.user, s.checked, s.clientDue = user, time.Now(), true
		stats.Count(stats.Logins+".submission", user.Address.Domain)
		s.log.Info("logged in", "address", user.Address.String(), "tls", s.conn.TLS() != nil)
		return nil
	case errors.Is(err, auth.ErrWrong):
		err = errWrong
	case errors.Is(err, auth.ErrTooMany):
		err = errBlocked
	default:
		s.log.Error("checking a password failed", "error", err)
		return errUnchecked
	}
	if s.failures++; s.failures >= maxFailures {
		s.conn.HangUp()
	}
	return err
}

// checkUser refuses somebody who could not log in again now. A program can keep its connection,
// and whoever stole a password has to stop when it is another one, or the account suspended.
func (s *session) checkUser() error {
	if time.Since(s.checked) < s.checkEvery {
		return nil
	}
	ctx, cancel := context.WithTimeout(s.ctx, time.Minute)
	defer cancel()
	still, err := s.Options.Auth.Still(ctx, s.user)
	if err != nil {
		s.log.Error("looking up an account again failed", "account", s.user.Account, "error", err)
		return errUnchecked
	}
	if !still {
		s.user = auth.User{}
		s.conn.HangUp()
		return errLogin
	}
	s.checked = time.Now()
	return nil
}

func (s *session) Mail(from string, o smtpserver.MailOptions) error {
	encrypted := s.conn.TLS() != nil
	if s.user.Account == 0 {
		if s.TLS != nil && !encrypted {
			return errEncrypt
		}
		return errLogin
	}
	if err := s.checkUser(); err != nil {
		return err
	}
	protocol := "ESMTP"
	if o.UTF8 {
		protocol = "UTF8SMTP"
	}
	if encrypted {
		protocol += "S"
	}
	s.message = outbox.Message{
		Account: s.user.Account, Sender: from, Protocol: protocol + "A", EnvelopeID: o.EnvelopeID, UTF8: o.UTF8, HeaderOnly: o.HeaderOnly,
	}
	if from == "" {
		return nil
	}
	ctx, cancel := context.WithTimeout(s.ctx, handleTimeout)
	defer cancel()
	return s.answer(s.Outbox.MaySendAs(ctx, s.user.Account, from), "from", from)
}

func (s *session) Rcpt(to string, o smtpserver.RcptOptions) error {
	ctx, cancel := context.WithTimeout(s.ctx, handleTimeout)
	defer cancel()
	addr, err := s.Outbox.Recipient(ctx, to)
	if err != nil {
		return s.answer(err, "from", s.message.Sender, "to", to)
	}
	r := store.NewRecipient{Address: addr, Notify: store.NotifyFailure, Original: o.Original}
	if o.Notify != nil {
		r.Notify = 0
		if o.Notify.Success {
			r.Notify |= store.NotifySuccess
		}
		if o.Notify.Failure {
			r.Notify |= store.NotifyFailure
		}
		if o.Notify.Delay {
			r.Notify |= store.NotifyDelay
		}
	}
	s.message.Recipients = append(s.message.Recipients, r)
	return nil
}

// Data takes the content. When it answers 250 the message is safe.
func (s *session) Data(content *smtpserver.Content) (string, error) {
	// A bare LF becomes two bytes, so the size can double; the server watches the limit.
	spool := s.Spooler.New(2 * s.MaxMessageBytes)
	defer spool.Close()
	m := s.message
	log := []any{"from", m.Sender, "recipients", len(m.Recipients)}
	if err := content.CopyTo(spool); err != nil {
		return "", s.answer(err, log...)
	}
	m.Content, m.Spool = spool.Reader(), spool
	if s.clientDue {
		s.countClient(programOf(spool.Reader()))
	}
	ctx, cancel := context.WithTimeout(s.ctx, handleTimeout)
	defer cancel()
	sent, err := s.Outbox.Send(ctx, m)
	if err != nil {
		return "", s.answer(err, log...)
	}
	s.log.Info("message accepted", append(log, "id", sent.ID, "account", m.Account, "login", s.user.Address.String(),
		"message_id", sent.MessageID, "size", sent.Size)...)
	return fmt.Sprint(sent.ID), nil
}

// answer gives the answer for an error, and logs why somebody cannot send.
func (s *session) answer(err error, log ...any) error {
	var answer *smtpserver.Answer
	switch {
	case err == nil:
		return nil
	case errors.As(err, &answer):
		err = answer
	case errors.Is(err, outbox.ErrSender):
		err = errSender
	case errors.Is(err, outbox.ErrFrom):
		err = errFrom
	case errors.Is(err, outbox.ErrTooMany):
		err = errTooMany
	case errors.Is(err, outbox.ErrAddress):
		err = errAddress
	case errors.Is(err, outbox.ErrNoUser):
		err = errNoUser
	case errors.Is(err, message.ErrHeader):
		err = smtpserver.ErrHeader
	case errors.Is(err, message.ErrAuthor):
		err = smtpserver.ErrAuthor
	case smtpserver.BrokeOff(err):
		s.log.Info("the connection broke off in a message", append(log, "error", err)...)
		return smtpserver.ErrTemporary
	default:
		s.log.Error("taking a message failed", append(log, "account", s.user.Account, "error", err)...)
		return smtpserver.ErrTemporary
	}
	s.log.Info("message refused", append(log, "login", s.user.Address.String(), "reason", err.Error())...)
	stats.Because(stats.OutRefused, refusedBecause(err), s.user.Address.Domain)
	return err
}

// refusedBecause gives why a message or a recipient is refused, for the statistics.
func refusedBecause(err error) string {
	switch err {
	case errSender, errFrom:
		return "sender"
	case errTooMany:
		return "too_many"
	case errAddress, errNoUser:
		return "recipient"
	case smtpserver.ErrHeader, smtpserver.ErrAuthor, smtpserver.ErrLongLine:
		return "malformed"
	case smtpserver.ErrTooLarge:
		return "size"
	}
	return "other"
}
