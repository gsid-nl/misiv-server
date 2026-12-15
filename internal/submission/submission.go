// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

// Package submission is the role that takes mail from the mail programs of people, who log
// in with SMTP on port 465 or 587.
package submission

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"time"

	"github.com/emersion/go-sasl"
	"github.com/emersion/go-smtp"

	"github.com/gsid-nl/misiv-server/internal/auth"
	"github.com/gsid-nl/misiv-server/internal/blob"
	"github.com/gsid-nl/misiv-server/internal/message"
	"github.com/gsid-nl/misiv-server/internal/outbox"
	"github.com/gsid-nl/misiv-server/internal/smtpserver"
	"github.com/gsid-nl/misiv-server/internal/store"
)

const (
	maxRecipients = 1000
	// maxFailures is how many passwords one connection may get wrong before it is closed.
	maxFailures = 5
	// handleTimeout is for what comes after the content. A mail program waits for minutes.
	handleTimeout = 2 * time.Minute
)

// The answers to a mail program, besides those of smtpserver. It shows them to the person
// who writes.
var (
	errEncrypt   = smtpserver.Reply(530, 5, 7, 0, "Encrypt the connection first, with STARTTLS")
	errLogin     = smtpserver.Reply(530, 5, 7, 0, "Log in first")
	errWrong     = smtpserver.Reply(535, 5, 7, 8, "Wrong address or password")
	errBlocked   = smtpserver.Reply(454, 4, 7, 0, "Too many failed logins from your network, try again later")
	errUnchecked = smtpserver.Reply(454, 4, 7, 0, "Temporary problem on this server, try again later")
	errAs        = smtpserver.Reply(535, 5, 7, 8, "Logging in as somebody else is not possible")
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
}

// Serve takes mail until the context is done. Connections are encrypted from the start when
// immediate is true (port 465), and otherwise after STARTTLS (port 587).
func Serve(ctx context.Context, listener net.Listener, immediate bool, o Options) error {
	return smtpserver.Serve(ctx, listener, smtpserver.Options{
		Hostname: o.Hostname, MaxMessageBytes: o.MaxMessageBytes, MaxRecipients: maxRecipients, TLS: o.TLS, Immediate: immediate, Login: true, Log: o.Log,
		MaxConnections: o.MaxConnections, MaxConnectionsPerIP: o.MaxConnectionsPerIP,
	}, func(c *smtp.Conn) (smtp.Session, error) {
		ip, ok := smtpserver.IP(c)
		if !ok {
			return nil, smtpserver.ErrTemporary
		}
		_, encrypted := c.TLSConnectionState()
		return &session{
			Options: &o, ctx: context.WithoutCancel(ctx), conn: c, ip: ip, encrypted: encrypted, log: o.Log.With("ip", ip.String()),
		}, nil
	})
}

// session is one connection, or the part of it after STARTTLS.
type session struct {
	*Options
	ctx       context.Context
	conn      *smtp.Conn
	ip        netip.Addr
	encrypted bool
	log       *slog.Logger

	user     auth.User
	failures int

	// message is the one that is coming in.
	message outbox.Message
}

func (s *session) Reset()        { s.message = outbox.Message{} }
func (s *session) Logout() error { return nil }

func (s *session) AuthMechanisms() []string { return []string{sasl.Plain, sasl.Login} }

func (s *session) Auth(mechanism string) (sasl.Server, error) {
	switch mechanism {
	case sasl.Plain:
		return sasl.NewPlainServer(func(as, username, password string) error {
			if as != "" && as != username {
				return errAs
			}
			return s.login(username, password)
		}), nil
	case sasl.Login:
		return &loginServer{login: s.login}, nil
	}
	return nil, smtp.ErrAuthUnknownMechanism
}

func (s *session) login(username, password string) error {
	ctx, cancel := context.WithTimeout(s.ctx, time.Minute)
	defer cancel()
	user, err := s.Options.Auth.Login(ctx, s.ip, username, password)
	switch {
	case err == nil:
		s.user = user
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
		// Close after the answer is out.
		time.AfterFunc(2*time.Second, func() { s.conn.Close() })
	}
	return err
}

// loginServer is the mechanism LOGIN, which is not a standard, but some versions of Outlook
// know nothing else.
type loginServer struct {
	login    func(username, password string) error
	username *string
}

func (l *loginServer) Next(response []byte) (challenge []byte, done bool, err error) {
	if response == nil {
		return []byte("Username:"), false, nil
	}
	text := string(response)
	if l.username == nil {
		l.username = &text
		return []byte("Password:"), false, nil
	}
	return nil, true, l.login(*l.username, text)
}

func (s *session) Mail(from string, o *smtp.MailOptions) error {
	s.Reset()
	if s.user.Account == 0 {
		if s.TLS != nil && !s.encrypted {
			return errEncrypt
		}
		return errLogin
	}
	s.message = outbox.Message{Account: s.user.Account, Sender: from, Protocol: "ESMTPA"}
	if s.encrypted {
		s.message.Protocol = "ESMTPSA"
	}
	if o != nil {
		s.message.EnvelopeID, s.message.UTF8, s.message.HeaderOnly = o.EnvelopeID, o.UTF8, o.Return == smtp.DSNReturnHeaders
		if o.UTF8 {
			s.message.Protocol = "UTF8SMTP" + s.message.Protocol[len("ESMTP"):]
		}
	}
	if from == "" {
		return nil
	}
	ctx, cancel := context.WithTimeout(s.ctx, handleTimeout)
	defer cancel()
	return s.answer(s.Outbox.MaySendAs(ctx, s.user.Account, from), "from", from)
}

func (s *session) Rcpt(to string, o *smtp.RcptOptions) error {
	ctx, cancel := context.WithTimeout(s.ctx, handleTimeout)
	defer cancel()
	addr, err := s.Outbox.Recipient(ctx, to)
	if err != nil {
		return s.answer(err, "from", s.message.Sender, "to", to)
	}
	r := store.NewRecipient{Address: addr, Notify: store.NotifyFailure}
	if o != nil {
		if len(o.Notify) > 0 {
			r.Notify = 0
		}
		for _, n := range o.Notify {
			switch n {
			case smtp.DSNNotifySuccess:
				r.Notify |= store.NotifySuccess
			case smtp.DSNNotifyFailure:
				r.Notify |= store.NotifyFailure
			case smtp.DSNNotifyDelayed:
				r.Notify |= store.NotifyDelay
			}
		}
		if o.OriginalRecipient != "" {
			r.Original = string(o.OriginalRecipientType) + ";" + o.OriginalRecipient
		}
	}
	s.message.Recipients = append(s.message.Recipients, r)
	return nil
}

// Data takes the content. When it answers 250 the message is safe.
func (s *session) Data(r io.Reader) error {
	// A bare LF becomes two bytes, so the size can double; go-smtp watches the limit.
	spool := s.Spooler.New(2 * s.MaxMessageBytes)
	defer spool.Close()
	m := s.message
	log := []any{"from", m.Sender, "recipients", len(m.Recipients)}
	if err := smtpserver.ReadContent(spool, r); err != nil {
		return s.answer(err, log...)
	}
	m.Content, m.Spool = spool.Reader(), spool
	ctx, cancel := context.WithTimeout(s.ctx, handleTimeout)
	defer cancel()
	sent, err := s.Outbox.Send(ctx, m)
	if err != nil {
		return s.answer(err, log...)
	}
	s.log.Info("message accepted", append(log, "id", sent.ID, "account", m.Account, "login", s.user.Address.String(),
		"message_id", sent.MessageID, "size", sent.Size)...)
	return nil
}

// answer gives the answer for an error, and logs why somebody cannot send.
func (s *session) answer(err error, log ...any) error {
	var answer *smtp.SMTPError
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
	return err
}
