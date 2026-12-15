// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

package smtpin

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"slices"
	"strings"
	"time"

	"github.com/emersion/go-smtp"

	"github.com/gsid-nl/misiv-server/internal/address"
	"github.com/gsid-nl/misiv-server/internal/blob"
	"github.com/gsid-nl/misiv-server/internal/mailauth"
	"github.com/gsid-nl/misiv-server/internal/message"
	"github.com/gsid-nl/misiv-server/internal/store"
)

// The answers to the sender. A 4xx is one it tries again later, a 5xx goes back to the
// person who wrote the message, so it says what is wrong.
var (
	errTemporary  = reply(451, 4, 3, 0, "Temporary problem on this server, try again later")
	errNoRelay    = reply(550, 5, 7, 1, "This server does not receive mail for that domain")
	errNoUser     = reply(550, 5, 1, 1, "This address does not exist")
	errFull       = reply(452, 4, 2, 2, "The mailbox is full")
	errTooMany    = reply(421, 4, 7, 0, "Too many unknown recipients, closing the connection")
	errTooLarge   = reply(552, 5, 3, 4, "The message is too large")
	errLongLine   = reply(550, 5, 6, 0, "The message has a line that is too long")
	errLoop       = reply(554, 5, 4, 6, "The message goes round in a loop: it passed too many servers")
	errHeader     = reply(550, 5, 6, 0, "The header of the message is malformed")
	errAuthor     = reply(550, 5, 6, 0, "The message must have one From field with one valid address")
	errDMARC      = reply(550, 5, 7, 26, "The domain in From asks to refuse this message: SPF and DKIM do not pass for it (DMARC)")
	errDMARCLater = reply(451, 4, 7, 26, "The DNS records for SPF or DKIM are not available, try again later")
)

func reply(code, class, subject, detail int, text string) error {
	return &smtp.SMTPError{Code: code, EnhancedCode: smtp.EnhancedCode{class, subject, detail}, Message: text}
}

type recipient struct {
	address string
	account uint64
}

// session is one connection, or the part of it after STARTTLS.
type session struct {
	*Options
	ctx  context.Context
	conn *smtp.Conn
	ip   net.IP
	tls  *tls.ConnectionState
	log  *slog.Logger

	refused int

	// The message that is coming in.
	from       string
	size       int64
	utf8       bool
	recipients []recipient
}

func newSession(ctx context.Context, c *smtp.Conn, o *Options) (*session, error) {
	s := &session{Options: o, ctx: context.WithoutCancel(ctx), conn: c}
	if tcp, ok := c.Conn().RemoteAddr().(*net.TCPAddr); ok {
		s.ip = tcp.IP
	} else {
		return nil, errTemporary
	}
	if state, ok := c.TLSConnectionState(); ok {
		s.tls = &state
	}
	s.log = o.Log.With("ip", s.ip.String())
	return s, nil
}

func (s *session) Reset() { s.from, s.size, s.utf8, s.recipients = "", 0, false, nil }

func (s *session) Logout() error { return nil }

func (s *session) Mail(from string, o *smtp.MailOptions) error {
	s.Reset()
	s.from = from
	if o != nil {
		s.size, s.utf8 = o.Size, o.UTF8
	}
	return nil
}

func (s *session) Rcpt(to string, _ *smtp.RcptOptions) error {
	if s.refused >= maxRefused {
		return errTooMany
	}
	ctx, cancel := context.WithTimeout(s.ctx, handleTimeout)
	defer cancel()
	account, err := s.find(ctx, to)
	if err == nil {
		s.recipients = append(s.recipients, recipient{address: to, account: account})
		return nil
	}
	log := s.log.With("from", s.from, "to", to)
	if errors.Is(err, errTemporary) {
		return err
	}
	log.Info("recipient refused", "reason", err.Error())
	if !errors.Is(err, errFull) {
		s.refused++
	}
	if s.refused >= maxRefused {
		// Close after the answer is out.
		time.AfterFunc(2*time.Second, func() { s.conn.Close() })
		return errTooMany
	}
	return err
}

// find gives the account of a recipient, or the answer that refuses it.
func (s *session) find(ctx context.Context, to string) (uint64, error) {
	a, err := address.Parse(to)
	if err != nil {
		return 0, errNoUser
	}
	account, err := s.Store.FindRecipient(ctx, a)
	if err == nil {
		err = s.Store.CheckQuota(ctx, account, s.size)
	}
	switch {
	case err == nil:
		return account, nil
	case errors.Is(err, store.ErrNoDomain):
		return 0, errNoRelay
	case errors.Is(err, store.ErrNotFound):
		return 0, errNoUser
	case errors.Is(err, store.ErrOverQuota):
		return 0, errFull
	}
	s.log.Error("looking up a recipient failed", "to", to, "error", err)
	return 0, errTemporary
}

// Data takes the content. Only when it returns nil the server has answered for the message,
// so everything is on the disk and in the database by then.
func (s *session) Data(r io.Reader) error {
	id := strings.ToLower(rand.Text()[:16])
	to := make([]string, len(s.recipients))
	for i, r := range s.recipients {
		to[i] = r.address
	}
	log := s.log.With("id", id, "helo", s.conn.Hostname(), "from", s.from, "to", to)

	result, size, err := s.receive(r, id)
	log = log.With("size", size)
	if result != nil {
		log = log.With("spf", result.SPF.Result, "dkim", dkimResults(result.DKIM), "dmarc", result.DMARC.Result, "arc", result.ARC.Result)
		if result.ARC.Reason != "" {
			log = log.With("arc_reason", result.ARC.Reason)
		}
	}
	var answer *smtp.SMTPError
	switch {
	case err == nil:
		log.Info("message received", "junk", result.DMARC.Action == mailauth.Quarantine)
		return nil
	case errors.As(err, &answer):
		log.Info("message refused", "reason", answer.Message)
		return answer
	}
	var broken net.Error
	if errors.Is(err, io.ErrUnexpectedEOF) || errors.As(err, &broken) {
		log.Info("the connection broke off in a message", "error", err)
	} else {
		log.Error("receiving a message failed", "error", err)
	}
	return errTemporary
}

func dkimResults(list []mailauth.DKIM) []string {
	results := make([]string, len(list))
	for i, s := range list {
		results[i] = s.Domain + "=" + s.Result
	}
	return results
}

func (s *session) receive(r io.Reader, id string) (*mailauth.Result, int64, error) {
	// A bare LF becomes two bytes, so the size can double; go-smtp watches the limit.
	incoming := s.Spooler.New(2 * s.MaxMessageBytes)
	defer incoming.Close()
	if _, err := io.Copy(incoming, message.NewNormalizer(r)); err != nil {
		if errors.Is(err, smtp.ErrDataTooLarge) || errors.Is(err, blob.ErrTooLarge) {
			return nil, incoming.Ref().Size, errTooLarge
		}
		if errors.Is(err, smtp.ErrTooLongLine) {
			return nil, incoming.Ref().Size, errLongLine
		}
		return nil, incoming.Ref().Size, err
	}
	size := incoming.Ref().Size
	received := time.Now()
	ctx, cancel := context.WithTimeout(s.ctx, handleTimeout)
	defer cancel()

	header, bodyStart, err := message.ReadHeader(incoming.Reader())
	if errors.Is(err, message.ErrHeader) {
		return nil, size, errHeader
	}
	if err != nil {
		return nil, size, err
	}
	if len(header.All("Received")) > maxReceived {
		return nil, size, errLoop
	}
	author, err := header.Author()
	if err != nil {
		return nil, size, errAuthor
	}
	result, err := s.Checker.Check(ctx, mailauth.Message{
		IP: s.ip, Helo: s.conn.Hostname(), MailFrom: s.from, Author: author,
		Header: header, Content: incoming.Reader(), BodyStart: bodyStart,
	})
	if err != nil {
		return nil, size, err
	}
	role := store.RoleInbox
	switch result.DMARC.Action {
	case mailauth.Reject:
		return &result, size, errDMARC
	case mailauth.Defer:
		return &result, size, errDMARCLater
	case mailauth.Quarantine:
		role = store.RoleJunk
	}

	stored := s.Spooler.New(1 << 62)
	defer stored.Close()
	if err := s.writeMessage(stored, incoming, header, bodyStart, result, id, received); err != nil {
		return &result, size, err
	}
	ref, err := s.Store.PutBlob(ctx, stored)
	if err != nil {
		return &result, size, err
	}
	accounts := make([]uint64, len(s.recipients))
	for i, r := range s.recipients {
		accounts[i] = r.account
	}
	return &result, size, s.Store.Deliver(ctx, accounts, role, ref, received)
}

// writeMessage writes the message as it is stored: the trace of this server on top, and
// without the fields only this server may write.
func (s *session) writeMessage(w io.Writer, incoming *blob.Spool, header message.Header, bodyStart int64, result mailauth.Result, id string, received time.Time) error {
	top := "Return-Path: <" + s.from + ">\r\n" + result.Header(s.Hostname) + s.receivedField(id, received)
	if _, err := io.WriteString(w, top); err != nil {
		return err
	}
	for _, f := range header {
		if strings.EqualFold(f.Name, "Return-Path") || s.forged(f) {
			continue
		}
		if _, err := w.Write(f.Raw); err != nil {
			return err
		}
	}
	if _, err := io.WriteString(w, "\r\n"); err != nil {
		return err
	}
	body := incoming.Reader()
	if _, err := body.Seek(bodyStart, io.SeekStart); err != nil {
		return err
	}
	_, err := io.Copy(w, body)
	return err
}

// forged tells whether a field says it has the results of this server, which it cannot
// have yet. A mail client would believe it.
func (s *session) forged(f message.Field) bool {
	if !strings.EqualFold(f.Name, "Authentication-Results") {
		return false
	}
	// With comments in the value the name can be anywhere before the first semicolon.
	name, _, _ := strings.Cut(strings.ToLower(f.Value()), ";")
	return strings.Contains(name, s.Hostname)
}

func (s *session) receivedField(id string, at time.Time) string {
	ip := s.ip.String()
	if s.ip.To4() == nil {
		ip = "IPv6:" + ip
	}
	protocol := "ESMTP"
	if s.utf8 {
		protocol = "UTF8SMTP"
	}
	security := ""
	if s.tls != nil {
		protocol += "S"
		security = fmt.Sprintf("\r\n\t(%s %s)", tls.VersionName(s.tls.Version), tls.CipherSuiteName(s.tls.CipherSuite))
	}
	recipient := ""
	// With more than one it would tell them about each other.
	if len(s.recipients) == 1 {
		recipient = "\r\n\tfor <" + s.recipients[0].address + ">"
	}
	return fmt.Sprintf("Received: from %s ([%s])%s\r\n\tby %s with %s id %s%s;\r\n\t%s\r\n",
		cleanHelo(s.conn.Hostname()), ip, security, s.Hostname, protocol, id, recipient, at.Format("Mon, 02 Jan 2006 15:04:05 -0700"))
}

// cleanHelo keeps the name a server gave to what a name can have, so it cannot write
// another part of the field.
func cleanHelo(s string) string {
	allowed := func(r rune) bool {
		return r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || slices.Contains([]rune("-._:[]"), r)
	}
	s = strings.Map(func(r rune) rune {
		if allowed(r) {
			return r
		}
		return '?'
	}, s)
	return s[:min(len(s), 255)]
}
