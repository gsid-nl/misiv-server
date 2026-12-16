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
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/gsid-nl/misiv-server/internal/address"
	"github.com/gsid-nl/misiv-server/internal/blob"
	"github.com/gsid-nl/misiv-server/internal/mailauth"
	"github.com/gsid-nl/misiv-server/internal/message"
	"github.com/gsid-nl/misiv-server/internal/outbox"
	"github.com/gsid-nl/misiv-server/internal/smtpserver"
	"github.com/gsid-nl/misiv-server/internal/spf"
	"github.com/gsid-nl/misiv-server/internal/store"
)

// The answers to the sender, besides those of smtpserver.
var (
	errNoRelay    = smtpserver.Reply(550, 5, 7, 1, "This server does not receive mail for that domain")
	errNoUser     = smtpserver.Reply(550, 5, 1, 1, "This address does not exist")
	errFull       = smtpserver.Reply(452, 4, 2, 2, "The mailbox is full")
	errTooMany    = smtpserver.Reply(421, 4, 7, 0, "Too many unknown recipients, closing the connection")
	errLoop       = smtpserver.Reply(554, 5, 4, 6, "The message goes round in a loop: it passed too many servers")
	errBeenHere   = smtpserver.Reply(554, 5, 4, 6, "The message goes round in a loop: this address forwarded it before")
	errToItself   = smtpserver.Reply(554, 5, 4, 6, "This address forwards its mail to itself")
	errDMARC      = smtpserver.Reply(550, 5, 7, 26, "The domain in From asks to refuse this message: SPF and DKIM do not pass for it (DMARC)")
	errDMARCLater = smtpserver.Reply(451, 4, 7, 26, "The DNS records for SPF or DKIM are not available, try again later")
)

type recipient struct {
	address string
	route   store.Route
}

// session is one connection.
type session struct {
	*Options
	ctx  context.Context
	conn *smtpserver.Conn
	ip   netip.Addr
	log  *slog.Logger

	refused int
	sender  sender

	// The message that is coming in.
	from       string
	size       int64
	utf8       bool
	recipients []recipient
	// forwarded says which address forwards it to where, for the log.
	forwarded []string
	// junk is why it is spam, for everybody: none is that it is not. verdict is what the other
	// filter said, and junkHere the recipients whose own filter takes it for spam.
	junk     []string
	verdict  string
	junkHere []string
}

func (s *session) Reset() {
	s.from, s.size, s.utf8, s.recipients, s.forwarded = "", 0, false, nil, nil
	s.junk, s.verdict, s.junkHere = nil, "", nil
}

func (s *session) Mail(from string, o smtpserver.MailOptions) error {
	s.from, s.size, s.utf8 = from, o.Size, o.UTF8
	return nil
}

func (s *session) Rcpt(to string, _ smtpserver.RcptOptions) error {
	ctx, cancel := context.WithTimeout(s.ctx, handleTimeout)
	defer cancel()
	var route store.Route
	err := s.blocked()
	if err == nil {
		route, err = s.find(ctx, to)
	}
	if err == nil {
		s.recipients = append(s.recipients, recipient{address: to, route: route})
		return nil
	}
	log := s.log.With("from", s.from, "to", to)
	if errors.Is(err, smtpserver.ErrTemporary) {
		return err
	}
	// packaging/crowdsec reads this line.
	log.Info("recipient refused", "reason", err.Error())
	if !errors.Is(err, errFull) {
		s.refused++
	}
	if s.refused >= maxRefused {
		return errTooMany
	}
	return err
}

// find gives where the mail for a recipient goes, or the answer that refuses it.
func (s *session) find(ctx context.Context, to string) (store.Route, error) {
	a, err := address.Parse(to)
	if err != nil {
		return store.Route{}, errNoUser
	}
	route, err := s.Store.Route(ctx, a, s.size, s.from == "")
	switch {
	case err == nil && len(route.Forwards) > 0 && s.Outbox == nil:
		err = errors.New("the address forwards its mail, and this server cannot send: MISIV_LESSORMQ_URL is not set")
	case err == nil:
		for _, reason := range route.Skipped {
			s.log.Warn("an address that should get a copy does not", "to", to, "reason", reason.Error())
		}
		return route, nil
	case errors.Is(err, store.ErrNoDomain):
		return route, errNoRelay
	case errors.Is(err, store.ErrNotFound):
		return route, errNoUser
	case errors.Is(err, store.ErrOverQuota):
		return route, errFull
	case errors.Is(err, store.ErrLoop):
		return route, errToItself
	}
	s.log.Error("looking up a recipient failed", "to", to, "error", err)
	return route, smtpserver.ErrTemporary
}

// Data takes the content. Only when it returns nil the server has answered for the message,
// so everything is on the disk and in the database by then.
func (s *session) Data(content *smtpserver.Content) (string, error) {
	id := strings.ToLower(rand.Text()[:16])
	to := make([]string, len(s.recipients))
	for i, r := range s.recipients {
		to[i] = r.address
	}
	log := s.log.With("id", id, "helo", s.conn.Helo(), "from", s.from, "to", to)

	result, size, err := s.receive(content, id)
	log = log.With("size", size)
	if result != nil {
		log = log.With("spf", result.SPF.Result, "dkim", dkimResults(result.DKIM), "dmarc", result.DMARC.Result, "arc", result.ARC.Result)
		if result.SPF.Reason != "" {
			log = log.With("spf_reason", result.SPF.Reason)
		}
		if result.ARC.Reason != "" {
			log = log.With("arc_reason", result.ARC.Reason)
		}
	}
	if s.verdict != "" {
		log = log.With("filter", s.verdict)
	}
	var answer *smtpserver.Answer
	switch {
	case err == nil:
		if len(s.forwarded) > 0 {
			log = log.With("forwarded", s.forwarded)
		}
		if len(s.junk) > 0 {
			log = log.With("junk", s.junk)
		}
		if len(s.junkHere) > 0 {
			log = log.With("own_filter", s.junkHere)
		}
		log.Info("message received")
		return id, nil
	case errors.As(err, &answer):
		log.Info("message refused", "reason", answer.Text)
		return "", answer
	}
	if smtpserver.BrokeOff(err) {
		log.Info("the connection broke off in a message", "error", err)
	} else {
		log.Error("receiving a message failed", "error", err)
	}
	return "", smtpserver.ErrTemporary
}

func dkimResults(list []mailauth.DKIM) []string {
	results := make([]string, len(list))
	for i, s := range list {
		results[i] = s.Domain + "=" + s.Result
		if s.Reason != "" {
			results[i] += " (" + s.Reason + ")"
		}
	}
	return results
}

func (s *session) receive(content *smtpserver.Content, id string) (*mailauth.Result, int64, error) {
	// A bare LF becomes two bytes, so the size can double; the server watches the limit.
	incoming := s.Spooler.Passing(2 * s.MaxMessageBytes)
	defer incoming.Close()
	if err := content.CopyTo(incoming); err != nil {
		return nil, incoming.Size(), err
	}
	size := incoming.Size()
	received := time.Now()
	ctx, cancel := context.WithTimeout(s.ctx, handleTimeout)
	defer cancel()

	header, bodyStart, err := message.ReadHeader(incoming.Reader())
	if errors.Is(err, message.ErrHeader) {
		return nil, size, smtpserver.ErrHeader
	}
	if err != nil {
		return nil, size, err
	}
	if len(header.All("Received")) > maxReceived {
		return nil, size, errLoop
	}
	author, err := header.Author()
	if err != nil {
		return nil, size, smtpserver.ErrAuthor
	}
	route, err := s.route(header)
	if err != nil {
		return nil, size, err
	}
	result, err := s.Checker.Check(ctx, mailauth.Message{
		IP: s.ip, Helo: s.conn.Helo(), MailFrom: s.from, Author: author,
		Header: header, Content: incoming.Reader(), BodyStart: bodyStart,
	})
	if err != nil {
		return nil, size, err
	}
	switch result.DMARC.Action {
	case mailauth.Reject:
		return &result, size, errDMARC
	case mailauth.Defer:
		return &result, size, errDMARCLater
	}
	if err := s.judge(ctx, id, incoming, result); err != nil {
		return &result, size, err
	}
	if err := s.keepSpam(&route); err != nil {
		return &result, size, err
	}
	if forgedSender(result) {
		route.Away = nil
	}
	if result.FromAuthor() {
		// One that cannot be read is nobody that somebody wrote to.
		route.Author, _ = address.ParseRemote(author)
	}
	role := store.RoleInbox
	if len(s.junk) > 0 {
		role = store.RoleJunk
	}

	forwards, err := s.forward(ctx, route.Forwards, incoming, header, bodyStart, result)
	if err != nil {
		return &result, size, err
	}
	stored := s.Spooler.New(1 << 62)
	defer stored.Close()
	if err := stored.Fill(size, func(w io.Writer) error {
		return s.writeMessage(w, incoming, header, bodyStart, result, id, received)
	}); err != nil {
		return &result, size, err
	}
	arrival, err := s.Store.Deliver(ctx, route, role, stored, received, forwards)
	if len(arrival.Due) > 0 {
		s.Outbox.Publish(arrival.Due)
	}
	s.junkHere = s.junkFor(arrival.Junk)
	for _, f := range route.Forwards {
		if _, junk := arrival.Junk[f.Account]; junk {
			continue
		}
		for _, to := range f.To {
			s.forwarded = append(s.forwarded, f.Address.String()+" to "+to.String())
		}
	}
	return &result, size, err
}

// route gives where the message goes, without the addresses that forwarded it before.
func (s *session) route(header message.Header) (store.Route, error) {
	var route store.Route
	for _, r := range s.recipients {
		route.Add(r.route)
	}
	var loops []string
	if route.Forwards, loops = outbox.WithoutLoops(header, route.Forwards); len(loops) == 0 {
		return route, nil
	}
	if len(route.Accounts) == 0 && len(route.Forwards) == 0 {
		return route, errBeenHere
	}
	s.log.Warn("a message is not forwarded, because it came back from where it went before", "addresses", loops)
	return route, nil
}

// forward gives the messages for other servers.
func (s *session) forward(ctx context.Context, list []store.Forward, incoming *blob.Spool, header message.Header, bodyStart int64, result mailauth.Result) ([]store.NewOutgoing, error) {
	if len(list) == 0 {
		return nil, nil
	}
	body := func() io.Reader { return io.NewSectionReader(incoming.Reader(), bodyStart, incoming.Size()-bodyStart) }
	flags, err := outbox.Contents(header, body(), s.utf8)
	if err != nil {
		return nil, err
	}
	notify := store.NotifyFailure
	if forgedSender(result) {
		notify = 0
	}
	return s.Outbox.Forward(ctx, outbox.Incoming{
		Header: header, Body: body, Offset: int64(len(s.returnPath())), Sender: s.from, Flags: flags, Notify: notify,
		Checked: true, Results: result.Results(), Chain: result.ARC,
	}, list)
}

// forgedSender tells whether somebody else wrote a message in the name of the sender, who must get
// no bounces of it, and no answers to it.
func forgedSender(result mailauth.Result) bool {
	return result.SPF.Result == spf.Fail || result.SPF.Result == spf.SoftFail
}

// returnPath is the first line of a message as it is stored.
func (s *session) returnPath() string { return "Return-Path: <" + s.from + ">\r\n" }

// writeMessage writes the message as it is stored: the trace of this server on top, and
// without the fields only this server may write.
func (s *session) writeMessage(w io.Writer, incoming *blob.Spool, header message.Header, bodyStart int64, result mailauth.Result, id string, received time.Time) error {
	top := s.returnPath() + result.Header(s.Hostname) + s.receivedField(id, received)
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
	if s.ip.Is6() {
		ip = "IPv6:" + ip
	}
	protocol := "ESMTP"
	if s.utf8 {
		protocol = "UTF8SMTP"
	}
	security := ""
	if state := s.conn.TLS(); state != nil {
		protocol += "S"
		security = fmt.Sprintf("\r\n\t(%s %s)", tls.VersionName(state.Version), tls.CipherSuiteName(state.CipherSuite))
	}
	recipient := ""
	// With more than one it would tell them about each other.
	if len(s.recipients) == 1 {
		recipient = "\r\n\tfor <" + s.recipients[0].address + ">"
	}
	return fmt.Sprintf("Received: from %s ([%s])%s\r\n\tby %s (Misiv) with %s id %s%s;\r\n\t%s\r\n",
		cleanHelo(s.conn.Helo()), ip, security, s.Hostname, protocol, id, recipient, at.Format("Mon, 02 Jan 2006 15:04:05 -0700"))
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
