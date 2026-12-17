// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

package smtpin

import (
	"context"
	"io"
	"strings"
	"time"

	"github.com/gsid-nl/misiv-server/internal/blob"
	"github.com/gsid-nl/misiv-server/internal/mailauth"
	"github.com/gsid-nl/misiv-server/internal/message"
	"github.com/gsid-nl/misiv-server/internal/outbox"
	"github.com/gsid-nl/misiv-server/internal/queuedir"
	"github.com/gsid-nl/misiv-server/internal/sievefilter"
	"github.com/gsid-nl/misiv-server/internal/smtpserver"
	"github.com/gsid-nl/misiv-server/internal/store"
)

// sieve runs the Sieve scripts of the accounts, and puts what they decide in the route. It
// gives the messages that go on for them, and puts the copies that scripts changed in the
// queue folder. When every account refuses the message, the sender hears that.
func (s *session) sieve(ctx context.Context, route *store.Route, role string, incoming, stored *blob.Spool, header message.Header, bodyStart int64,
	result mailauth.Result, received time.Time, judged map[uint64]float64) ([]store.NewOutgoing, error) {
	if s.Sieve == nil || role != store.RoleInbox || len(route.Sieve) == 0 {
		return nil, nil
	}
	storedHeader, storedBody, err := message.ReadHeader(stored.Reader())
	if err != nil {
		return nil, err
	}
	m := sievefilter.Message{
		Content: stored.Reader(), Size: stored.Size(), Header: storedHeader, BodyStart: storedBody,
		Sender: s.from, Received: received, Junk: judged, Judged: !route.Trusted, Forged: forgedSender(result),
	}
	sieved, err := s.Sieve.Run(ctx, route, m)
	if err != nil {
		return nil, err
	}
	if sieved.Rejected != "" {
		return nil, smtpserver.Reply(550, 5, 7, 1, oneLine(sieved.Rejected))
	}
	for _, c := range sieved.Copies {
		if err := s.copy(ctx, route, c, m, role, received, judged); err != nil {
			return nil, err
		}
	}
	if len(sieved.Redirects) == 0 || s.Outbox == nil {
		return nil, nil
	}
	return s.forward(ctx, sieved.Redirects, incoming, header, bodyStart, result)
}

// copy puts a message that a script changed in the queue folder: for its account alone when
// it keeps that one, with the messages that send it on.
func (s *session) copy(ctx context.Context, route *store.Route, c sievefilter.Copy, m sievefilter.Message, role string,
	received time.Time, judged map[uint64]float64) error {
	if !c.Keep && (len(c.Redirects) == 0 || s.Outbox == nil) {
		return nil
	}
	copied := s.Spooler.New(1 << 62)
	defer copied.Close()
	if err := copied.Fill(c.Size(m), func(w io.Writer) error { return c.WriteTo(w, m) }); err != nil {
		return err
	}
	var forwards []store.NewOutgoing
	if len(c.Redirects) > 0 && s.Outbox != nil {
		offset := int64(0)
		if header := c.Message.Header; len(header) > 0 && strings.EqualFold(header[0].Name, "Return-Path") {
			offset = int64(len(header[0].Raw))
		}
		copiedHeader, copiedBody, err := message.ReadHeader(io.NewSectionReader(copied.Reader(), offset, copied.Size()-offset))
		if err != nil {
			return err
		}
		body := func() io.Reader {
			return io.NewSectionReader(copied.Reader(), offset+copiedBody, copied.Size()-offset-copiedBody)
		}
		flags, err := outbox.Contents(copiedHeader, body(), s.utf8)
		if err != nil {
			return err
		}
		notify := store.NotifyFailure
		if m.Forged {
			notify = 0
		}
		// The script changed what was checked, so it gets no ARC set.
		if forwards, err = s.Outbox.Forward(ctx, outbox.Incoming{
			Header: copiedHeader, Body: body, Offset: offset, Sender: s.from, Flags: flags, Notify: notify,
		}, c.Redirects); err != nil {
			return err
		}
	}
	// A copy that only goes on is a message of its own, for no account here.
	own := store.Route{Trusted: route.Trusted, Author: route.Author}
	var junk map[uint64]float64
	if c.Keep {
		own = sievefilter.Split(route, c.Account)
		if score, ok := judged[c.Account]; ok {
			junk = map[uint64]float64{c.Account: score}
		}
	}
	_, err := s.Folder.Put(queuedir.Envelope{Kind: queuedir.In, Route: &own, Role: role, Received: received, Forwards: forwards, Junk: junk}, copied)
	return err
}

// oneLine makes a text fit in one line of a reply.
func oneLine(text string) string {
	text = strings.Join(strings.Fields(text), " ")
	text = strings.Map(func(r rune) rune {
		if r < ' ' || r > '~' {
			return '?'
		}
		return r
	}, text)
	if len(text) > 400 {
		text = text[:400]
	}
	return text
}
