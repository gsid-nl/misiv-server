// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

package delivery

import (
	"io"
	"strings"
	"time"

	"github.com/gsid-nl/misiv-server/internal/blob"
	"github.com/gsid-nl/misiv-server/internal/message"
	"github.com/gsid-nl/misiv-server/internal/sievefilter"
	"github.com/gsid-nl/misiv-server/internal/smtpout"
	"github.com/gsid-nl/misiv-server/internal/store"
)

// rejected: the Sieve scripts of all accounts refuse the message, for a reason.
type rejected struct{ reason string }

func (r *rejected) Error() string { return "the Sieve scripts refuse the message: " + r.reason }

// reply gives the reply for the sender, on one line.
func (r *rejected) reply() smtpout.Reply {
	text := strings.Map(func(c rune) rune {
		if c < ' ' || c > '~' {
			return ' '
		}
		return c
	}, r.reason)
	if text = strings.Join(strings.Fields(text), " "); len(text) > 400 {
		text = text[:400]
	}
	return smtpout.Reply{Code: 550, Enhanced: "5.7.1", Text: text}
}

// sieve runs the Sieve scripts of the accounts, and puts what they decide in the route. It gives
// the messages that go on for them, and delivers the copies that scripts changed.
func (d *deliverer) sieve(route *store.Route, w *item, spool *blob.Spool, now time.Time, notify store.Notify) ([]store.NewOutgoing, error) {
	if d.Sieve == nil || len(route.Sieve) == 0 {
		return nil, nil
	}
	header, bodyStart, err := message.ReadHeader(spool.Reader())
	if err != nil {
		return nil, err
	}
	m := sievefilter.Message{Content: spool.Reader(), Size: spool.Size(), Header: header, BodyStart: bodyStart, Sender: w.Sender, Received: now}
	sieved, err := d.Sieve.Run(d.ctx, route, m)
	if err != nil {
		return nil, err
	}
	if sieved.Rejected != "" {
		return nil, &rejected{sieved.Rejected}
	}
	for _, c := range sieved.Copies {
		if err := d.copy(route, c, m, w, now, notify); err != nil {
			return nil, err
		}
	}
	return d.redirect(*route, sieved.Redirects, w, spool, int64(len("Return-Path: <"+w.Sender+">\r\n")), notify)
}

// redirect makes the messages that go on for the scripts of the accounts in the route.
func (d *deliverer) redirect(route store.Route, redirects []store.Forward, w *item, spool *blob.Spool, offset int64,
	notify store.Notify) ([]store.NewOutgoing, error) {
	route.Forwards = redirects
	if len(route.Forwards) == 0 || d.Outbox == nil {
		return nil, nil
	}
	return d.forward(route, w, spool, offset, notify)
}

// copy delivers a message that a script changed: for its account alone when it keeps that
// one, with the messages that send it on.
func (d *deliverer) copy(route *store.Route, c sievefilter.Copy, m sievefilter.Message, w *item, now time.Time, notify store.Notify) error {
	if !c.Keep && (len(c.Redirects) == 0 || d.Outbox == nil) {
		return nil
	}
	// A copy that only goes on is a message of its own, for no account here.
	own := store.Route{Trusted: route.Trusted, Author: route.Author}
	if c.Keep {
		own = sievefilter.Split(route, c.Account)
	}
	copied := d.Spooler.New(1 << 62)
	defer copied.Close()
	if err := copied.Fill(c.Size(m), func(to io.Writer) error { return c.WriteTo(to, m) }); err != nil {
		return err
	}
	offset := int64(0)
	if header := c.Message.Header; len(header) > 0 && strings.EqualFold(header[0].Name, "Return-Path") {
		offset = int64(len(header[0].Raw))
	}
	forwards, err := d.redirect(own, c.Redirects, w, copied, offset, notify)
	if err != nil {
		return err
	}
	arrival, err := d.Store.Deliver(d.ctx, own, store.RoleInbox, copied, now, forwards)
	if len(arrival.Due) > 0 {
		d.Outbox.Publish(arrival.Due)
	}
	return err
}
