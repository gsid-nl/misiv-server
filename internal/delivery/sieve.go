// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

package delivery

import (
	"io"
	"maps"
	"slices"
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
// the messages that go on for them. An account whose script changed the header gets a copy of
// its own.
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
	for _, account := range slices.Sorted(maps.Keys(sieved.Edited)) {
		if err := d.ownCopy(route, account, sieved, m, w, now, notify); err != nil {
			return nil, err
		}
	}
	return d.redirect(*route, sieved, 0, w, spool, int64(len("Return-Path: <"+w.Sender+">\r\n")), notify)
}

// redirect makes the messages that go on for the scripts of the accounts in the route: of one
// account, or of those whose script left the header as it was when account is 0.
func (d *deliverer) redirect(route store.Route, sieved sievefilter.Result, account uint64, w *item, spool *blob.Spool, offset int64,
	notify store.Notify) ([]store.NewOutgoing, error) {
	route.Forwards = nil
	for _, r := range sieved.Redirects {
		if _, edited := sieved.Edited[r.Account]; account == 0 && !edited || r.Account == account {
			route.Forwards = append(route.Forwards, r)
		}
	}
	if len(route.Forwards) == 0 || d.Outbox == nil {
		return nil, nil
	}
	return d.forward(route, w, spool, offset, notify)
}

// ownCopy delivers a copy with the header a script made, for its account alone.
func (d *deliverer) ownCopy(route *store.Route, account uint64, sieved sievefilter.Result, m sievefilter.Message, w *item, now time.Time,
	notify store.Notify) error {
	own := sievefilter.Split(route, account)
	header := sieved.Edited[account]
	copied := d.Spooler.New(1 << 62)
	defer copied.Close()
	if err := copied.Fill(m.Size, func(to io.Writer) error { return sievefilter.Rewrite(to, header, m.Content, m.Size, m.BodyStart) }); err != nil {
		return err
	}
	offset := int64(0)
	if len(header) > 0 && strings.EqualFold(header[0].Name, "Return-Path") {
		offset = int64(len(header[0].Raw))
	}
	forwards, err := d.redirect(own, sieved, account, w, copied, offset, notify)
	if err != nil {
		return err
	}
	arrival, err := d.Store.Deliver(d.ctx, own, store.RoleInbox, copied, now, forwards)
	if len(arrival.Due) > 0 {
		d.Outbox.Publish(arrival.Due)
	}
	return err
}
