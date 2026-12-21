// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

package delivery

import (
	"errors"
	"io"
	"strings"
	"time"

	"github.com/gsid-nl/misiv-server/internal/address"
	"github.com/gsid-nl/misiv-server/internal/blob"
	"github.com/gsid-nl/misiv-server/internal/group"
	"github.com/gsid-nl/misiv-server/internal/message"
	"github.com/gsid-nl/misiv-server/internal/outbox"
	"github.com/gsid-nl/misiv-server/internal/smtpout"
	"github.com/gsid-nl/misiv-server/internal/store"
)

// deliverLocally puts a message in mailboxes here, and sends it on for the addresses that
// forward their mail.
func (d *deliverer) deliverLocally(w *item) {
	if d.closing() {
		d.putBack(w)
		return
	}
	var outcomes []outcome
	if err := group.Try(func() error { outcomes = d.toMailboxes(w); return nil }); err != nil {
		outcomes = whole(w, d.localReply(w, err), d.Hostname)
	}
	if d.ctx.Err() != nil {
		d.putBack(w)
		return
	}
	d.finish(w, outcomes, false)
}

// toMailboxes does that, and gives how it went for each recipient.
func (d *deliverer) toMailboxes(w *item) []outcome {
	outcomes := whole(w, smtpout.Reply{Code: 250, Enhanced: "2.0.0", Text: "Delivered"}, d.Hostname)
	var route store.Route
	var notify store.Notify
	for i := range outcomes {
		o := &outcomes[i]
		a, err := address.Parse(o.Address)
		var one store.Route
		if err != nil {
			err = store.ErrNotFound
		} else {
			one, err = d.Store.Route(d.ctx, a, w.Size, w.Sender == "")
		}
		if err != nil {
			o.reply = d.localReply(w, err)
			continue
		}
		for _, reason := range one.Skipped {
			d.Log.Warn("an address that should get a copy does not", "id", w.Outgoing, "to", o.Address, "reason", reason.Error())
		}
		if len(one.Accounts) == 0 {
			o.forwarded, o.reply.Text = true, "Forwarded"
		}
		route.Add(one)
		notify |= o.Notify
	}
	if len(route.Accounts) > 0 || len(route.Forwards) > 0 {
		if err := d.deliverTo(route, w, notify); err != nil {
			for i := range outcomes {
				if outcomes[i].reply.Positive() {
					outcomes[i].reply = d.localReply(w, err)
				}
			}
		}
	}
	return outcomes
}

func (d *deliverer) localReply(w *item, err error) smtpout.Reply {
	var refused *rejected
	switch {
	case errors.As(err, &refused):
		return refused.reply()
	case errors.Is(err, store.ErrNotFound):
		return smtpout.Reply{Code: 550, Enhanced: "5.1.1", Text: "This address does not exist"}
	case errors.Is(err, store.ErrOverQuota):
		return smtpout.Reply{Code: 452, Enhanced: "4.2.2", Text: "The mailbox is full"}
	case errors.Is(err, store.ErrNotReceiving):
		return smtpout.Reply{Code: 550, Enhanced: "5.2.1", Text: "This mailbox does not take mail now"}
	case errors.Is(err, store.ErrLoop):
		return smtpout.Reply{Code: 554, Enhanced: "5.4.6", Text: "This address forwards its mail to itself"}
	}
	if d.ctx.Err() == nil {
		d.Log.Error("delivering to a mailbox failed, it is tried again", "id", w.Outgoing, "error", err)
	}
	return ownFault
}

// ownFault is the reply when the reason is here.
var ownFault = smtpout.Reply{Code: 451, Enhanced: "4.3.0", Text: "Temporary problem on this server"}

func (d *deliverer) deliverTo(route store.Route, w *item, notify store.Notify) error {
	path := "Return-Path: <" + w.Sender + ">\r\n"
	spool := d.Spooler.New(1 << 62)
	defer spool.Close()
	// Fill reads a large message twice at the same time: each time from its own start.
	if err := spool.Fill(int64(len(path))+w.Size, func(to io.Writer) error {
		content, err := d.open(w)
		if err != nil {
			return err
		}
		defer content.Close()
		_, err = io.Copy(to, io.MultiReader(strings.NewReader(path), content))
		return err
	}); err != nil {
		return err
	}
	forwards, err := d.forward(route, w, spool, int64(len(path)), notify)
	if err != nil {
		return err
	}
	// Somebody who logged in here sent it as themselves, or it is a report of this server: that
	// is no spam. What a program sent as others (store.Relayed) the spam filter looks at.
	route.Trusted = w.Flags&store.Relayed == 0
	now := time.Now()
	redirects, err := d.sieve(&route, w, spool, now, notify)
	if err != nil {
		return err
	}
	forwards = append(forwards, redirects...)
	arrival, err := d.Store.Deliver(d.ctx, route, store.RoleInbox, spool, now, forwards)
	if len(arrival.Due) > 0 {
		d.Outbox.Publish(arrival.Due)
	}
	return err
}

// forward gives the messages for other servers. What goes on is in the spool from offset on.
func (d *deliverer) forward(route store.Route, w *item, spool *blob.Spool, offset int64, notify store.Notify) ([]store.NewOutgoing, error) {
	if len(route.Forwards) == 0 {
		return nil, nil
	}
	whole := func() *io.SectionReader { return io.NewSectionReader(spool.Reader(), offset, spool.Size()-offset) }
	header, bodyStart, err := message.ReadHeader(whole())
	if err != nil {
		return nil, err
	}
	rest, loops := outbox.WithoutLoops(header, route.Forwards)
	if len(loops) > 0 {
		d.Log.Warn("a message is not forwarded, because it came back from where it went before", "id", w.Outgoing, "addresses", loops)
		if len(rest) == 0 && len(route.Accounts) == 0 {
			return nil, store.ErrLoop
		}
	}
	return d.Outbox.Forward(d.ctx, outbox.Incoming{
		Header: header, Body: func() io.Reader { return io.NewSectionReader(whole(), bodyStart, 1<<62) }, Offset: offset,
		// That it was delivered is for the report about the address here. After that nobody knows.
		Sender: w.Sender, Flags: w.Flags, EnvelopeID: w.EnvelopeID, Notify: notify &^ store.NotifySuccess,
	}, rest)
}
