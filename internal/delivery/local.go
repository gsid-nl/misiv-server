// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

package delivery

import (
	"errors"
	"io"
	"strings"
	"time"

	"github.com/gsid-nl/misiv-server/internal/address"
	"github.com/gsid-nl/misiv-server/internal/smtpout"
	"github.com/gsid-nl/misiv-server/internal/store"
)

// deliverLocally puts a message in mailboxes here.
func (d *deliverer) deliverLocally(w *item) {
	if d.closing() {
		d.putBack(w)
		return
	}
	outcomes := whole(w, smtpout.Reply{Code: 250, Enhanced: "2.0.0", Text: "Delivered"}, d.Hostname)
	var accounts []uint64
	for i := range outcomes {
		a, err := address.Parse(outcomes[i].Address)
		var account uint64
		if err != nil {
			err = store.ErrNotFound
		} else {
			account, err = d.Store.FindRecipient(d.ctx, a, w.Size)
		}
		if err == nil {
			accounts = append(accounts, account)
		} else {
			outcomes[i].reply = d.localReply(w, err)
		}
	}
	if len(accounts) > 0 {
		if err := d.deliverTo(accounts, w); err != nil {
			for i := range outcomes {
				if outcomes[i].reply.Positive() {
					outcomes[i].reply = d.localReply(w, err)
				}
			}
		}
	}
	if d.ctx.Err() != nil {
		d.putBack(w)
		return
	}
	d.finish(w, outcomes, false)
}

func (d *deliverer) localReply(w *item, err error) smtpout.Reply {
	switch {
	case errors.Is(err, store.ErrNotFound):
		return smtpout.Reply{Code: 550, Enhanced: "5.1.1", Text: "This address does not exist"}
	case errors.Is(err, store.ErrOverQuota):
		return smtpout.Reply{Code: 452, Enhanced: "4.2.2", Text: "The mailbox is full"}
	}
	if d.ctx.Err() == nil {
		d.Log.Error("delivering to a mailbox failed, it is tried again", "id", w.Outgoing, "error", err)
	}
	return smtpout.Reply{Code: 451, Enhanced: "4.3.0", Text: "Temporary problem on this server"}
}

func (d *deliverer) deliverTo(accounts []uint64, w *item) error {
	content, err := d.open(w)
	if err != nil {
		return err
	}
	defer content.Close()
	path := "Return-Path: <" + w.Sender + ">\r\n"
	spool := d.Spooler.New(1 << 62)
	defer spool.Close()
	if err := spool.Fill(int64(len(path))+w.Size, func(to io.Writer) error {
		_, err := io.Copy(to, io.MultiReader(strings.NewReader(path), content))
		return err
	}); err != nil {
		return err
	}
	return d.Store.Deliver(d.ctx, accounts, store.RoleInbox, spool, time.Now())
}
