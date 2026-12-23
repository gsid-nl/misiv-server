// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

package store

import (
	"testing"
	"time"
)

func TestTrusts(t *testing.T) {
	f := newFixture(t)
	other := f.addAccount("bob@example.com", 0)
	var deliveries []uint64
	for _, o := range []NewOutgoing{
		{Account: f.account, Sender: "ada@example.com", Recipients: to("Grace@example.org", "h\u00c9l\u00e8ne@example.net", "a@example.org")},
		{Account: f.account, Sender: "ada@example.com", Recipients: to("grace@example.org")},
		{Account: f.account, Sender: "ada@example.com", Recipients: to("friend@gmail.com")},
		{Account: f.account, Sender: "", Recipients: to("answered@answered.example")},
		{Account: f.account, Sender: "x@example.org", ForwardedFor: "ada@example.com", Recipients: to("forwarded@forwarded.example")},
		{Sender: "", Recipients: to("bounced@bounced.example")},
		{Account: other, Sender: "bob@example.com", Recipients: to("eve@other.example")},
	} {
		o.Content = f.spool("hello")
		_, ids := f.send(o)
		deliveries = append(deliveries, ids...)
	}
	check := func(when string) {
		t.Helper()
		for addr, want := range map[string]bool{
			"grace@example.org": true, "GRACE@example.org": true, "h\u00e9l\u00e8ne@example.net": true, "a@example.org": true,
			// A colleague of somebody it wrote to, but not at a domain where anybody can have an address.
			"colleague@example.org": true, "grace@example.net": true, "friend@gmail.com": true, "stranger@gmail.com": false,
			"grace@sub.example.org": false, "nobody@example.org.example": false,
			"answered@answered.example": false, "forwarded@forwarded.example": false, "bounced@bounced.example": false, "eve@other.example": false,
		} {
			if wrote, err := f.trusts(f.ctx, f.account, to(addr)[0].Address); err != nil || wrote != want {
				t.Errorf("%s: wrote to %s: %v, %v", when, addr, wrote, err)
			}
		}
		if wrote, err := f.trusts(f.ctx, other, to("adam@other.example")[0].Address); err != nil || !wrote {
			t.Errorf("%s: another account: %v, %v", when, wrote, err)
		}
	}
	check("sent")
	for _, d := range f.deliveries(deliveries...) {
		f.finish(all(d, Delivered, "250"))
	}
	if n, err := f.RemoveOldOutgoing(f.ctx, f.clock); n != 0 || err != nil {
		t.Errorf("%d removed too soon, %v", n, err)
	}
	if n, err := f.RemoveOldOutgoing(f.ctx, f.clock.Add(time.Second)); n != 7 || err != nil {
		t.Errorf("%d removed, %v", n, err)
	}
	if n := f.count("SELECT COUNT(*) FROM outgoing"); n != 0 {
		t.Errorf("%d are left", n)
	}
	check("removed")
	if n := f.count("SELECT COUNT(*) FROM written_to"); n != 5 {
		t.Errorf("%d addresses are kept", n)
	}
}
