// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

package store

import (
	"testing"
	"time"
)

func TestWroteTo(t *testing.T) {
	f := newFixture(t)
	other := f.addAccount("bob@example.com", 0)
	var deliveries []uint64
	for _, o := range []NewOutgoing{
		{Account: f.account, Sender: "ada@example.com", Recipients: to("Grace@example.org", "h\u00c9l\u00e8ne@example.net", "a@example.org")},
		{Account: f.account, Sender: "ada@example.com", Recipients: to("grace@example.org")},
		{Account: f.account, Sender: "", Recipients: to("answered@example.org")},
		{Account: f.account, Sender: "x@example.org", ForwardedFor: "ada@example.com", Recipients: to("forwarded@example.org")},
		{Sender: "", Recipients: to("bounced@example.org")},
		{Account: other, Sender: "bob@example.com", Recipients: to("eve@example.org")},
	} {
		o.Content = f.spool("hello")
		_, ids := f.send(o)
		deliveries = append(deliveries, ids...)
	}
	check := func(when string) {
		t.Helper()
		for addr, want := range map[string]bool{
			"grace@example.org": true, "GRACE@example.org": true, "h\u00e9l\u00e8ne@example.net": true, "a@example.org": true, "grace@example.net": false,
			"answered@example.org": false, "forwarded@example.org": false, "bounced@example.org": false, "eve@example.org": false,
		} {
			if wrote, err := f.wroteTo(f.ctx, f.account, to(addr)[0].Address); err != nil || wrote != want {
				t.Errorf("%s: wrote to %s: %v, %v", when, addr, wrote, err)
			}
		}
		if wrote, err := f.wroteTo(f.ctx, other, to("eve@example.org")[0].Address); err != nil || !wrote {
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
	if n, err := f.RemoveOldOutgoing(f.ctx, f.clock.Add(time.Second)); n != 6 || err != nil {
		t.Errorf("%d removed, %v", n, err)
	}
	if n := f.count("SELECT COUNT(*) FROM outgoing"); n != 0 {
		t.Errorf("%d are left", n)
	}
	check("removed")
	if n := f.count("SELECT COUNT(*) FROM written_to"); n != 4 {
		t.Errorf("%d addresses are kept", n)
	}
}
