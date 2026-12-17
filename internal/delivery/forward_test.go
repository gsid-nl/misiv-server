// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

package delivery

import (
	"strings"
	"testing"

	"github.com/gsid-nl/misiv-server/internal/address"
	"github.com/gsid-nl/misiv-server/internal/store"
)

func (f *fixture) forward(from string, to ...string) {
	f.t.Helper()
	a, err := address.Parse(from)
	if err != nil {
		f.t.Fatal(err)
	}
	for _, text := range to {
		b, err := address.ParseRemote(text)
		if err != nil {
			f.t.Fatal(err)
		}
		if err := f.AddForward(f.t.Context(), a, b); err != nil {
			f.t.Fatal(err)
		}
	}
}

// Somebody here writes to an address here that forwards its mail.
func TestForward(t *testing.T) {
	f := newFixture(t)
	f.forward("sales@example.com", "bob@example.org", "grace@example.com")
	f.start()
	f.send("sales@example.com")
	f.eventually("the message at the other server", func() bool { return len(f.remote.received()) == 1 && f.finished() })
	got := f.remote.received()[0]
	if !strings.HasPrefix(got.from, "srs0=") || !strings.HasSuffix(got.from, "@example.com") || strings.Join(got.to, ",") != "bob@example.org" {
		t.Errorf("from %s to %s", got.from, got.to)
	}
	if want := "Delivered-To: sales@example.com\r\nDKIM-Signature: x\r\n" + body; got.content != want {
		t.Errorf("got %q", got.content)
	}
	if list := f.inbox("grace@example.com"); len(list) != 1 || list[0] != "Return-Path: <ada@example.com>\r\nDKIM-Signature: x\r\n"+body {
		t.Errorf("in the mailbox: %q", list)
	}
	expect(t, statsCounted(), map[string]int64{"delivery.local/example.com": 1, "delivery.remote/example.com": 1, "delivery.forwarded": 0})
}

func TestForwardFails(t *testing.T) {
	f := newFixture(t)
	f.forward("sales@example.com", "unknown@example.org", "bob@example.org")
	f.start()
	f.send("sales@example.com")
	f.eventually("the report", func() bool { return len(f.inbox("ada@example.com")) == 1 && f.finished() })
	report := f.inbox("ada@example.com")[0]
	for _, secret := range []string{"unknown@example.org", "example.org", "No such user", "srs0="} {
		if strings.Contains(report, secret) {
			t.Errorf("the report tells about %q: %s", secret, report)
		}
	}
	for _, want := range []string{"  sales@example.com: not delivered\r\n", "Final-Recipient: rfc822; sales@example.com\r\nAction: failed\r\nStatus: 5.1.1\r\n", "\r\n\r\nDelivered-To: sales@example.com\r\nDKIM-Signature: x\r\n" + body} {
		if !strings.Contains(report, want) {
			t.Errorf("the report has no %q: %s", want, report)
		}
	}
}

// A bounce of another server about a forwarded message goes on to who sent that.
func TestForwardBounces(t *testing.T) {
	f := newFixture(t)
	f.forward("sales@example.com", "bob@example.org")
	f.start()
	f.send("sales@example.com")
	f.eventually("the message at the other server", func() bool { return len(f.remote.received()) == 1 && f.finished() })
	expect(t, statsCounted(), map[string]int64{"delivery.forwarded/example.com": 1, "delivery.remote/example.com": 1, "delivery.local": 0})
	to, err := address.Parse(f.remote.received()[0].from)
	if err != nil {
		t.Fatal(err)
	}
	for _, sender := range []string{"ada@example.com", ""} {
		_, due, err := f.AddOutgoing(t.Context(), store.NewOutgoing{
			Content: f.content(body), Sender: sender, Recipients: []store.NewRecipient{{Address: to, Notify: store.NotifyFailure}},
		})
		if err != nil {
			t.Fatal(err)
		}
		f.queue.Add(t.Context(), due)
		f.eventually("the end of it", f.finished)
	}
	list := f.inbox("ada@example.com")
	if len(list) != 2 || !strings.Contains(list[0], "This address does not exist") || list[1] != "Return-Path: <>\r\n"+body {
		t.Errorf("got %q", list)
	}
}

func TestForwardLoop(t *testing.T) {
	f := newFixture(t)
	f.forward("sales@example.com", "bob@example.org")
	f.forward("round@example.com", "and@example.com")
	f.forward("and@example.com", "round@example.com")
	f.start()
	f.send("round@example.com")
	to, _ := address.Parse("sales@example.com")
	_, due, err := f.AddOutgoing(t.Context(), store.NewOutgoing{
		Content: f.content("Delivered-To: sales@example.com\r\n" + body), Recipients: []store.NewRecipient{{Address: to}},
	})
	if err != nil {
		t.Fatal(err)
	}
	f.queue.Add(t.Context(), due)
	f.eventually("the end of it", func() bool { return len(f.inbox("ada@example.com")) == 1 && f.finished() })
	for _, state := range f.states() {
		if strings.HasPrefix(state, "ada@") {
			continue
		}
		if !strings.HasSuffix(state, " 2 554 5.4.6 This address forwards its mail to itself") {
			t.Error(state)
		}
	}
	if len(f.remote.received()) > 0 {
		t.Error("it went out")
	}
}

// Who asked to hear of success hears that it went on, and nothing about what came after.
func TestForwardReport(t *testing.T) {
	f := newFixture(t)
	f.forward("sales@example.com", "bob@example.org")
	f.start()
	f.queue.Add(t.Context(), f.store(store.NotifySuccess|store.NotifyFailure, "sales@example.com"))
	f.eventually("the report", func() bool {
		return len(f.inbox("ada@example.com")) == 1 && len(f.remote.received()) == 1 && f.finished()
	})
	if report := f.inbox("ada@example.com")[0]; !strings.Contains(report, "Final-Recipient: rfc822; sales@example.com\r\nAction: relayed\r\n") || strings.Contains(report, "bob@") {
		t.Error(report)
	}
}
