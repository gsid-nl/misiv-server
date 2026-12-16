// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

package store

import (
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/gsid-nl/misiv-server/internal/address"
)

func (f *fixture) address(s string) address.Address {
	f.t.Helper()
	a, err := address.Parse(s)
	if err != nil {
		f.t.Fatal(err)
	}
	return a
}

// forward makes an address forward its mail.
func (f *fixture) forward(from string, to ...string) {
	f.t.Helper()
	for _, text := range to {
		destination, err := address.ParseRemote(text)
		if err != nil {
			f.t.Fatal(err)
		}
		if err := f.AddForward(f.ctx, f.address(from), destination); err != nil {
			f.t.Fatal(err)
		}
	}
}

// routeText gives a route as text: the accounts by their first address, and where the rest
// goes.
func (f *fixture) routeText(addr string, size int64, bounce bool) string {
	f.t.Helper()
	route, err := f.Route(f.ctx, f.address(addr), size, bounce)
	if err != nil {
		for _, known := range []error{ErrNoDomain, ErrNotFound, ErrOverQuota, ErrLoop} {
			if errors.Is(err, known) {
				return known.Error()
			}
		}
		f.t.Fatal(err)
	}
	var parts []string
	for _, account := range route.Accounts {
		list, err := f.Addresses(f.ctx, account)
		if err != nil {
			f.t.Fatal(err)
		}
		parts = append(parts, list[0].String())
	}
	for _, forward := range route.Forwards {
		text := forward.Address.Local + ">"
		for i, to := range forward.To {
			if i > 0 {
				text += ","
			}
			text += to.String()
		}
		parts = append(parts, text)
	}
	if len(route.Skipped) > 0 {
		parts = append(parts, fmt.Sprintf("%d skipped", len(route.Skipped)))
	}
	return strings.Join(parts, " ")
}

func TestRoute(t *testing.T) {
	f := newFixture(t)
	f.addAccount("ada+shop@example.com", 10)
	full := f.addAccount("full@example.com", 5)
	if _, err := f.Deliver(f.ctx, Route{Accounts: []uint64{full}}, RoleInbox, f.spool("too much"), f.clock, nil); err != nil {
		t.Fatal(err)
	}
	f.addAccount("grace@example.com", 0)
	if err := f.AddDomain(f.ctx, "example.net"); err != nil {
		t.Fatal(err)
	}

	f.forward("sales@example.com", "Bob@example.org", "eve@example.org", "Grace@example.com")
	f.forward("grace@example.com", "grace@example.org")
	f.forward("moved@example.com", "info@example.net")
	f.forward("info@example.net", "sales@example.com", "ada+news@example.com", "nobody@example.com")
	f.forward("nowhere@example.com", "nobody@example.com")
	f.forward("tofull@example.com", "full@example.com")
	f.forward("round@example.com", "and@example.com")
	f.forward("and@example.com", "round+1@example.com")
	f.forward("ada+out@example.com", "ada@example.org")
	f.forward("full@example.com", "full@example.org")

	for _, test := range []struct {
		to   string
		size int64
		want string
	}{
		{"ada@example.com", 1 << 40, "ada@example.com"},
		{"ADA+news@example.com", 0, "ada@example.com"},
		{"ada+a+b@example.com", 0, "ada@example.com"},
		{"ada+shop@example.com", 10, "ada+shop@example.com"},
		{"ada+shop@example.com", 11, ErrOverQuota.Error()},
		{"bob@example.com", 0, ErrNotFound.Error()},
		{"+ada@example.com", 0, ErrNotFound.Error()},
		{"ada@example.org", 0, ErrNoDomain.Error()},
		// A copy for the account, and what comes after the plus makes no difference.
		{"grace+x@example.com", 0, "grace@example.com grace>grace@example.org"},
		// Capitals stay as they are for another server, and not for this one.
		{"sales@example.com", 0, "grace@example.com sales>Bob@example.org,eve@example.org grace>grace@example.org"},
		{"moved@example.com", 0, "ada@example.com grace@example.com sales>Bob@example.org,eve@example.org grace>grace@example.org 1 skipped"},
		{"nowhere@example.com", 0, ErrNotFound.Error()},
		// A full mailbox does not stop the forwarding.
		{"tofull@example.com", 0, "full>full@example.org 1 skipped"},
		{"round@example.com", 0, ErrLoop.Error()},
		// The account of ada@ has no part in it.
		{"ada+out@example.com", 0, "ada+out>ada@example.org"},
	} {
		if got := f.routeText(test.to, test.size, false); got != test.want {
			t.Errorf("%s, %d bytes:\n got %s\nwant %s", test.to, test.size, got, test.want)
		}
	}

	for addr, owned := range map[string]bool{
		"ada@example.com": true, "ada+x@example.com": true, "ada+out@example.com": false, "ada+shop@example.com": false,
		"sales@example.com": false, "bob@example.com": false, "ada@example.org": false,
	} {
		if got, err := f.Owner(f.ctx, f.address(addr)); (got == f.account) != owned || err != nil && !errors.Is(err, ErrNotFound) {
			t.Errorf("the owner of %s: %d, %v", addr, got, err)
		}
	}
	if _, err := f.FindAccount(f.ctx, f.address("sales@example.com")); !errors.Is(err, ErrNotFound) {
		t.Errorf("the account of an address that only forwards: %v", err)
	}
}

func TestChangeForwards(t *testing.T) {
	f := newFixture(t)
	ada, sales, bob, eve := f.address("ada@example.com"), f.address("sales@example.com"), f.address("bob@example.org"), f.address("eve@example.org")
	for name, test := range map[string]struct {
		err  error
		want error
	}{
		"to itself":                  {f.AddForward(f.ctx, ada, address.Address{Local: "ADA", Domain: "example.com"}), ErrLoop},
		"in the domain of others":    {f.AddForward(f.ctx, bob, ada), ErrNotFound},
		"removing what is not there": {f.RemoveForward(f.ctx, ada, bob), ErrNotFound},
		"removing for nobody":        {f.RemoveForward(f.ctx, sales, bob), ErrNotFound},
		"keeping without forwarding": {f.KeepForwarded(f.ctx, ada, false), ErrInvalid},
		"keeping for nobody":         {f.KeepForwarded(f.ctx, sales, false), ErrNotFound},
	} {
		if !errors.Is(test.err, test.want) {
			t.Errorf("%s: %v", name, test.err)
		}
	}
	if got := f.routeText("ada@example.com", 0, false); got != "ada@example.com" {
		t.Errorf("after only errors: %s", got)
	}

	f.forward("ada@example.com", "bob@example.org", "eve@example.org")
	if err := f.AddForward(f.ctx, ada, bob); !errors.Is(err, ErrExists) {
		t.Errorf("twice: %v", err)
	}
	if err := f.KeepForwarded(f.ctx, ada, false); err != nil {
		t.Fatal(err)
	}
	if got := f.routeText("ada@example.com", 0, false); got != "ada>bob@example.org,eve@example.org" {
		t.Errorf("without a copy: %s", got)
	}
	f.forward("sales@example.com", "bob@example.org")
	if err := f.KeepForwarded(f.ctx, sales, true); !errors.Is(err, ErrInvalid) {
		t.Errorf("a copy for nobody: %v", err)
	}
	list, err := f.Forwards(f.ctx, "")
	if err != nil || len(list) != 2 || list[0].Address != ada || list[0].Keep || !slices.Equal(list[0].To, []address.Address{bob, eve}) || list[1].Keep {
		t.Errorf("the list: %+v, %v", list, err)
	}
	if list, err := f.Forwards(f.ctx, "example.net"); err != nil || len(list) != 0 {
		t.Errorf("the list of another domain: %+v, %v", list, err)
	}

	// The last one takes the rest with it.
	for _, to := range []address.Address{bob, eve} {
		if err := f.RemoveForward(f.ctx, ada, to); err != nil {
			t.Fatal(err)
		}
	}
	if got := f.routeText("ada@example.com", 0, false); got != "ada@example.com" {
		t.Errorf("after the last one: %s", got)
	}
	if err := f.AddAddress(f.ctx, f.account, sales); err != nil {
		t.Fatal(err)
	}
	if got := f.routeText("sales@example.com", 0, false); got != "ada@example.com sales>bob@example.org" {
		t.Errorf("an address that got an account: %s", got)
	}
	if err := f.AddAddress(f.ctx, f.account, sales); !errors.Is(err, ErrExists) {
		t.Errorf("adding it twice: %v", err)
	}
	f.forward("old@example.com", "bob@example.org")
	if err := f.RemoveForward(f.ctx, f.address("old@example.com"), bob); err != nil {
		t.Fatal(err)
	}
	if got := f.routeText("old@example.com", 0, false); got != ErrNotFound.Error() {
		t.Errorf("an address that only forwarded: %s", got)
	}

	for i := range maxForwards {
		f.forward("many@example.com", fmt.Sprintf("%d@example.org", i))
	}
	if err := f.AddForward(f.ctx, f.address("many@example.com"), bob); !errors.Is(err, ErrInvalid) {
		t.Errorf("more than the most: %v", err)
	}
}

// forwarded is a message from a sender that sales@example.com forwards.
func forwarded(sender string, notify Notify) NewOutgoing {
	recipients := to("bob@example.org")
	recipients[0].Notify = notify
	return NewOutgoing{Offset: 5, Header: "X: 1\r\n", Sender: sender, ForwardedFor: "sales@example.com", Recipients: recipients}
}

func TestDeliverAndForward(t *testing.T) {
	f := newFixture(t)
	f.addAccount("grace@example.com", 0)
	content := "PATH.Subject: hello\r\n\r\nhi\r\n"
	for _, accounts := range [][]uint64{{f.account}, nil} {
		f.clock = f.clock.Add(time.Hour)
		spool := f.spool(content + fmt.Sprint(len(accounts)))
		arrival, err := f.Deliver(f.ctx, Route{Accounts: accounts}, RoleInbox, spool, f.clock, []NewOutgoing{forwarded("eve@example.net", NotifyFailure), forwarded("", 0)})
		due := arrival.Due
		if err != nil || len(due) != 2 {
			t.Fatalf("%v, %v", due, err)
		}
		list := f.deliveries(due[0].Delivery, due[1].Delivery)
		ref, _ := spool.Ref()
		for _, d := range list {
			file, err := f.OpenKnownBlob(f.ctx, d.Blob)
			if err != nil {
				t.Fatal(err)
			}
			b, _ := io.ReadAll(file)
			file.Close()
			if d.Blob != ref.ID || d.Offset != 5 || d.Size != int64(len(d.Header)+len(b))-5 || string(b) != content+fmt.Sprint(len(accounts)) {
				t.Errorf("%+v has %q", d, b)
			}
		}
		if list[0].Sender != "eve@example.net" || !strings.HasPrefix(list[0].MailFrom, "srs0=") || !strings.HasSuffix(list[0].MailFrom, fmt.Sprintf("=%d@example.com", list[0].Outgoing)) || list[1].MailFrom != "" {
			t.Errorf("from %q and %q", list[0].MailFrom, list[1].MailFrom)
		}

		// The bytes stay as long as somebody needs them.
		for _, d := range list {
			if there, _ := f.blobRow(ref.ID); !there {
				t.Error("the bytes are gone")
			}
			f.finish(all(d, Delivered, "250 ok"))
		}
		f.clock = f.clock.Add(48 * time.Hour)
		if _, err := f.RemoveUnusedBlobs(f.ctx); err != nil {
			t.Fatal(err)
		}
		if there, _ := f.blobRow(ref.ID); there != (len(accounts) > 0) {
			t.Errorf("for %d accounts the bytes are still there: %v", len(accounts), there)
		}
	}

	// All or nothing.
	before := len(f.list(f.account, f.inbox))
	broken := forwarded("eve@example.net", 0)
	broken.Sender = strings.Repeat("x", 400)
	if _, err := f.Deliver(f.ctx, Route{Accounts: []uint64{f.account}}, RoleInbox, f.spool(content), f.clock, []NewOutgoing{broken}); err == nil || len(f.list(f.account, f.inbox)) != before {
		t.Errorf("a forward that fails: %v", err)
	}
}

func TestBounceOfForwarded(t *testing.T) {
	f := newFixture(t)
	if err := f.AddDomain(f.ctx, "example.net"); err != nil {
		t.Fatal(err)
	}
	mailFrom := func(o NewOutgoing) string {
		t.Helper()
		arrival, err := f.Deliver(f.ctx, Route{}, RoleInbox, f.spool("PATH.x"), f.clock, []NewOutgoing{o})
		if err != nil {
			t.Fatal(err)
		}
		d := f.deliveries(arrival.Due[0].Delivery)[0]
		f.finish(all(d, Delivered, "250 ok"))
		return d.MailFrom
	}
	bounces := mailFrom(forwarded("Eve@example.org", NotifyFailure))
	local, domain, _ := strings.Cut(bounces, "@")
	if a, err := address.ParseRemote(bounces); err != nil || a.String() != bounces {
		t.Errorf("%s: %v", bounces, err)
	}
	want := local + ">Eve@example.org"
	for _, test := range []struct {
		to     string
		bounce bool
		want   string
	}{
		{bounces, true, want},
		// SRS1 of others gives it back with capitals, and some servers change them.
		{strings.ToUpper(bounces), true, want},
		{bounces, false, ErrNotFound.Error()},
		{local + "@example.net", true, ErrNotFound.Error()},
		{local + "1@" + domain, true, ErrNotFound.Error()},
		{"srs0=aaaaaaaaaaaaaaaa=1@example.com", true, ErrNotFound.Error()},
		{"srs0=@example.com", true, ErrNotFound.Error()},
		{"srs0==@example.com", true, ErrNotFound.Error()},
		// Of a message that nobody wants to hear about, because the sender was not who it said.
		{mailFrom(forwarded("eve@example.org", 0)), true, ErrNotFound.Error()},
		// Somebody here wrote it.
		{mailFrom(forwarded("Ada@example.com", NotifyFailure)), true, "ada@example.com"},
		{mailFrom(forwarded("gone@example.com", NotifyFailure)), true, ErrNotFound.Error()},
	} {
		if got := f.routeText(test.to, 0, test.bounce); got != test.want {
			t.Errorf("to %s, a bounce: %v:\n got %s\nwant %s", test.to, test.bounce, got, test.want)
		}
	}

	// Another server of this installation has the same key.
	other := New(f.db, f.blobs, f.hub)
	if _, err := other.Route(f.ctx, f.address(bounces), 0, true); err != nil {
		t.Errorf("at another server: %v", err)
	}
	if _, err := f.RemoveOldOutgoing(f.ctx, f.clock.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if got := f.routeText(bounces, 0, true); got != ErrNotFound.Error() {
		t.Errorf("after a month: %s", got)
	}
}
