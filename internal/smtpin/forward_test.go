// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

package smtpin

import (
	"context"
	"io"
	"log/slog"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/gsid-nl/misiv-server/internal/address"
	"github.com/gsid-nl/misiv-server/internal/arc"
	"github.com/gsid-nl/misiv-server/internal/mailauth"
	"github.com/gsid-nl/misiv-server/internal/message"
	"github.com/gsid-nl/misiv-server/internal/outbox"
	"github.com/gsid-nl/misiv-server/internal/store"
)

// due is a queue that keeps what it gets.
type due chan uint64

func (q due) Add(_ context.Context, list []store.Due) error {
	for _, d := range list {
		q <- d.Delivery
	}
	return nil
}

// forwarding is a server where sales@example.com and ada@example.com forward their mail.
func forwarding(t *testing.T, change ...func(*Options)) (*fixture, due) {
	t.Helper()
	q := make(due, 100)
	f := newFixture(t, func(o *Options) {
		o.Outbox = outbox.New(outbox.Options{Hostname: o.Hostname, Store: o.Store, Queue: q, Spooler: o.Spooler, Log: slog.New(slog.DiscardHandler)})
		t.Cleanup(o.Outbox.Close)
		for _, change := range change {
			change(o)
		}
	})
	keys, err := arc.GenerateKeys("example.com", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	for _, key := range keys {
		if err := f.store.AddDKIMKey(t.Context(), key, true); err != nil {
			t.Fatal(err)
		}
		record, err := key.Record()
		if err != nil {
			t.Fatal(err)
		}
		f.dns[key.Selector+"._domainkey.example.com"] = []string{record}
	}
	f.forward("sales@example.com", "bob@example.net")
	f.forward("sales@example.com", "eve@example.net")
	f.forward("ada@example.com", "ada@example.net")
	return f, q
}

func (f *fixture) forward(from, to string) {
	f.t.Helper()
	a, err := address.Parse(from)
	if err != nil {
		f.t.Fatal(err)
	}
	b, err := address.ParseRemote(to)
	if err != nil {
		f.t.Fatal(err)
	}
	if err := f.store.AddForward(f.t.Context(), a, b); err != nil {
		f.t.Fatal(err)
	}
}

// next gives the next delivery that went to the queue, and the message in it.
func (f *fixture) next(q due) (store.Delivery, string) {
	f.t.Helper()
	select {
	case id := <-q:
		list, err := f.store.Deliveries(f.t.Context(), []uint64{id})
		if err != nil || len(list) != 1 {
			f.t.Fatalf("%v, %v", list, err)
		}
		file, err := f.store.OpenKnownBlob(f.t.Context(), list[0].Blob)
		if err != nil {
			f.t.Fatal(err)
		}
		defer file.Close()
		b, err := io.ReadAll(file)
		if err != nil {
			f.t.Fatal(err)
		}
		content := list[0].Header + string(b[list[0].Offset:])
		if int64(len(content)) != list[0].Size {
			f.t.Errorf("%d bytes, and it says %d", len(content), list[0].Size)
		}
		return list[0], content
	case <-time.After(5 * time.Second):
		f.t.Fatal("nothing was forwarded")
		return store.Delivery{}, ""
	}
}

// check gives what another server finds when it checks a message that this one forwarded.
func (f *fixture) check(content, mailFrom string) mailauth.Result {
	f.t.Helper()
	reader := strings.NewReader(content)
	header, start, err := message.ReadHeader(reader)
	if err != nil {
		f.t.Fatal(err)
	}
	author, err := header.Author()
	if err != nil {
		f.t.Fatal(err)
	}
	result, err := mailauth.New(f.dns, "example.com", "example.net").Check(f.t.Context(), mailauth.Message{
		IP: netip.MustParseAddr("127.0.0.1"), Helo: "mx.example.com", MailFrom: mailFrom, Author: author, Header: header, Content: reader, BodyStart: start,
	})
	if err != nil {
		f.t.Fatal(err)
	}
	return result
}

func TestForward(t *testing.T) {
	f, q := forwarding(t)
	f.dns["example.org"] = []string{"v=spf1 ip4:127.0.0.1 -all"}
	f.dns["_dmarc.example.org"] = []string{"v=DMARC1; p=reject"}
	f.connect().send("Return-Path: <x@example.org>\r\n"+hello, "250", "Sales@example.com", "ada@example.com", "sales+1@example.com")

	// One for each address that forwards, whatever the number of ways that led to it.
	var got []string
	for range 2 {
		d, content := f.next(q)
		for _, r := range d.Recipients {
			got = append(got, d.ForwardedFor+" to "+r.Address)
			if r.Notify != store.NotifyFailure {
				t.Errorf("%s: notify %d", r.Address, r.Notify)
			}
		}
		if d.Sender != "ada@example.org" || !strings.HasPrefix(content, "Delivered-To: "+d.ForwardedFor+"\r\nARC-Seal: ") || strings.Contains(content, "Return-Path") ||
			!strings.HasSuffix(content, "\r\n"+hello) {
			t.Errorf("from %s: %s", d.Sender, content)
		}

		// The next server sees that SPF passes for the new sender, and what this one found out
		// about the old one.
		f.dns["example.com"] = []string{"v=spf1 ip4:127.0.0.1 -all"}
		r := f.check(content, d.MailFrom)
		if r.SPF.Result != mailauth.Pass || r.SPF.Domain != "example.com" || r.ARC.Result != arc.Pass || len(r.ARC.Sets) != 1 || r.ARC.Sets[0].Sealer != "example.com" {
			t.Errorf("%+v", r)
		}
		if !r.DMARC.Forwarded || r.DMARC.Action != mailauth.Accept {
			t.Errorf("DMARC: %+v with %s", r.DMARC, r.ARC.Sets[0].Results)
		}
		if results := r.ARC.Sets[0].Results; !strings.HasPrefix(results, "mx.example.com;") || !strings.Contains(results, "spf=pass smtp.mailfrom=example.org") || !strings.Contains(results, "dmarc=pass") {
			t.Errorf("the results in it: %s", results)
		}
	}
	slices.Sort(got)
	if want := "ada@example.com to ada@example.net,sales@example.com to bob@example.net,sales@example.com to eve@example.net"; strings.Join(got, ",") != want {
		t.Errorf("got %s", got)
	}
	// ada keeps a copy, with the sender it came with.
	if list := f.messages(f.ada, store.RoleInbox); len(list) != 1 || !strings.HasPrefix(list[0], "Return-Path: <ada@example.org>\r\nAuthentication-Results: ") || strings.Contains(list[0], "ARC-") {
		t.Errorf("in the mailbox: %q", list)
	}
	expectCounted(t, map[string]int64{"in.forwarded/example.com": 3, "in.messages": 1, "in.recipients": 3})
}

// A message that others forwarded to here, and that goes on.
func TestForwardAgain(t *testing.T) {
	f, q := forwarding(t)
	f.connect().send(hello, "250", "ada@example.com")
	_, first := f.next(q)

	f.forward("grace@example.com", "grace@example.net")
	f.connect().send(first, "250", "grace@example.com")
	_, second := f.next(q)
	if r := f.check(second, "x@example.com"); r.ARC.Result != arc.Pass || len(r.ARC.Sets) != 2 {
		t.Errorf("%+v", r.ARC)
	}
	// A chain that is broken stays as it is.
	f.connect().send(strings.Replace(first, "hello\r\n", "hallo\r\n", 2), "250", "grace@example.com")
	if _, third := f.next(q); strings.Count(third, "ARC-Seal:") != 1 || !strings.HasPrefix(third, "Delivered-To: grace@example.com\r\nAuthentication-Results:") {
		t.Errorf("after a broken chain: %s", third)
	}

	// It went through ada@ before: not again, but there is a copy for the mailbox.
	f.connect().send(second, "250", "ada@example.com", "grace@example.com")
	if len(f.messages(f.ada, store.RoleInbox)) != 2 {
		t.Error("no copy for a message that comes back")
	}
	f.forward("sales@example.com", "ada@example.com")
	f.connect().send("Delivered-To: <SALES@example.com>\r\n"+hello, "250", "sales@example.com")
	if d, _ := f.next(q); d.ForwardedFor != "ada@example.com" {
		t.Errorf("forwarded for %s", d.ForwardedFor)
	}
	f.forward("loop@example.com", "loop@example.net")
	f.connect().send("Delivered-To: loop@example.com\r\n"+hello, "554 5.4.6", "loop@example.com")
	select {
	case id := <-q:
		t.Errorf("delivery %d of a message that comes back", id)
	case <-time.After(50 * time.Millisecond):
	}
}

func TestForwardBounces(t *testing.T) {
	f, q := forwarding(t)
	f.connect().send(hello, "250", "ada@example.com")
	d, _ := f.next(q)
	bounce := func(to, want string) {
		t.Helper()
		c := f.connect()
		c.do("MAIL FROM:<>", "250")
		c.do("RCPT TO:<"+to+">", want)
		if want != "250" {
			return
		}
		c.do("DATA", "354")
		if _, err := io.WriteString(c.raw, hello+".\r\n"); err != nil {
			t.Fatal(err)
		}
		c.expect("250")
	}
	bounce(d.MailFrom, "250")
	if b, content := f.next(q); b.MailFrom != "" || b.Sender != "" || len(b.Recipients) != 1 || b.Recipients[0].Address != "ada@example.org" || !strings.HasSuffix(content, hello) {
		t.Errorf("the bounce: %+v", b)
	}
	local, _, _ := strings.Cut(d.MailFrom, "@")
	bounce(local+"7@example.com", "550 5.1.1")

	// It is only for bounces.
	c := f.connect()
	c.do("MAIL FROM:<ada@example.org>", "250")
	c.do("RCPT TO:<"+d.MailFrom+">", "550 5.1.1")

	// The sender is somebody else than it says, who must not get the bounces.
	f.dns["example.org"] = []string{"v=spf1 ~all"}
	f.connect().send(hello, "250", "ada@example.com")
	d, _ = f.next(q)
	if d.Recipients[0].Notify != 0 {
		t.Errorf("notify: %d", d.Recipients[0].Notify)
	}
	bounce(d.MailFrom, "550 5.1.1")
}

func TestForwardText(t *testing.T) {
	f, q := forwarding(t)
	for _, test := range []struct {
		mail, content string
		want          store.OutgoingFlags
	}{
		{"", hello, 0},
		{"", hello + "caf\xc3\xa9\r\n", store.EightBit},
		{"", "X: caf\xc3\xa9\r\n" + hello, store.EightBit},
		{" SMTPUTF8", "X: caf\xc3\xa9\r\n" + hello, store.EightBit | store.SMTPUTF8},
		{" SMTPUTF8", hello, 0},
	} {
		c := f.connect()
		c.do("MAIL FROM:<ada@example.org>"+test.mail, "250")
		c.do("RCPT TO:<ada@example.com>", "250")
		c.do("DATA", "354")
		if _, err := io.WriteString(c.raw, test.content+".\r\n"); err != nil {
			t.Fatal(err)
		}
		c.expect("250")
		if d, _ := f.next(q); d.Flags != test.want {
			t.Errorf("%q%s: flags %b, want %b", test.content, test.mail, d.Flags, test.want)
		}
	}
}

// Without a queue there is nobody to forward it: the sender keeps the message.
func TestForwardWithoutQueue(t *testing.T) {
	f := newFixture(t, nil)
	f.forward("ada@example.com", "ada@example.net")
	c := f.connect()
	c.do("MAIL FROM:<ada@example.org>", "250")
	c.do("RCPT TO:<ada@example.com>", "451")
	c.do("RCPT TO:<grace@example.com>", "250")
}
