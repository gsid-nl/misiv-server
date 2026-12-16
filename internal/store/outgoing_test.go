// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

package store

import (
	"crypto/ed25519"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gsid-nl/misiv-server/internal/address"
	"github.com/gsid-nl/misiv-server/internal/arc"
	"github.com/gsid-nl/misiv-server/internal/blob"
)

func to(list ...string) []NewRecipient {
	var recipients []NewRecipient
	for _, text := range list {
		a, err := address.ParseRemote(text)
		if err != nil {
			panic(err)
		}
		recipients = append(recipients, NewRecipient{Address: a, Notify: NotifyFailure})
	}
	return recipients
}

func (f *fixture) send(o NewOutgoing) (uint64, []uint64) {
	f.t.Helper()
	id, due, err := f.AddOutgoing(f.ctx, o)
	if err != nil {
		f.t.Fatal(err)
	}
	var ids []uint64
	for _, d := range due {
		ids = append(ids, d.Delivery)
	}
	return id, ids
}

func (f *fixture) deliveries(ids ...uint64) []Delivery {
	f.t.Helper()
	list, err := f.Deliveries(f.ctx, ids)
	if err != nil {
		f.t.Fatal(err)
	}
	return list
}

func (f *fixture) finish(attempts ...Attempt) []Due {
	f.t.Helper()
	due, err := f.FinishAttempts(f.ctx, attempts)
	if err != nil {
		f.t.Fatal(err)
	}
	return due
}

func (f *fixture) blobRow(id blob.ID) (there, checked bool) {
	f.t.Helper()
	err := f.db.QueryRowContext(f.ctx, "SELECT COUNT(*) > 0, COALESCE(MAX(check_after IS NOT NULL), 0) FROM blobs WHERE hash = ?", id[:]).Scan(&there, &checked)
	if err != nil {
		f.t.Fatal(err)
	}
	return there, checked
}

func all(d Delivery, state RecipientState, reply string) Attempt {
	a := Attempt{Delivery: d.ID, Outgoing: d.Outgoing}
	for _, r := range d.Recipients {
		a.Results = append(a.Results, RecipientResult{Recipient: r.ID, State: state, Reply: reply, Server: "mx." + d.Domain})
	}
	return a
}

func TestOutgoing(t *testing.T) {
	f := newFixture(t)
	body := f.spool("Subject: x\r\n\r\nhello\r\n")
	ref, _ := body.Ref()
	_, ids := f.send(NewOutgoing{
		Account: f.account, Content: body, Header: "X: 1\r\n", Sender: "ada@example.com", Flags: EightBit, EnvelopeID: "e1",
		Recipients: to("Bob@Example.org", "eve@example.org", "grace@example.com"),
	})
	if len(ids) != 2 {
		t.Fatalf("%d deliveries, expected one for each domain", len(ids))
	}
	list := f.deliveries(ids...)
	if len(list) != 2 {
		t.Fatalf("%d deliveries", len(list))
	}
	out, local := list[0], list[1]
	if out.Domain != "example.org" || out.Local || len(out.Recipients) != 2 || out.Recipients[0].Address != "Bob@example.org" || !out.CreatedAt.Equal(f.clock) ||
		out.Header != "X: 1\r\n" || out.Size != ref.Size+6 || out.Sender != "ada@example.com" || out.Flags != EightBit || out.EnvelopeID != "e1" || out.Blob != ref.ID ||
		out.Account != f.account || out.Recipients[1].Notify != NotifyFailure {
		t.Errorf("got %+v", out)
	}
	if !local.Local || local.Recipients[0].Address != "grace@example.com" {
		t.Errorf("got %+v", local)
	}

	// One gets it, the other one later.
	f.clock = f.clock.Add(time.Second)
	next := f.clock.Add(time.Minute)
	first := all(out, Delivered, "250 ok")
	first.Results[1] = RecipientResult{Recipient: out.Recipients[1].ID, State: Waiting, Reply: "451 later", Server: "mx.example.org"}
	first.Next = next
	f.finish(first, all(local, Delivered, ""))
	list = f.deliveries(ids...)
	if len(list) != 1 || len(list[0].Recipients) != 1 || list[0].Recipients[0].Reply != "451 later" || list[0].Attempts != 1 || !list[0].NextAttemptAt.Equal(next) {
		t.Fatalf("got %+v", list)
	}
	if there, _ := f.blobRow(ref.ID); !there {
		t.Fatal("the bytes are gone before everybody had them")
	}

	// The last one fails, and the sender hears about it.
	failed := all(list[0], Failed, "550 "+strings.Repeat("é", 800))
	failed.Report = &NewOutgoing{Content: f.spool("Subject: not delivered\r\n\r\n"), Recipients: to("ada@example.com")}
	due := f.finish(failed)
	if len(due) != 1 {
		t.Fatalf("%d deliveries for the report", len(due))
	}
	if report := f.deliveries(due[0].Delivery); len(report) != 1 || report[0].Sender != "" || report[0].Account != 0 || !report[0].Local {
		t.Errorf("got %+v", report)
	}
	if there, _ := f.blobRow(ref.ID); there {
		t.Error("the bytes are still there when everything is done")
	}
	// An answer that comes twice changes nothing.
	if due := f.finish(failed); len(due) != 0 {
		t.Error("a second report")
	}
	if n, err := f.SentSince(f.ctx, f.account, f.clock.Add(-time.Hour)); n != 3 || err != nil {
		t.Errorf("%d recipients, %v", n, err)
	}
	if n, err := f.RemoveOldOutgoing(f.ctx, f.clock.Add(time.Second)); n != 1 || err != nil {
		t.Errorf("%d removed, %v", n, err)
	}
}

// The bytes of a message that somebody still has must stay.
func TestOutgoingKeepsBytes(t *testing.T) {
	f := newFixture(t)
	finish := func(ids []uint64) { f.finish(all(f.deliveries(ids...)[0], Delivered, "250 ok")) }

	sent := f.put("in a mailbox")
	f.add(f.account, sent, f.inbox)
	_, ids := f.send(NewOutgoing{Account: f.account, Blob: sent, Recipients: to("a@example.org")})
	finish(ids)
	if there, checked := f.blobRow(sent.ID); !there || !checked {
		t.Error("of a message in a mailbox")
	}

	_, one := f.send(NewOutgoing{Content: f.spool("twice"), Recipients: to("a@example.org")})
	_, two := f.send(NewOutgoing{Content: f.spool("twice"), Recipients: to("a@example.org")})
	ref, _ := f.spool("twice").Ref()
	finish(one)
	if there, _ := f.blobRow(ref.ID); !there {
		t.Error("of a message that is sent twice")
	}
	finish(two)
	if there, checked := f.blobRow(ref.ID); there && !checked {
		t.Error("the bytes are still there when everything is done, and nobody will look")
	}

	// On the disk already: it goes after a day, as everything.
	_, ids = f.send(NewOutgoing{Content: f.spool("moved"), Recipients: to("a@example.org")})
	if _, err := f.MovePendingBlobs(f.ctx, 1<<62); err != nil {
		t.Fatal(err)
	}
	ref, _ = f.spool("moved").Ref()
	f.clock = f.clock.Add(2 * blobGrace)
	if _, err := f.RemoveUnusedBlobs(f.ctx); err != nil || !f.onDisk(ref.ID) {
		t.Fatal("removed before it was sent", err)
	}
	finish(ids)
	f.clock = f.clock.Add(blobGrace)
	if _, err := f.RemoveUnusedBlobs(f.ctx); err != nil || f.onDisk(ref.ID) {
		t.Error("not removed after it was sent", err)
	}
}

func TestLostDeliveries(t *testing.T) {
	f := newFixture(t)
	_, ids := f.send(NewOutgoing{Content: f.spool("a"), Recipients: to("a@example.org")})
	_, later := f.send(NewOutgoing{Content: f.spool("b"), Recipients: to("a@example.org"), SendAt: f.clock.Add(time.Hour)})
	lost := func() []uint64 {
		t.Helper()
		due, err := f.LostDeliveries(f.ctx, 10)
		if err != nil {
			t.Fatal(err)
		}
		var ids []uint64
		for _, d := range due {
			ids = append(ids, d.Delivery)
		}
		return ids
	}
	if got := lost(); got != nil {
		t.Errorf("lost at once: %v", got)
	}
	f.clock = f.clock.Add(checkAfter)
	if got := lost(); !slices.Equal(got, ids) {
		t.Errorf("got %v, expected %v", got, ids)
	}
	if got := lost(); got != nil {
		t.Errorf("given twice: %v", got)
	}
	f.finish(all(f.deliveries(ids...)[0], Delivered, ""))
	f.clock = f.clock.Add(time.Hour)
	if got := lost(); !slices.Equal(got, later) {
		t.Errorf("got %v, expected %v", got, later)
	}
}

// The deliveries of one message end at the same time, on two servers.
func TestFinishTogether(t *testing.T) {
	f := newFixture(t)
	for range 20 {
		id, ids := f.send(NewOutgoing{Content: f.spool("x"), Recipients: to("a@one.example", "a@two.example", "a@three.example")})
		var wg sync.WaitGroup
		for _, d := range f.deliveries(ids...) {
			wg.Go(func() {
				if _, err := f.FinishAttempts(f.ctx, []Attempt{all(d, Delivered, "")}); err != nil {
					t.Error(err)
				}
			})
		}
		wg.Wait()
		var done bool
		if err := f.db.QueryRow("SELECT finished_at IS NOT NULL AND blob_hash IS NULL FROM outgoing WHERE id = ?", id).Scan(&done); err != nil || !done {
			t.Fatal("nobody saw that it was the last", err)
		}
	}
}

func TestAddOutgoingRefused(t *testing.T) {
	f := newFixture(t)
	if _, _, err := f.AddOutgoing(f.ctx, NewOutgoing{Content: f.spool("x")}); !errors.Is(err, ErrInvalid) {
		t.Error("without recipients:", err)
	}
	if _, _, err := f.AddOutgoing(f.ctx, NewOutgoing{Account: 999, Content: f.spool("x"), Recipients: to("a@example.org")}); err == nil {
		t.Error("from an account that is not there")
	}
	missing, _ := f.spool("never stored").Ref()
	if _, _, err := f.AddOutgoing(f.ctx, NewOutgoing{Blob: missing, Recipients: to("a@example.org")}); err == nil {
		t.Error("without its bytes")
	}
}

func TestDKIMKeys(t *testing.T) {
	f := newFixture(t)
	if keys, err := f.DKIMKeys(f.ctx, "example.com"); len(keys) != 0 || err != nil {
		t.Errorf("got %v, %v", keys, err)
	}
	_, private, _ := ed25519.GenerateKey(nil)
	key := arc.Key{Domain: "example.com", Selector: "s1", Signer: private}
	if err := f.AddDKIMKey(f.ctx, key, true); err != nil {
		t.Fatal(err)
	}
	keys, err := f.DKIMKeys(f.ctx, "example.com")
	if err != nil || len(keys) != 1 || keys[0].Selector != "s1" || !private.Equal(keys[0].Signer) {
		t.Errorf("got %v, %v", keys, err)
	}
	if _, err := f.DKIMKeys(f.ctx, "example.org"); !errors.Is(err, ErrNotFound) {
		t.Error("of another domain:", err)
	}
	key.Domain = "example.org"
	if err := f.AddDKIMKey(f.ctx, key, true); !errors.Is(err, ErrNotFound) {
		t.Error("for another domain:", err)
	}
}

// Messages that are sent while the same ones are moved to the disk: neither waits for the
// other for ever.
func TestFinishWhileMoving(t *testing.T) {
	f := newFixture(t)
	const together = 50
	for round := range 8 {
		attempts := make([]Attempt, together)
		for i := range attempts {
			id, due, err := f.AddOutgoing(f.ctx, NewOutgoing{
				Account: f.account, Content: f.spool(fmt.Sprintf("message %d of round %d", i, round)), Recipients: []NewRecipient{{Address: address.Address{Local: "bob", Domain: "example.org"}}},
			})
			if err != nil {
				t.Fatal(err)
			}
			attempts[i] = Attempt{Outgoing: id, Delivery: due[0].Delivery}
		}
		var wg sync.WaitGroup
		for part := range slices.Chunk(attempts, together/5) {
			wg.Go(func() {
				if _, err := f.FinishAttempts(f.ctx, part); err != nil {
					t.Error("finishing:", err)
				}
			})
		}
		for range 2 {
			wg.Go(func() {
				if _, err := f.MovePendingBlobs(f.ctx, 1<<62); err != nil {
					t.Error("moving:", err)
				}
			})
		}
		wg.Wait()
	}
	var left int
	if err := f.db.QueryRow("SELECT COUNT(*) FROM outgoing WHERE finished_at IS NULL").Scan(&left); err != nil || left != 0 {
		t.Errorf("%d messages are not finished, %v", left, err)
	}
}
