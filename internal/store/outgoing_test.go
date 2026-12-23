// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

package store

import (
	"bytes"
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
	err := f.db.QueryRowContext(f.ctx, "SELECT COUNT(*) > 0, COALESCE(MAX(CASE WHEN check_after IS NOT NULL THEN 1 ELSE 0 END), 0) FROM blobs WHERE hash = ?", id[:]).Scan(&there, &checked)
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

// Everything that can end at the same time, written down together.
func TestFinishMany(t *testing.T) {
	f := newFixture(t)
	send := func(text string, recipients ...string) (blob.ID, []Delivery) {
		ref, _ := f.spool(text).Ref()
		_, ids := f.send(NewOutgoing{Content: f.spool(text), Sender: "ada@example.com", Recipients: to(recipients...)})
		return ref.ID, f.deliveries(ids...)
	}
	refOne, one := send("one", "a@one.example", "b@one.example", "c@one.example")
	refSame, same := send("same", "a@same.example")
	_, again := send("same", "a@again.example")
	refHalf, half := send("half", "a@half.example", "b@later.example")
	refKept, kept := send("in a mailbox too", "a@kept.example")
	f.add(f.account, f.put("in a mailbox too"), f.inbox)
	refTwice, twice := send("twice", "a@twice.example", "b@twice.example")
	_, before := send("finished before", "a@before.example")
	f.finish(all(before[0], Delivered, "250 the first time"))

	next := f.clock.Add(time.Minute)
	mixed := all(one[0], Delivered, "250 for a")
	mixed.Results[1].State, mixed.Results[1].Reply = Failed, "550 for b"
	mixed.Results[2].Reply, mixed.Results[2].Server = "250 for c", "mx2.one.example"
	mixed.Report = &NewOutgoing{Content: f.spool("not delivered"), Recipients: to("ada@example.com")}
	waits := all(half[1], Waiting, "451 later")
	waits.Next = next
	// The same delivery three times: one recipient has it after the first, the other after the
	// second, and then there is nothing left for the third.
	first, second, third := all(twice[0], Waiting, "451 first"), all(twice[0], Delivered, "250 second"), all(twice[0], Failed, "550 third")
	first.Results[0].State, first.Next = Delivered, next
	late := all(before[0], Failed, "550 the second time")
	late.Report = &NewOutgoing{Content: f.spool("a report that must not go"), Recipients: to("ada@example.com")}
	unknown := Attempt{Delivery: 1 << 40, Outgoing: 1 << 40, Results: []RecipientResult{{Recipient: 1 << 40, State: Delivered}}}
	due := f.finish(first, mixed, late, waits, second, all(same[0], Delivered, "250 same"), unknown, all(kept[0], Delivered, "250 kept"), third,
		all(half[0], Delivered, "250 half"), all(again[0], Delivered, "250 again"))
	if len(due) != 1 {
		t.Errorf("%d deliveries of reports, expected one", len(due))
	}

	rows, err := f.db.Query("SELECT CONCAT_WS(' ', r.address, r.state, r.reply, r.server, d.attempts, CASE WHEN d.next_attempt_at IS NULL THEN 1 ELSE 0 END, " +
		"CASE WHEN o.finished_at IS NULL THEN 1 ELSE 0 END) FROM recipients r " +
		"JOIN deliveries d ON d.id = r.delivery_id JOIN outgoing o ON o.id = d.outgoing_id ORDER BY r.id")
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	if err := scanAll(rows, func() error {
		var line string
		err := rows.Scan(&line)
		got = append(got, line)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	want := []string{
		"a@one.example 1 250 for a mx.one.example 1 1 0",
		"b@one.example 2 550 for b mx.one.example 1 1 0",
		"c@one.example 1 250 for c mx2.one.example 1 1 0",
		"a@same.example 1 250 same mx.same.example 1 1 0",
		"a@again.example 1 250 again mx.again.example 1 1 0",
		"a@half.example 1 250 half mx.half.example 1 1 1",
		"b@later.example 0 451 later mx.later.example 1 0 1",
		"a@kept.example 1 250 kept mx.kept.example 1 1 0",
		"a@twice.example 1 451 first mx.twice.example 2 1 0",
		"b@twice.example 1 250 second mx.twice.example 2 1 0",
		"a@before.example 1 250 the first time mx.before.example 1 1 0",
		"ada@example.com 0   0 0 1",
	}
	if !slices.Equal(got, want) {
		t.Errorf("got\n%s\nexpected\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	for name, c := range map[string]struct {
		id             blob.ID
		there, checked bool
	}{"one": {refOne, false, false}, "same": {refSame, false, false}, "half": {refHalf, true, false}, "kept": {refKept, true, true}, "twice": {refTwice, false, false}} {
		if there, checked := f.blobRow(c.id); there != c.there || checked != c.checked {
			t.Errorf("the bytes of %s: there %v, checked later %v", name, there, checked)
		}
	}
	f.finish(second)
	if list := f.deliveries(half[1].ID); len(list) != 1 || !list[0].NextAttemptAt.Equal(next) {
		t.Errorf("got %+v", list)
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
	f.clock = f.clock.Add(sendSoon)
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

func TestPendingContent(t *testing.T) {
	f := newFixture(t)
	send := func(text string) blob.Ref {
		ref, _ := f.spool(text).Ref()
		f.send(NewOutgoing{Content: f.spool(text), Recipients: to("a@example.org")})
		return ref
	}
	moved := send("moved")
	f.clock = f.clock.Add(sendSoon)
	if _, err := f.MovePendingBlobs(f.ctx, 1<<62); err != nil {
		t.Fatal(err)
	}
	one, two, other := send("one"), send("two"), send("not asked for")
	got, err := f.PendingContent(f.ctx, []blob.ID{one.ID, moved.ID, two.ID, one.ID})
	if err != nil || len(got) != 2 || string(got[one.ID]) != "one" || string(got[two.ID]) != "two" {
		t.Errorf("got %q and %v, not expected %s", got, err, other.ID)
	}
	if got, err := f.PendingContent(f.ctx, nil); err != nil || len(got) != 0 {
		t.Errorf("of nothing: %v and %v", got, err)
	}
}

// A message that is being sent stays in the database for a while, unless it is in a mailbox too.
func TestMoveWhileSending(t *testing.T) {
	f := newFixture(t)
	send := func(text string) blob.ID {
		ref, _ := f.spool(text).Ref()
		f.send(NewOutgoing{Content: f.spool(text), Recipients: to("a@example.org")})
		return ref.ID
	}
	sending := send("being sent")
	// Forwarded, and kept in the inbox too.
	kept, _ := f.spool("in a mailbox").Ref()
	if _, err := f.Deliver(f.ctx, Route{Accounts: []uint64{f.account}}, RoleInbox, f.spool("in a mailbox"), f.clock,
		[]NewOutgoing{{Recipients: to("a@example.org")}}); err != nil {
		t.Fatal(err)
	}
	if n, err := f.MovePendingBlobs(f.ctx, 1<<62); err != nil || n != 1 || f.onDisk(sending) || !f.onDisk(kept.ID) {
		t.Errorf("moved %d, %v", n, err)
	}
	f.clock = f.clock.Add(sendSoon)
	if n, err := f.MovePendingBlobs(f.ctx, 1<<62); err != nil || n != 1 || !f.onDisk(sending) {
		t.Errorf("after a while moved %d, %v", n, err)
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

// What a server is busy with is not lost, and what is finished stays so.
func TestKeepDeliveries(t *testing.T) {
	f := newFixture(t)
	_, ids := f.send(NewOutgoing{Content: f.spool("a"), Recipients: to("a@one.example", "a@two.example", "a@three.example")})
	f.finish(all(f.deliveries(ids[2])[0], Delivered, ""))
	f.clock = f.clock.Add(checkAfter - time.Second)
	if err := f.KeepDeliveries(f.ctx, []uint64{ids[0], ids[2]}); err != nil {
		t.Fatal(err)
	}
	for _, step := range []struct {
		after time.Duration
		want  uint64
	}{{time.Second, ids[1]}, {checkAfter - time.Second, ids[0]}} {
		f.clock = f.clock.Add(step.after)
		if due, err := f.LostDeliveries(f.ctx, 10); err != nil || len(due) != 1 || due[0].Delivery != step.want {
			t.Errorf("got %v and %v, expected %d", due, err, step.want)
		}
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

// A platform key signs for every domain without a key of its own that signs, as a control panel
// with one key for all its domains does, and a domain from the directory gets no keys then.
func TestPlatformKey(t *testing.T) {
	f := newFixture(t)
	_, platform, _ := ed25519.GenerateKey(nil)
	f.SetPlatformKey(arc.Key{Selector: "vcp1", Signer: platform})
	keys, err := f.DKIMKeys(f.ctx, "example.com")
	if err != nil || len(keys) != 1 || keys[0].Domain != "example.com" || keys[0].Selector != "vcp1" || !platform.Equal(keys[0].Signer) {
		t.Errorf("without keys: %v, %v", keys, err)
	}
	if _, err := f.DKIMKeys(f.ctx, "example.org"); !errors.Is(err, ErrNotFound) {
		t.Error("of another domain:", err)
	}
	_, own, _ := ed25519.GenerateKey(nil)
	if err := f.AddDKIMKey(f.ctx, arc.Key{Domain: "example.com", Selector: "s1", Signer: own}, false); err != nil {
		t.Fatal(err)
	}
	if keys, err := f.DKIMKeys(f.ctx, "example.com"); err != nil || len(keys) != 1 || keys[0].Selector != "vcp1" {
		t.Errorf("with a key that does not sign: %v, %v", keys, err)
	}
	if err := f.SetDKIMKeySigns(f.ctx, "example.com", "s1", true); err != nil {
		t.Fatal(err)
	}
	if keys, err := f.DKIMKeys(f.ctx, "example.com"); err != nil || len(keys) != 1 || keys[0].Selector != "s1" {
		t.Errorf("with a key of its own: %v, %v", keys, err)
	}

	if _, err := f.ApplyDirectory(f.ctx, Directory{Has: DirectoryHas{Domains: true}, Domains: []string{"example.net"}}, false, false); err != nil {
		t.Fatal(err)
	}
	if all, err := f.AllDKIMKeys(f.ctx, "example.net"); err != nil || len(all) != 0 {
		t.Errorf("a domain from the directory has %v, %v", all, err)
	}
	if keys, err := f.DKIMKeys(f.ctx, "example.net"); err != nil || len(keys) != 1 || keys[0].Selector != "vcp1" || keys[0].Domain != "example.net" {
		t.Errorf("from the directory: %v, %v", keys, err)
	}
}

// Somebody begins to use the bytes of a message at the moment that they are given up: those
// stay, and the others of the group go.
func TestFinishWhileUsed(t *testing.T) {
	f := newFixture(t)
	var refs []blob.Ref
	var attempts []Attempt
	for _, text := range []string{"a", "b", "c"} {
		ref, _ := f.spool(text).Ref()
		_, ids := f.send(NewOutgoing{Content: f.spool(text), Recipients: to("a@example.org")})
		refs, attempts = append(refs, ref), append(attempts, all(f.deliveries(ids...)[0], Delivered, "250 ok"))
	}
	// The database looks at them in this order, and knows the others are free when it comes to
	// the last.
	slices.SortFunc(refs, func(a, b blob.Ref) int { return bytes.Compare(a.ID[:], b.ID[:]) })
	id, err := f.OutgoingID(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	tx, err := f.db.BeginTx(f.ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	if _, err := tx.Exec("INSERT INTO outgoing (id, blob_hash, size, header, sender, created_at, send_at) VALUES (?, ?, 1, '', '', ?, ?)", id, refs[2].ID[:], f.clock, f.clock); err != nil {
		t.Fatal(err)
	}
	time.AfterFunc(300*time.Millisecond, func() { tx.Commit() })
	f.finish(attempts...)
	for i, want := range []bool{false, false, true} {
		if there, _ := f.blobRow(refs[i].ID); there != want {
			t.Errorf("the bytes of blob %d: there %v", i, there)
		}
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
		f.clock = f.clock.Add(sendSoon)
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
