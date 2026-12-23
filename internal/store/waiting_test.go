// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

package store

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/gsid-nl/misiv-server/internal/address"
)

// waiting gives the messages of a filter as text.
func (f *fixture) waiting(filter WaitingFilter) []string {
	f.t.Helper()
	list, err := f.WaitingMessages(f.ctx, filter, 0, 100)
	if err != nil {
		f.t.Fatal(err)
	}
	var out []string
	for _, m := range list {
		line := fmt.Sprintf("%d %s", m.ID, m.Account)
		for _, d := range m.Deliveries {
			line += fmt.Sprintf(" | %s %d", d.Domain, d.Attempts)
			for _, r := range d.Recipients {
				line += " " + r.Address + " " + r.Reply
			}
		}
		out = append(out, line)
	}
	return out
}

func (f *fixture) sees(what string, filter WaitingFilter, want ...string) {
	f.t.Helper()
	if got := f.waiting(filter); !slices.Equal(got, want) {
		f.t.Errorf("%s: got\n%s\nexpected\n%s", what, strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}

func TestWaiting(t *testing.T) {
	f := newFixture(t)
	grace, err := f.AddAccount(f.ctx, NewAccount{Address: address.Address{Local: "grace", Domain: "example.com"}})
	if err != nil {
		t.Fatal(err)
	}
	_, one := f.send(NewOutgoing{Account: f.account, Content: f.spool("one"), Recipients: to("a@one.example", "b@one.example", "c@two.example")})
	refTwo, _ := f.spool("two").Ref()
	_, two := f.send(NewOutgoing{Account: grace, Content: f.spool("two"), Recipients: to("d@two.example")})
	f.send(NewOutgoing{Content: f.spool("three"), ForwardedFor: "info@example.com", Recipients: to("e@three.example")})
	_, done := f.send(NewOutgoing{Account: f.account, Content: f.spool("done"), Recipients: to("f@one.example")})
	f.finish(all(f.deliveries(done...)[0], Delivered, "250 ok"))
	later := func(id uint64) {
		a := all(f.deliveries(id)[0], Waiting, "451 later")
		a.Results[0].State, a.Next = Waiting, f.clock.Add(time.Hour)
		if len(a.Results) > 1 {
			a.Results[1].State, a.Results[1].Reply = Delivered, "250 ok"
		}
		f.finish(a)
	}
	later(one[0])
	later(two[0])

	const first, second, third = "1 ada@example.com | one.example 1 a@one.example 451 later | two.example 0 c@two.example ", "2 grace@example.com | two.example 1 d@two.example 451 later", "3  | three.example 0 e@three.example "
	f.sees("all", WaitingFilter{}, first, second, third)
	f.sees("one", WaitingFilter{ID: 2}, second)
	f.sees("finished", WaitingFilter{ID: 4})
	f.sees("of an account", WaitingFilter{Account: grace}, second)
	f.sees("for a domain", WaitingFilter{Domain: "two.example"}, "1 ada@example.com | two.example 0 c@two.example ", second)
	f.sees("both", WaitingFilter{Domain: "one.example", Account: grace})
	if list, err := f.WaitingMessages(f.ctx, WaitingFilter{}, 1, 1); err != nil || len(list) != 1 || list[0].ID != 2 {
		t.Errorf("the second page: %+v, %v", list, err)
	}
	messages, accounts, domains, err := f.WaitingTotals(f.ctx, 2)
	if got := fmt.Sprint(messages, accounts, domains, err); err != nil || messages != 3 || len(accounts) != 2 || accounts[0].Name != "ada@example.com" || accounts[0].Messages != 1 ||
		len(domains) != 2 || domains[0].Name != "two.example" || domains[0].Messages != 2 || domains[0].Oldest.IsZero() || domains[1].Name != "one.example" {
		t.Errorf("the totals: %s", got)
	}

	// Only what was tried before can be tried earlier.
	f.clock = f.clock.Add(time.Minute)
	var due []Due
	tell := func(list []Due) error { due = append(due, list...); return nil }
	if n, err := f.RetryWaiting(f.ctx, WaitingFilter{Domain: "two.example"}, tell); n != 1 || err != nil || len(due) != 1 || due[0].Delivery != two[0] || !due[0].At.Equal(f.clock.Truncate(time.Millisecond)) {
		t.Errorf("%d tried again: %v, %v", n, due, err)
	}
	if d := f.deliveries(two[0])[0]; !d.NextAttemptAt.Equal(f.clock.Truncate(time.Millisecond)) {
		t.Errorf("the next attempt is at %v", d.NextAttemptAt)
	}
	f.clock = f.clock.Add(time.Second)
	if n, err := f.RetryWaiting(f.ctx, WaitingFilter{ID: 2}, tell); n != 0 || err != nil {
		t.Errorf("it was due already: %d, %v", n, err)
	}
	tomorrow, _ := f.send(NewOutgoing{Content: f.spool("tomorrow"), Recipients: to("g@later.example"), SendAt: f.clock.Add(24 * time.Hour)})
	if n, err := f.RetryWaiting(f.ctx, WaitingFilter{ID: tomorrow}, tell); n != 0 || err != nil {
		t.Errorf("it must not go yet: %d, %v", n, err)
	}
	if n, err := f.RemoveWaiting(f.ctx, WaitingFilter{ID: tomorrow}); n != 1 || err != nil {
		t.Errorf("%d removed, %v", n, err)
	}
	broken := errors.New("no queue")
	if _, err := f.RetryWaiting(f.ctx, WaitingFilter{}, func([]Due) error { return broken }); !errors.Is(err, broken) {
		t.Errorf("got %v", err)
	}

	// Who has the message already keeps it, and for the others it stops.
	if n, err := f.RemoveWaiting(f.ctx, WaitingFilter{Domain: "two.example"}); n != 2 || err != nil {
		t.Errorf("%d removed, %v", n, err)
	}
	f.sees("after removing", WaitingFilter{}, "1 ada@example.com | one.example 1 a@one.example 451 later", third)
	if there, _ := f.blobRow(refTwo.ID); there {
		t.Error("the bytes of a removed message are still there")
	}
	if n, err := f.RemoveWaiting(f.ctx, WaitingFilter{Account: f.account}); n != 1 || err != nil {
		t.Errorf("%d removed, %v", n, err)
	}
	f.sees("after removing more", WaitingFilter{}, third)
	if list, err := f.WaitingMessages(f.ctx, WaitingFilter{}, 0, 1); err != nil || len(list) != 1 || list[0].ID != 3 {
		t.Errorf("finished messages take a place in the list: %+v, %v", list, err)
	}
	if n, err := f.RemoveWaiting(f.ctx, WaitingFilter{ID: 1}); n != 0 || err != nil {
		t.Errorf("%d removed again, %v", n, err)
	}
	var states string
	if err := f.db.QueryRow("SELECT " + f.dialect.GroupConcat("CONCAT(state, ' ', LEFT(reply, 9))", "id", ", ", false) + " FROM recipients").Scan(&states); err != nil ||
		states != "2 550 5.7.1, 1 250 ok, 2 550 5.7.1, 2 550 5.7.1, 0 , 1 250 ok, 2 550 5.7.1" {
		t.Errorf("the recipients: %s, %v", states, err)
	}
	// What was on its way at that moment changes nothing any more.
	f.finish(Attempt{Delivery: two[0], Outgoing: 2, Results: []RecipientResult{{Recipient: 4, State: Delivered, Reply: "250 too late"}}})
	if waits, err := f.Waits(f.ctx, two[0]); waits || err != nil {
		t.Errorf("it waits again, %v", err)
	}
}

// Many messages go in more than one group.
func TestRemoveManyWaiting(t *testing.T) {
	f := newFixture(t)
	for range waitingTogether + 50 {
		f.send(NewOutgoing{Account: f.account, Content: f.spool("the same for everybody"), Recipients: to("a@one.example")})
	}
	if _, err := f.db.Exec("UPDATE deliveries SET attempts = 1, next_attempt_at = ?", f.clock.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	due := 0
	if n, err := f.RetryWaiting(f.ctx, WaitingFilter{Account: f.account}, func(list []Due) error { due += len(list); return nil }); n != waitingTogether+50 || due != n || err != nil {
		t.Errorf("%d tried again with %d deliveries, %v", n, due, err)
	}
	if n, err := f.RemoveWaiting(f.ctx, WaitingFilter{Account: f.account}); n != waitingTogether+50 || err != nil {
		t.Errorf("%d removed, %v", n, err)
	}
	f.sees("after that", WaitingFilter{})
	var left int
	if err := f.db.QueryRow("SELECT COUNT(*) FROM outgoing WHERE finished_at IS NULL OR blob_hash IS NOT NULL").Scan(&left); err != nil || left != 0 {
		t.Errorf("%d are not finished, %v", left, err)
	}
}

func TestClaimDeliveries(t *testing.T) {
	f := newFixture(t)
	_, ids := f.send(NewOutgoing{Content: f.spool("a"), Recipients: to("a@one.example", "a@two.example", "a@three.example")})
	if _, err := f.db.Exec("UPDATE deliveries SET next_attempt_at = ?, check_at = ? WHERE id = ?", f.clock.Add(time.Hour), f.clock.Add(2*time.Hour), ids[1]); err != nil {
		t.Fatal(err)
	}
	if got, err := f.ClaimDeliveries(f.ctx, ids); err != nil || !slices.Equal(got, []uint64{ids[0], ids[2]}) {
		t.Errorf("got %v and %v", got, err)
	}
	if got, err := f.ClaimDeliveries(f.ctx, ids); err != nil || len(got) != 0 {
		t.Errorf("claimed twice: %v, %v", got, err)
	}
	if err := f.UnclaimDelivery(f.ctx, Due{ids[0], f.clock}); err != nil {
		t.Fatal(err)
	}
	if got, err := f.ClaimDeliveries(f.ctx, ids); err != nil || !slices.Equal(got, ids[:1]) {
		t.Errorf("got %v and %v", got, err)
	}
	// When the server that has them stops, they are not lost.
	f.clock = f.clock.Add(claimFor + checkAfter)
	if due, err := f.LostDeliveries(f.ctx, 10); err != nil || len(due) != 2 {
		t.Errorf("lost: %v, %v", due, err)
	}
}
