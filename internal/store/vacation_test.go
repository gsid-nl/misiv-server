// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

package store

import (
	"errors"
	"io"
	"reflect"
	"slices"
	"testing"
	"time"
)

func TestVacation(t *testing.T) {
	f := newFixture(t)
	grace := f.addAccount("grace@example.com", 0)
	if v := must(f.Vacation(f.ctx, f.account)); v != (Vacation{}) {
		t.Errorf("at first: %+v", v)
	}
	subject, text := "Away", "Back on Monday"
	want := Vacation{Enabled: true, From: f.clock.Truncate(time.Second), Subject: &subject, Text: &text}
	before := must(f.State(f.ctx, f.account))
	if err := f.SetVacation(f.ctx, f.account, want); err != nil {
		t.Fatal(err)
	}
	if got := must(f.Vacation(f.ctx, f.account)); !reflect.DeepEqual(got, want) {
		t.Errorf("got %+v, want %+v", got, want)
	}
	if _, kinds, err := f.ChangedSince(f.ctx, f.account, before); err != nil || !slices.Equal(kinds, []Kind{KindVacation}) {
		t.Errorf("changed: %v %v", kinds, err)
	}

	// Only who is away has messages to answer, and only those in the inbox.
	both := must(f.Route(f.ctx, f.address("ada+x@example.com"), 0, false))
	both.Add(must(f.Route(f.ctx, f.address("grace@example.com"), 0, false)))
	if !slices.Equal(both.Accounts, []uint64{f.account, grace}) || !slices.Equal(both.Away, []uint64{f.account}) {
		t.Fatalf("route %+v", both)
	}
	deliver := func(route Route, role, body string, at time.Time) {
		t.Helper()
		if _, err := f.Deliver(f.ctx, route, role, f.spool(body), at, nil); err != nil {
			t.Fatal(err)
		}
	}
	var failed error
	answer := func() (contents []string) {
		t.Helper()
		for {
			worked, err := f.AnswerOne(f.ctx, func(m MessageWhileAway) error {
				if m.Account != f.account || *m.Text != text {
					t.Errorf("%+v", m)
				}
				contents = append(contents, string(must(io.ReadAll(m.Content))))
				return failed
			})
			if !errors.Is(err, failed) || worked && err != nil {
				t.Fatal(worked, err)
			}
			if !worked {
				return contents
			}
		}
	}
	one := must(f.Route(f.ctx, f.address("ada@example.com"), 0, false))
	deliver(both, RoleInbox, "for both", f.clock)
	deliver(one, RoleInbox, "for ada", f.clock)
	deliver(one, RoleJunk, "spam", f.clock)
	deliver(one, RoleInbox, "too early", f.clock.Add(-time.Hour))
	noAnswer := one
	noAnswer.Away = nil
	deliver(noAnswer, RoleInbox, "forged", f.clock)
	failed = errors.New("later")
	if got := answer(); !slices.Equal(got, []string{"for both"}) {
		t.Errorf("the first time: %q", got)
	}
	failed = nil
	if got := answer(); !slices.Equal(got, []string{"for both", "for ada"}) {
		t.Errorf("got %q", got)
	}

	// A message that is gone, and who is back.
	gone := f.deliver("Subject: gone\n\n")
	if _, err := f.db.Exec("INSERT INTO vacation_messages (message_id, account_id) VALUES (?, ?)", gone.ID, f.account); err != nil {
		t.Fatal(err)
	}
	must(f.DestroyMessages(f.ctx, f.account, []uint64{gone.ID}))
	deliver(one, RoleInbox, "just before", f.clock)
	want.To = f.clock
	if err := f.SetVacation(f.ctx, f.account, want); err != nil {
		t.Fatal(err)
	}
	if got := answer(); len(got) > 0 {
		t.Errorf("after the end: %q", got)
	}
	deliver(one, RoleInbox, "just before", f.clock)
	want.Enabled, want.To = false, time.Time{}
	if err := f.SetVacation(f.ctx, f.account, want); err != nil {
		t.Fatal(err)
	}
	if got := answer(); len(got) > 0 || f.count("SELECT COUNT(*) FROM vacation_messages") > 0 {
		t.Errorf("not away: %q", got)
	}
	if route := must(f.Route(f.ctx, f.address("ada@example.com"), 0, false)); len(route.Away) > 0 {
		t.Errorf("route %+v", route)
	}
}

func TestFirstAnswer(t *testing.T) {
	f := newFixture(t)
	grace := f.addAccount("grace@example.com", 0)
	first := func(account uint64, sender string) bool {
		t.Helper()
		return must(f.FirstAnswer(f.ctx, account, sender))
	}
	if !first(f.account, "bob@example.org") || first(f.account, "bob@example.org") || !first(f.account, "Bob@example.org") || !first(grace, "bob@example.org") {
		t.Error("everybody has an answer of everybody once")
	}
	f.clock = f.clock.Add(answerAgain - time.Second)
	if first(f.account, "bob@example.org") {
		t.Error("another one within a week")
	}
	f.clock = f.clock.Add(time.Second)
	if !first(f.account, "bob@example.org") || first(f.account, "bob@example.org") {
		t.Error("after a week it is once again")
	}
	if err := f.ForgetAnswer(f.ctx, f.account, "bob@example.org"); err != nil || !first(f.account, "bob@example.org") {
		t.Errorf("it was not sent: %v", err)
	}
	if err := f.RemoveOldAnswers(f.ctx); err != nil || f.count("SELECT COUNT(*) FROM vacation_answers") != 1 {
		t.Errorf("old ones: %v, %d", err, f.count("SELECT COUNT(*) FROM vacation_answers"))
	}
	// Another answer is for everybody.
	if err := f.SetVacation(f.ctx, f.account, Vacation{Enabled: true}); err != nil || !first(f.account, "bob@example.org") {
		t.Errorf("a new answer: %v", err)
	}
}
