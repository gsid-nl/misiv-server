// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

package store

import (
	"errors"
	"fmt"
	"slices"
	"testing"
	"time"

	"github.com/gsid-nl/misiv-server/internal/uidset"
)

func TestForgetOldHistory(t *testing.T) {
	marks, rows := markTogether, forgetTogether
	markTogether, forgetTogether = 1, 2
	defer func() { markTogether, forgetTogether = marks, rows }()
	f := newFixture(t)
	grace := f.addAccount("grace@example.com", 0)
	f.add(grace, f.put("Subject: a\r\n\r\n"), f.mailbox(grace, RoleInbox))
	var ids []uint64
	for i := range 12 {
		ids = append(ids, f.add(f.account, f.put(fmt.Sprintf("Subject: %d\r\n\r\n", i)), f.inbox))
	}
	day := func(n int, after time.Duration) {
		f.clock = time.Date(2026, 12, 15+n, 12, 0, 0, 0, time.UTC).Add(after)
	}
	run := func() {
		t.Helper()
		if err := errors.Join(f.MarkHistory(f.ctx), f.ForgetOldHistory(f.ctx)); err != nil {
			t.Fatal(err)
		}
	}
	// sizes are the rows of the marks, of what was destroyed, and of the UIDs, one by one and together.
	sizes := func(what string, want ...int) {
		t.Helper()
		var got []int
		for _, table := range []string{"history_marks", "destroyed", "expunged_uids", "expunged_sets"} {
			got = append(got, f.count("SELECT COUNT(*) FROM "+table))
		}
		if !slices.Equal(got, want) {
			t.Errorf("%s: got %v, expected %v", what, got, want)
		}
	}
	destroyed := func(since State, want ...uint64) {
		t.Helper()
		c, err := f.Changes(f.ctx, f.account, KindMessage, since, 100)
		if err != nil || !slices.Equal(c.Destroyed, want) {
			t.Errorf("since %s got %v, %v, expected %v", since, c.Destroyed, err, want)
		}
	}
	tooOld := func(since State) {
		t.Helper()
		for _, kind := range []Kind{KindMessage, KindMailbox, KindThread} {
			if _, err := f.Changes(f.ctx, f.account, kind, since, 100); !errors.Is(err, ErrInvalid) {
				t.Errorf("%s since %s: %v", kind, since, err)
			}
		}
		if _, err := f.QueryChanges(f.ctx, f.account, Query{}, since, 0, 100); !errors.Is(err, ErrInvalid) {
			t.Errorf("a query since %s: %v", since, err)
		}
		if _, kinds, err := f.ChangedSince(f.ctx, f.account, since); err != nil || !slices.Contains(kinds, KindMailbox) || !slices.Contains(kinds, KindIdentity) || slices.Contains(kinds, KindVacation) {
			t.Errorf("changed since %s: %v, %v", since, kinds, err)
		}
	}
	highest := func() uint64 { t.Helper(); return must(f.HighestModSeq(f.ctx, f.account, f.inbox)) }

	first, away, awayToo := must(f.State(f.ctx, f.account)), f.open(f.inbox), f.open(f.inbox)
	f.remove(f.inbox, 1, 2, 4, 5, 7)
	second := must(f.State(f.ctx, f.account))
	run()
	day(1, 0)
	f.remove(f.inbox, 11) // marked with the next ones, a week later
	run()
	sizes("marked once", 1, 6, 6, 0)
	day(8, 0)
	f.remove(f.inbox, 3, 9)
	third := must(f.State(f.ctx, f.account))
	run()
	sizes("marked again", 2, 8, 8, 0)
	day(90, -time.Second)
	run()
	sizes("a second early", 2, 8, 8, 0)
	destroyed(first, ids[0], ids[1], ids[2], ids[3], ids[4], ids[6], ids[8], ids[10])

	// First nobody can use it any more, and then it goes. Grace destroyed nothing, so nothing changes.
	before := highest()
	day(90, 0)
	run()
	sizes("refused", 2, 8, 3, 1)
	tooOld(first)
	destroyed(second, ids[2], ids[8], ids[10])
	run()
	sizes("not at once", 2, 8, 3, 1)
	day(90, refuseFirst)
	run()
	sizes("gone", 1, 3, 3, 1)
	tooOld(first)
	destroyed(second, ids[2], ids[8], ids[10])
	destroyed(third)
	if c, err := f.Changes(f.ctx, grace, KindMessage, State{}, 100); err != nil || len(c.Created) != 1 {
		t.Errorf("grace: %+v, %v", c, err)
	}

	// IMAP goes on from any state.
	away.look()
	if got := highest(); got != before {
		t.Errorf("the highest MODSEQ was %d and is %d", before, got)
	}
	f.remove(f.inbox, 6)
	away.look()
	if got := must(f.OpenMailbox(f.ctx, f.account, f.inbox)).UIDs.String(); got != "8,10,12" {
		t.Errorf("the mailbox has %s", got)
	}
	before = highest()
	day(180, 0)
	run()
	day(180, refuseFirst)
	run()
	day(190, 0)
	run()
	day(280, 0)
	run()
	day(280, refuseFirst)
	run()
	sizes("all of it", 0, 0, 0, 1)
	if got := highest(); got != before {
		t.Errorf("at the end the highest MODSEQ was %d and is %d", before, got)
	}
	awayToo.look()
	f.open(f.inbox).look()
	destroyed(must(f.State(f.ctx, f.account)))

	// With the account goes the rest.
	f.remove(f.inbox, 8)
	run()
	if err := f.RemoveAccount(f.ctx, f.account); err != nil {
		t.Fatal(err)
	}
	run()
	for must(f.EmptyRemovedAccount(f.ctx)) {
	}
	sizes("the account is gone", 0, 0, 0, 0)
}

// A message that went to another mailbox is not destroyed, but its UID is gone, and it needs a mark
// too. So does every other account.
func TestForgetMoved(t *testing.T) {
	marks := markTogether
	markTogether = 1
	defer func() { markTogether = marks }()
	f := newFixture(t)
	grace := f.addAccount("grace@example.com", 0)
	inbox, archive := f.mailbox(grace, RoleInbox), f.mailbox(grace, RoleArchive)
	f.add(grace, f.put("Subject: a\r\n\r\n"), inbox)
	f.add(f.account, f.put("Subject: b\r\n\r\n"), f.inbox)
	f.remove(f.inbox, 1)
	if _, err := f.CopyMessages(f.ctx, grace, inbox, uidset.Set{{First: 1, Last: 1}}, archive, true); err != nil {
		t.Fatal(err)
	}
	before := must(f.State(f.ctx, grace))
	if err := f.MarkHistory(f.ctx); err != nil {
		t.Fatal(err)
	}
	if n := f.count("SELECT COUNT(*) FROM history_marks"); n != 2 {
		t.Errorf("%d marks", n)
	}
	f.clock = f.clock.Add(keepHistory)
	if err := f.ForgetOldHistory(f.ctx); err != nil {
		t.Fatal(err)
	}
	if n := f.count("SELECT COUNT(*) FROM expunged_uids e JOIN mailboxes b ON b.id = e.mailbox_id WHERE b.account_id = ?", grace); n != 0 {
		t.Errorf("grace has %d expunged UIDs", n)
	}
	if c, err := f.Changes(f.ctx, grace, KindMessage, before, 10); err != nil || len(c.Updated)+len(c.Created)+len(c.Destroyed) > 0 {
		t.Errorf("grace can not go on: %+v, %v", c, err)
	}
	if got := must(f.OpenMailbox(f.ctx, grace, inbox)); got.UIDs.Len() != 0 || got.UIDNext != 2 {
		t.Errorf("the inbox of grace opens with %s", got.UIDs)
	}
}
