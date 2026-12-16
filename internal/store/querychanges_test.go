// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

package store

import (
	"errors"
	"fmt"
	"math/rand/v2"
	"slices"
	"testing"
	"time"

	"github.com/gsid-nl/misiv-server/internal/uidset"
)

// follow does what a client does with the changes: it takes out what was removed, and puts in what
// was added. What comes after the end of its list it does not have yet.
func follow(list []uint64, c QueryChanges) []uint64 {
	list = slices.DeleteFunc(slices.Clone(list), func(id uint64) bool { return slices.Contains(c.Removed, id) })
	for _, a := range c.Added {
		if a.Index <= len(list) {
			list = slices.Insert(list, a.Index, a.ID)
		}
	}
	return list
}

// TestQueryChanges does all kinds of things with messages, and has somebody with an old result of
// a query get the new one out of the changes.
func TestQueryChanges(t *testing.T) {
	f := newFixture(t)
	random := rand.New(rand.NewPCG(7, 8))
	archive, project := f.mailbox(f.account, RoleArchive), must(f.AddMailbox(f.ctx, f.account, NewMailbox{Name: "project"}))
	has := true
	queries := map[string]Query{
		"all":              {},
		"inbox":            {Filter: Condition{Mailbox: f.inbox}},
		"inbox, threads":   {Filter: Condition{Mailbox: f.inbox}, CollapseThreads: true},
		"project, oldest":  {Filter: Condition{Mailbox: project}, Sort: []SortKey{{By: "receivedAt"}}},
		"not in the inbox": {Filter: Condition{NotMailboxes: []uint64{f.inbox}}},
		"not read":         {Filter: Condition{NotKeyword: "$seen"}, Sort: []SortKey{{By: "subject"}}},
		"read last":        {Sort: []SortKey{{By: "hasKeyword", Keyword: "$seen"}, {By: "size"}}},
		"threads":          {CollapseThreads: true, Sort: []SortKey{{By: "from"}}},
		"all read":         {Filter: Condition{AllInThreadHave: "$seen"}},
		"one read":         {Filter: Operator{"AND", []Filter{Condition{Mailbox: f.inbox}, Operator{"NOT", []Filter{Condition{SomeInThreadHave: "$seen"}}}}}, CollapseThreads: true},
		"words":            {Filter: Condition{Text: "green"}},
		"old":              {Filter: Operator{"OR", []Filter{Condition{Before: f.clock.Add(30 * time.Minute)}, Condition{HasAttachment: &has}}}, Sort: []SortKey{{By: "size", Descending: true}}},
		"no mailbox":       {Filter: Condition{Mailbox: 999}},
	}
	// What somebody who asked for it then has of each query.
	type result struct {
		state State
		ids   map[string][]uint64
	}
	ask := func(q Query) []uint64 {
		q.Limit = 1000
		found, err := f.Query(f.ctx, f.account, q)
		if err != nil && !errors.Is(err, ErrNotFound) {
			t.Fatal(err)
		}
		return found.IDs
	}
	results := []result{}
	mailboxes := []uint64{f.inbox, archive, project}
	changes, same := 0, 0
	for step := range 60 {
		for range random.IntN(4) {
			ids := ask(Query{})
			some := func() (list []uint64) {
				for range min(len(ids), 1+random.IntN(3)) {
					if id := ids[random.IntN(len(ids))]; !slices.Contains(list, id) {
						list = append(list, id)
					}
				}
				return list
			}
			mailbox := mailboxes[random.IntN(len(mailboxes))]
			switch random.IntN(9) {
			case 0, 1, 2:
				f.clock = f.clock.Add(time.Duration(random.IntN(5)-1) * time.Minute)
				// Two messages are in the same thread when they have the same reference and subject.
				thread := random.IntN(8)
				f.deliver(fmt.Sprintf("From: p%d@example.org\nSubject: s%d\nMessage-ID: <%d-%d>\nReferences: <t%d>\n\n%s\n", random.IntN(5), thread%5, step, changes, thread,
					[]string{"red", "green", "a longer text that is blue"}[random.IntN(3)]))
			case 3, 4:
				change := FlagChange{Add: Seen}
				if random.IntN(2) == 0 {
					change = FlagChange{Remove: Seen}
				}
				if err := f.ChangeFlags(f.ctx, f.account, some(), change); err != nil {
					t.Fatal(err)
				}
			case 5:
				var updates []Update
				for _, id := range some() {
					updates = append(updates, Update{ID: id, AddMailboxes: []uint64{mailbox}, ReplaceMailboxes: random.IntN(2) == 0})
				}
				f.update(updates...)
			case 6:
				if random.IntN(3) == 0 {
					must(f.DestroyMessages(f.ctx, f.account, some()))
				}
			case 7, 8:
				// In IMAP, where a message can come back.
				if opened := must(f.OpenMailbox(f.ctx, f.account, mailbox)); opened.UIDs.Len() > 0 {
					all := slices.Collect(opened.UIDs.All())
					var uids uidset.Set
					for range 2 {
						uids.Add(all[random.IntN(len(all))])
					}
					must(f.ChangeMailboxFlags(f.ctx, f.account, mailbox, uids, MailboxFlags{AddDeleted: random.IntN(2) == 0, RemoveDeleted: true}))
				}
			}
			changes++
		}
		if step == 45 {
			if err := f.DestroyMailbox(f.ctx, f.account, project, true); err != nil {
				t.Fatal(err)
			}
			mailboxes = mailboxes[:2]
		}
		now := result{must(f.State(f.ctx, f.account)), map[string][]uint64{}}
		for name, q := range queries {
			now.ids[name] = ask(q)
		}
		results = append(results, now)
		for _, old := range []result{now, results[max(0, len(results)-2)], results[max(0, len(results)-1-random.IntN(5))], results[random.IntN(len(results))]} {
			for name, q := range queries {
				q.CountTotal = true
				c, err := f.QueryChanges(f.ctx, f.account, q, old.state, 0, 1000)
				want := now.ids[name]
				if got := follow(old.ids[name], c); err != nil || !slices.Equal(got, want) || c.Total != len(want) || c.State != now.state {
					t.Fatalf("step %d, %s, from %v to %v: %v\n%v and then %+v\nis  %v\nnot %v", step, name, old.state, now.state, err, old.ids[name], c, got, want)
				}
				if old.state == now.state && len(c.Removed)+len(c.Added) > 0 {
					t.Errorf("%s: %+v, and nothing changed", name, c)
				}
				// Somebody with only the start of it. When the result depends on what can change, all of it
				// is given.
				if len(old.ids[name]) == 0 {
					continue
				}
				some := old.ids[name][:1+random.IntN(len(old.ids[name]))]
				part := must(f.QueryChanges(f.ctx, f.account, q, old.state, some[len(some)-1], 1000))
				if got := follow(some, part); !slices.Equal(got, want[:min(len(got), len(want))]) {
					t.Fatalf("step %d, %s, from %v to %v: the first %v and then %+v\nis  %v\nnot %v", step, name, old.state, now.state, some, part, got, want)
				}
				if len(part.Added) < len(c.Added) {
					same++
				}
			}
		}
	}
	if len(ask(Query{})) < 10 || same == 0 {
		t.Errorf("%d messages are left, and %d times something was left out after the last one", len(ask(Query{})), same)
	}
}

func TestQueryChangesErrors(t *testing.T) {
	f := newFixture(t)
	start := must(f.State(f.ctx, f.account))
	a, b := f.deliver("Subject: a\n\n"), f.deliver("Subject: b\n\n")
	now := must(f.State(f.ctx, f.account))
	for _, state := range []State{{ModSeq: now.ModSeq + 1}, {ModSeq: start.ModSeq, Until: now.ModSeq}} {
		if _, err := f.QueryChanges(f.ctx, f.account, Query{}, state, 0, 10); !errors.Is(err, ErrInvalid) {
			t.Errorf("state %v: %v", state, err)
		}
	}
	if c, err := f.QueryChanges(f.ctx, f.account, Query{}, start, 0, 2); err != nil || !slices.Equal(c.Added, []Placed{{b.ID, 0}, {a.ID, 1}}) || len(c.Removed) > 0 {
		t.Errorf("as many as there can be: %+v %v", c, err)
	}
	if _, err := f.QueryChanges(f.ctx, f.account, Query{}, start, 0, 1); !errors.Is(err, ErrManyChanges) {
		t.Errorf("more than there can be: %v", err)
	}
	// Flags are in neither of these, so only the second looks at them.
	if err := f.ChangeFlags(f.ctx, f.account, []uint64{a.ID}, FlagChange{Add: Seen}); err != nil {
		t.Fatal(err)
	}
	if c, err := f.QueryChanges(f.ctx, f.account, Query{Filter: Condition{Subject: "a"}}, now, 0, 10); err != nil || len(c.Added)+len(c.Removed) > 0 {
		t.Errorf("flags, for a subject: %+v %v", c, err)
	}
	if c, err := f.QueryChanges(f.ctx, f.account, Query{Filter: Condition{HasKeyword: "$seen"}}, now, 0, 10); err != nil || !slices.Equal(c.Added, []Placed{{a.ID, 0}}) || !slices.Equal(c.Removed, []uint64{a.ID}) {
		t.Errorf("flags, for what is read: %+v %v", c, err)
	}
	// Of somebody else there is nothing.
	if c, err := f.QueryChanges(f.ctx, f.addAccount("grace@example.com", 0), Query{}, State{}, 0, 10); err != nil || len(c.Added)+len(c.Removed) > 0 {
		t.Errorf("somebody else: %+v %v", c, err)
	}
}

// TestSteady reads an account that changes meanwhile.
func TestSteady(t *testing.T) {
	f := newFixture(t)
	for _, test := range []struct {
		changes, reads int
		steady         bool
	}{{0, 1, true}, {1, 2, true}, {3, 4, true}, {4, 4, false}, {9, 4, false}} {
		reads := 0
		var last State
		now, steady, err := f.Steady(f.ctx, f.account, func(now State) error {
			last = must(f.State(f.ctx, f.account))
			if now != last {
				t.Errorf("read with %v at %v", now, last)
			}
			if reads++; reads <= test.changes {
				f.deliver("Subject: a\n\n")
			}
			return nil
		})
		if err != nil || steady != test.steady || reads != test.reads || steady && now != last {
			t.Errorf("%d changes: %v %v %v after %d times", test.changes, now, steady, err, reads)
		}
	}
	if _, _, err := f.Steady(f.ctx, f.account, func(State) error { return ErrTooLate }); !errors.Is(err, ErrTooLate) {
		t.Error(err)
	}
	if _, _, err := f.Steady(f.ctx, 999, func(State) error { return nil }); !errors.Is(err, ErrNotFound) {
		t.Error(err)
	}
}
