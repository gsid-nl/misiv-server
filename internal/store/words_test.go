// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

package store

import (
	"errors"
	"fmt"
	"math/rand/v2"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

// indexer makes an index of every new message at once.
func (f *fixture) indexer() *Indexer {
	x := f.NewIndexer(func(err error) { f.t.Errorf("a message cannot be read: %v", err) })
	x.from = 1
	return x
}

// segments gives how many messages are in each segment of an account.
func (f *fixture) segments(account uint64) (counts []int) {
	for _, g := range must(segmentsOf(f.ctx, f.db, account)) {
		counts = append(counts, g.messages)
	}
	return counts
}

func (f *fixture) count(query string, args ...any) (n int) {
	f.t.Helper()
	if err := f.db.QueryRowContext(f.ctx, query, args...).Scan(&n); err != nil {
		f.t.Fatal(err)
	}
	return n
}

// find gives the messages with a filter.
func (f *fixture) find(account uint64, filter Filter) []uint64 {
	f.t.Helper()
	result, err := f.Query(f.ctx, account, Query{Filter: filter, Limit: 1000})
	if err != nil {
		f.t.Fatal(err)
	}
	slices.Sort(result.IDs)
	return result.IDs
}

func TestIndexer(t *testing.T) {
	f := newFixture(t)
	x := f.indexer()
	archive := f.mailbox(f.account, RoleArchive)
	body := func(i int) string {
		return fmt.Sprintf("Subject: subject%d\nFrom: Ada <ada@example.com>\n\nHello everybody, this is number%d.\n", i, i)
	}
	var ids []uint64
	for i := range 40 {
		ids = append(ids, f.add(f.account, f.put(body(i)), f.inbox))
	}
	x.from, x.atOnce = 50, 16
	must(0, x.Run(f.ctx))
	if got := f.segments(f.account); got != nil {
		t.Errorf("segments of %v messages, for so few", got)
	}
	x.from = 1
	x.seen = map[uint64]uint64{}
	must(0, x.Run(f.ctx))
	if got := f.segments(f.account); !slices.Equal(got, []int{40}) {
		t.Errorf("segments of %v messages", got)
	}
	check := func(text string, want ...uint64) {
		t.Helper()
		if got := f.find(f.account, Condition{Body: text}); !slices.Equal(got, want) {
			t.Errorf("%q finds %v, want %v", text, got, want)
		}
	}
	check("number7", ids[7])
	check("umber3", append([]uint64{ids[3]}, ids[30:40]...)...)
	check(`"this is number7."`, ids[7])
	check(`"this number7"`)
	check("number7 EVERYBODY", ids[7])
	check("subject7")

	// New ones are found before they are in the index.
	ids = append(ids, f.add(f.account, f.put(body(77)), f.inbox))
	check("number7", ids[7], ids[40])
	must(0, x.Run(f.ctx))
	if got := f.segments(f.account); !slices.Equal(got, []int{40, 1}) {
		t.Errorf("segments of %v messages", got)
	}
	check("number7", ids[7], ids[40])
	f.add(f.account, f.put(body(90)), f.inbox)
	must(0, x.Run(f.ctx))
	if got := f.segments(f.account); !slices.Equal(got, []int{40, 2}) {
		t.Errorf("segments of %v messages", got)
	}

	// One that had \Deleted while the index was made.
	list := must(f.MailboxMessages(f.ctx, f.account, archive, AllUIDs, false, FlagsOnly, 10))
	if len(list) != 0 {
		t.Fatalf("%d in the archive", len(list))
	}
	back := f.add(f.account, f.put(body(100)), archive)
	must(f.ChangeMailboxFlags(f.ctx, f.account, archive, AllUIDs, MailboxFlags{AddDeleted: true}))
	check("number100")
	must(0, x.Run(f.ctx))
	must(f.ChangeMailboxFlags(f.ctx, f.account, archive, AllUIDs, MailboxFlags{RemoveDeleted: true}))
	check("number100", back)

	// The words of what is gone go as well.
	must(f.DestroyMessages(f.ctx, f.account, ids[:35]))
	check("number7", ids[40])
	must(0, x.Run(f.ctx))
	if got := f.segments(f.account); !slices.Equal(got, []int{8}) {
		t.Errorf("segments of %v messages, when most are gone", got)
	}
	check("number7", ids[40])
	if n := f.count("SELECT COUNT(*) FROM word_pages WHERE words LIKE '%number12%'"); n != 0 {
		t.Error("the words of a message that is gone are still there")
	}

	// Another account finds nothing, and has its own.
	other := f.addAccount("grace@example.com", 0)
	if got := f.find(other, Condition{Body: "everybody"}); len(got) != 0 {
		t.Errorf("another account finds %v", got)
	}
	if err := f.RemoveAccount(f.ctx, f.account); err != nil {
		t.Fatal(err)
	}
	for worked := true; worked; {
		worked = must(f.EmptyRemovedAccount(f.ctx))
	}
	if n := f.count("SELECT (SELECT COUNT(*) FROM word_segments) + (SELECT COUNT(*) FROM word_pages)"); n != 0 {
		t.Errorf("%d rows left of an account that is gone", n)
	}
}

// TestIndexersTogether has several servers make the index while messages come in and go, and
// others search.
func TestIndexersTogether(t *testing.T) {
	f := newFixture(t)
	var ids []uint64
	var mu sync.Mutex
	stop := make(chan struct{})
	var work, adding sync.WaitGroup
	for range 3 {
		work.Go(func() {
			x := f.indexer()
			x.atOnce = 5
			for {
				select {
				case <-stop:
					return
				default:
				}
				if err := x.Run(f.ctx); err != nil {
					t.Errorf("making the index: %v", err)
					return
				}
			}
		})
		work.Go(func() {
			for {
				select {
				case <-stop:
					return
				default:
				}
				// Nothing is missing of what was there before.
				mu.Lock()
				want := slices.Clone(ids)
				mu.Unlock()
				got := f.find(f.account, Condition{Body: "everybody"})
				for _, id := range want {
					if !slices.Contains(got, id) {
						t.Errorf("message %d is not found", id)
						return
					}
				}
			}
		})
	}
	for w := range 2 {
		adding.Go(func() {
			for i := range 60 {
				id := f.add(f.account, f.put(fmt.Sprintf("Subject: x\n\nHello everybody %d %d\n", w, i)), f.inbox)
				if i%3 == 0 {
					must(f.DestroyMessages(f.ctx, f.account, []uint64{id}))
					continue
				}
				mu.Lock()
				ids = append(ids, id)
				mu.Unlock()
			}
		})
	}
	adding.Wait()
	close(stop)
	work.Wait()
	must(0, f.indexer().Run(f.ctx))
	if got := f.find(f.account, Condition{Body: "everybody"}); len(got) != len(ids) {
		t.Errorf("%d messages found of %d", len(got), len(ids))
	}
	if n := f.count("SELECT COUNT(*) FROM word_segments WHERE making IS NOT NULL"); n != 0 {
		t.Errorf("%d segments are not ready", n)
	}
	for _, g := range must(segmentsOf(f.ctx, f.db, f.account)) {
		if all := must(g.messageIDs()); !slices.IsSorted(all) || len(slices.Compact(all)) != g.messages {
			t.Errorf("a segment has messages %v", all)
		}
	}
}

// TestIndexerStopped: what a server did not finish is not used, and does not keep others from it
// for ever.
func TestIndexerStopped(t *testing.T) {
	f := newFixture(t)
	id := f.add(f.account, f.put("Subject: x\n\nhello\n"), f.inbox)
	if _, _, err := f.begin(f.ctx, f.account); err != nil {
		t.Fatal(err)
	}
	if _, _, err := f.begin(f.ctx, f.account); !errors.Is(err, errBusy) {
		t.Errorf("two at once: %v", err)
	}
	x := f.indexer()
	must(0, x.Run(f.ctx))
	if got := f.segments(f.account); got != nil {
		t.Errorf("segments of %v messages", got)
	}
	f.clock = f.clock.Add(makingMax + time.Second)
	must(0, x.Run(f.ctx))
	if got := f.segments(f.account); !slices.Equal(got, []int{1}) {
		t.Errorf("segments of %v messages after a while", got)
	}
	if got := f.find(f.account, Condition{Body: "hello"}); !slices.Equal(got, []uint64{id}) {
		t.Errorf("found %v", got)
	}
}

// TestQueryTexts compares searches with the index and without it, in all ways that a filter can
// look for a text.
func TestQueryTexts(t *testing.T) {
	f := newFixture(t)
	random := rand.New(rand.NewPCG(5, 6))
	pick := func(list ...string) string { return list[random.IntN(len(list))] }
	archive := f.mailbox(f.account, RoleArchive)
	word := func() string {
		return pick("lunch", "Café", "50%", "a_b", "ÉTÉ", "plan", "unch", "a", "東京都", "ada@example.com", "c++", `"lunch plan"`, `"ch  pl"`, "example", "grace")
	}
	const messages = 100
	for range messages {
		mailbox := f.inbox
		if random.IntN(3) == 0 {
			mailbox = archive
		}
		f.add(f.account, f.put(fmt.Sprintf("From: %s <%s@example.com>\nSubject: %s\n%s: %s\nContent-Type: text/%s; charset=utf-8\n\n%s <b>%s</b>\n%s\n",
			pick("Ada", "Grace"), pick("ada", "grace"), strings.Trim(word(), `"`), pick("To", "Cc", "X-Word", "Comments"), strings.Trim(word(), `"`), pick("plain", "html"),
			strings.Trim(word(), `"`), strings.Trim(word(), `"`), strings.Trim(word(), `"`))), mailbox)
	}
	var filters []Filter
	for range 250 {
		condition := func() Condition {
			var c Condition
			if random.IntN(2) == 0 {
				c.Mailbox = f.inbox
			}
			for _, field := range []*string{&c.Text, &c.Body, &c.From, &c.To, &c.Cc, &c.Subject} {
				if random.IntN(4) == 0 {
					*field = word()
				}
			}
			if random.IntN(4) == 0 {
				c.Text += " " + word()
			}
			if random.IntN(4) == 0 {
				c.Header, c.HeaderText = pick("Subject", "from", "X-Word", "Comments", "Message-ID", "Nothing"), strings.Trim(pick("", word()), `"`)
			}
			return c
		}
		var filter Filter = condition()
		if random.IntN(2) == 0 {
			filter = Operator{Name: pick("AND", "OR", "NOT"), Filters: []Filter{filter, condition()}}
		}
		filters = append(filters, filter)
	}
	want := make([][]uint64, len(filters))
	some := 0
	for i, filter := range filters {
		if want[i] = f.find(f.account, filter); len(want[i]) > 0 && len(want[i]) < messages {
			some++
		}
	}
	if some < 80 {
		t.Errorf("only %d searches found some of the messages", some)
	}
	check := func(when string) {
		t.Helper()
		for i, filter := range filters {
			if got := f.find(f.account, filter); !slices.Equal(got, want[i]) {
				t.Fatalf("%s: %+v finds %v, want %v", when, filter, got, want[i])
			}
		}
	}
	// A part of them in the index, and then all.
	x := f.indexer()
	x.atOnce = 37
	if err := x.add(f.ctx, f.account, 0); err != nil {
		t.Fatal(err)
	}
	if got := f.segments(f.account); !slices.Equal(got, []int{37}) {
		t.Errorf("segments of %v messages", got)
	}
	check("a part")
	must(0, x.Run(f.ctx))
	check("all")
}

// TestEmptySegment: the messages of a segment can all go while it is made, and it is ready
// without them.
func TestEmptySegment(t *testing.T) {
	f := newFixture(t)
	m, end, err := f.begin(f.ctx, f.account)
	if err != nil {
		t.Fatal(err)
	}
	defer end()
	if err := m.ready(f.ctx, 0, 0, nil, nil); err != nil {
		t.Fatal(err)
	}
}
