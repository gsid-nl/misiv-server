// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

package store

import (
	"fmt"
	"math/rand/v2"
	"strings"
	"testing"
	"time"

	"github.com/gsid-nl/misiv-server/internal/uidset"
)

// The tests do not have 1000 messages to look at, and have to go through them in parts as well.
func init() { searchAtOnce = 70 }

func TestFoldText(t *testing.T) {
	for in, want := range map[string]string{
		"": "", "a b": "a b", "Één\r\n  twee\tdrie ": "een twee drie ", " x": " x", "a\nb": "a b", "a  b  c": "a b c", "\xff": "�",
	} {
		if got := foldText(in); got != want {
			t.Errorf("%q is %q, not %q", in, got, want)
		}
	}
}

// What the database says for certain has to be the same as what is seen in the messages
// themselves, and it may not leave out one that fits.
func TestSearchMailbox(t *testing.T) {
	f := newFixture(t)
	random := rand.New(rand.NewPCG(3, 4))
	pick := func(list ...string) string { return list[random.IntN(len(list))] }
	word := func() string {
		return pick("lunch", "Café", "50%", "a_b", "ÉTÉ", "plan", `back\slash`, "lunch plan", "unch", "a", "nch PLA", "%", "東京都", "東", "ada@", "example.com")
	}
	day := func() time.Time { return time.Date(2026, 3, 1+random.IntN(4), 0, 0, 0, 0, time.UTC) }
	const messages = 120
	indexer := f.indexer()
	indexer.atOnce = 11
	for i := range messages {
		if i == messages/2 || i == messages-7 {
			// The last ones are not in the index of words. Some of the others went meanwhile.
			must(0, indexer.Run(f.ctx))
			must(f.ChangeMailboxFlags(f.ctx, f.account, f.inbox, uidset.Set{{First: uint32(i / 2), Last: uint32(i/2 + 3)}}, MailboxFlags{AddDeleted: true}))
		}
		var b strings.Builder
		fmt.Fprintf(&b, "From: %s <%s@example.com>\n", pick("Ada", "Grace", "Noor"), pick("ada", "grace"))
		if random.IntN(4) > 0 {
			fmt.Fprintf(&b, "Subject: %s %s\n", word(), word())
		}
		if random.IntN(4) > 0 {
			fmt.Fprintf(&b, "Date: %s\n", day().Add(time.Duration(random.IntN(48))*30*time.Minute).In(time.FixedZone("", (random.IntN(25)-12)*3600)).Format(time.RFC1123Z))
		}
		if random.IntN(2) > 0 {
			fmt.Fprintf(&b, "%s: %s\n", pick("To", "Cc", "Bcc", "X-Word"), word())
		}
		if random.IntN(4) == 0 {
			fmt.Fprintf(&b, "%s: %s %s\n", pick("X-Code", "Received", "Comments"), strings.Repeat("a1", random.IntN(60)), word())
		}
		fmt.Fprintf(&b, "Content-Type: text/plain; charset=utf-8\n\n%s\n%s\n", word(), strings.Repeat("x", random.IntN(50)))
		f.deliver(b.String())
	}
	for i := uint32(1); i <= messages; i++ {
		c := MailboxFlags{FlagChange: FlagChange{Add: Flags(random.IntN(16))}, AddDeleted: random.IntN(4) == 0}
		if random.IntN(3) == 0 {
			c.AddKeywords = []string{pick("a", "ab", "a_b", "$x")}
		}
		must(f.ChangeMailboxFlags(f.ctx, f.account, f.inbox, uidset.Set{{First: i, Last: i}}, c))
	}
	state := must(f.State(f.ctx, f.account)).ModSeq

	var term func(depth int) Term
	term = func(depth int) Term {
		if depth > 0 && random.IntN(2) == 0 {
			t := Term{Test: Test(random.IntN(3))}
			for range 1 + random.IntN(3) {
				t.Terms = append(t.Terms, term(depth-1))
			}
			if t.Test == Not {
				t.Terms = t.Terms[:1]
			}
			return t
		}
		t := Term{Test: InUIDs + Test(random.IntN(int(InMessage-InUIDs)+1)), Time: day(), Text: word(), Field: pick("subject", "From", "To", "X-Word", "X-Code", "Received", "Comments", "Date", "Content-Type", "message-id")}
		switch t.Test {
		case InUIDs:
			var ranges []uidset.Range
			for range random.IntN(4) {
				first := uint32(random.IntN(messages) + 1)
				ranges = append(ranges, uidset.Range{First: first, Last: first + uint32(random.IntN(30))})
			}
			t.UIDs = uidset.Of(ranges...)
		case HasFlag:
			t.Flag = 1 << random.IntN(4)
		case HasKeyword:
			t.Text = pick("a", "A_b", "$X", "$seen", "none")
		case LargerThan, SmallerThan:
			t.Number = uint64(100 + random.IntN(150))
		case ChangedSince:
			t.Number = state - uint64(random.IntN(messages))
		case HasID, HasThread:
			t.Number = uint64(random.IntN(messages))
		case InHeader:
			t.Text = pick("", t.Text)
		}
		return t
	}
	found := 0
	for range 1500 {
		search := term(3)
		got, modseq, err := f.SearchMailbox(f.ctx, f.account, f.inbox, search)
		if err != nil {
			t.Fatalf("%+v: %v", search, err)
		}
		var all uidset.Set
		var highest uint64
		for _, deleted := range []bool{false, true} {
			for after, more := uint32(0), true; more; more = after > 0 {
				var part uidset.Set
				var last uint64
				var err error
				if part, last, after, err = f.lookAtSome(f.ctx, search.prepared(), deleted, "t.uid > ?", []any{f.inbox, f.account, after}); err != nil {
					t.Fatal(err)
				}
				all, highest = append(all, part...), max(highest, last)
			}
		}
		if want := uidset.Of(all...); got.String() != want.String() || modseq != highest {
			t.Fatalf("%+v gives %s up to %d, not %s up to %d", search, got, modseq, want, highest)
		}
		if n := got.Len(); n > 0 && n < messages {
			found++
		}
	}
	if found < 500 {
		t.Errorf("only %d searches found some of the messages", found)
	}

	// Another account sees nothing.
	other := f.addAccount("other@example.com", 0)
	if got, _, err := f.SearchMailbox(f.ctx, other, f.inbox, Term{}); err != nil || len(got) > 0 {
		t.Errorf("another account finds %s, %v", got, err)
	}
}
