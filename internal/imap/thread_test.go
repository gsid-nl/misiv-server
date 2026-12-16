// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

package imap

import (
	"cmp"
	"fmt"
	"io"
	"math/rand/v2"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/gsid-nl/misiv-server/internal/store"
)

func TestBaseSubject(t *testing.T) {
	for _, test := range []struct {
		subject, base string
		reply         bool
	}{
		{"", "", false},
		{"lunch", "lunch", false},
		{"  lunch \t today ", "lunch today", false},
		{"re: lunch", "lunch", true},
		{"re : fw: fwd:lunch", "lunch", true},
		{"re[2]: lunch", "lunch", true},
		{"re [list] : lunch", "lunch", true},
		{"[list] lunch", "lunch", false},
		{"[list] [other] re: [list] lunch", "lunch", true},
		{"[list] [other]", "[other]", false},
		{"[list]", "[list]", false},
		{"[list] re:", "", true},
		{"lunch (fwd)", "lunch", true},
		{"lunch (fwd) (fwd) ", "lunch", true},
		{"[fwd: lunch]", "lunch", true},
		{"[fwd: re: lunch (fwd)]", "lunch", true},
		{"[fwd: lunch", "[fwd: lunch", false},
		{"[fwd: [list] lunch]", "lunch", true},
		{"regards", "regards", false},
		{"fw", "fw", false},
		{"re", "re", false},
		{"antw: lunch", "antw: lunch", false},
		{"[a[b] lunch", "[a[b] lunch", false},
		{"re[a: lunch", "re[a: lunch", false},
	} {
		if base, reply := baseSubject(test.subject); base != test.base || reply != test.reply {
			t.Errorf("%q: %q, %v", test.subject, base, reply)
		}
	}
}

func TestFirstAddress(t *testing.T) {
	for text, want := range map[string][2]string{
		"":                                {"", ""},
		"ada@example.com":                 {"ada", "ada@example.com"},
		"ada@example.com, b <c@d>":        {"ada", "ada@example.com"},
		"ada lovelace <ada@example.com>":  {"ada", "ada lovelace"},
		"lovelace, ada <al@example.com>":  {"al", "lovelace, ada"},
		"a@b inc <c@d>, e@f":              {"c", "a@b inc"},
		"ada":                             {"ada", "ada"},
		"half a name that was cut <ada@e": {"ada", "half a name that was cut"},
	} {
		if got := [2]string{localPart(text), displayName(text)}; got != want {
			t.Errorf("%q: %q", text, got)
		}
	}
}

// threads gives the answer for messages, numbered from 1.
func threads(algorithm string, facts []store.Facts) string {
	t := newForest(facts)
	switch algorithm {
	case "ORDEREDSUBJECT":
		t.bySubject()
		t.grow()
	case "REFERENCES":
		t.byReferences()
		t.mergeSubjects()
		t.grow()
	case "REFS":
		t.byReferences()
		t.grow()
		t.latestLast()
	}
	var b strings.Builder
	t.write(func(i int32) error { fmt.Fprint(&b, i+1); return nil }, func(c byte) { b.WriteByte(c) })
	return b.String()
}

func TestThreads(t *testing.T) {
	// A message is its own ID, what it answers, and its subject. They are sent in this order.
	type letters [][]string
	for _, test := range []struct {
		name      string
		messages  letters
		algorithm string
		want      string
	}{
		{"nothing", nil, "REFERENCES", ""},
		{"one", letters{{"a", "", "x"}}, "REFERENCES", "(1)"},
		{"a chain", letters{{"a", "", "x"}, {"b", "a", "re: x"}, {"c", "a b", "re: x"}}, "REFERENCES", "(1 2 3)"},
		{"two answers", letters{{"a", "", "x"}, {"b", "a", "re: x"}, {"c", "a", "re: x"}, {"d", "a b", "re: x"}}, "REFERENCES", "(1 (2 4)(3))"},
		{"the first is missing", letters{{"b", "a", "re: x"}, {"c", "a", "re: x"}}, "REFERENCES", "((1)(2))"},
		{"one answer to a missing one", letters{{"b", "a", "re: x"}, {"c", "a b", "re: x"}}, "REFERENCES", "(1 2)"},
		{"one between is missing", letters{{"a", "", "x"}, {"c", "a b", "re: x"}, {"d", "a b", "re: x"}}, "REFERENCES", "(1 (2)(3))"},
		{"the answer came first", letters{{"b", "a", "re: x"}, {"a", "", "x"}}, "REFERENCES", "(2 1)"},
		{"a loop", letters{{"a", "b", "x"}, {"b", "a", "y"}}, "REFERENCES", "(2 1)"},
		{"itself", letters{{"a", "a", "x"}}, "REFERENCES", "(1)"},
		{"the same ID twice", letters{{"a", "", "x"}, {"a", "", "y"}, {"b", "a", "z"}}, "REFERENCES", "(1 3)(2)"},
		{"without an ID", letters{{"", "", "x"}, {"", "", "y"}}, "REFERENCES", "(1)(2)"},
		{"the same subject", letters{{"a", "", "x"}, {"b", "", "re: x"}, {"c", "", "y"}, {"d", "", "re: x"}}, "REFERENCES", "(1 (2)(4))(3)"},
		{"the same subject, no answers", letters{{"a", "", "x"}, {"b", "", "x"}}, "REFERENCES", "((1)(2))"},
		{"the first with the subject is later", letters{{"b", "", "re: x"}, {"a", "", "x"}}, "REFERENCES", "(2 1)"},
		{"two missing with the same subject", letters{{"b", "a", "x"}, {"c", "a", "x"}, {"e", "d", "x"}, {"f", "d", "x"}}, "REFERENCES", "((1)(2)(3)(4))"},
		{"a missing one takes the others", letters{{"z", "", "x"}, {"b", "a", "x"}, {"c", "a", "x"}}, "REFERENCES", "((1)(2)(3))"},
		{"no subject", letters{{"a", "", ""}, {"b", "", "re:"}}, "REFERENCES", "(1)(2)"},

		{"the same subject", letters{{"a", "", "x"}, {"b", "", "re: x"}, {"c", "", "y"}, {"d", "", "re: x"}}, "ORDEREDSUBJECT", "(1 (2)(4))(3)"},
		{"two with a subject", letters{{"a", "", "x"}, {"c", "", "y"}, {"b", "", "re: x"}}, "ORDEREDSUBJECT", "(1 3)(2)"},

		{"the same subject", letters{{"a", "", "x"}, {"b", "", "re: x"}}, "REFS", "(1)(2)"},
		{"the latest last", letters{{"a", "", "x"}, {"b", "", "y"}, {"c", "a", "z"}}, "REFS", "(2)(1 3)"},
		{"the latest last, one missing", letters{{"b", "a", "x"}, {"d", "", "y"}, {"c", "a", "z"}}, "REFS", "(2)((1)(3))"},
	} {
		var facts []store.Facts
		for i, m := range test.messages {
			f := store.Facts{UID: uint32(i + 1), Sent: int64(i), Received: int64(i), Subject: m[2], ReplyIDs: []uint64{0}}
			if m[0] != "" {
				f.ReplyIDs[0] = uint64(m[0][0])
			}
			for _, id := range strings.Fields(m[1]) {
				f.ReplyIDs = append(f.ReplyIDs, uint64(id[0]))
			}
			facts = append(facts, f)
		}
		if got := threads(test.algorithm, facts); got != test.want {
			t.Errorf("%s, %s: %s, want %s", test.algorithm, test.name, got, test.want)
		}
	}
}

// slowNode is for doing it once more, step by step as RFC 5256 has it, however slow that is.
type slowNode struct {
	facts    *store.Facts
	parent   *slowNode
	children []*slowNode
}

func (n *slowNode) has(other *slowNode) bool {
	return n == other || slices.ContainsFunc(n.children, func(c *slowNode) bool { return c.has(other) })
}

func (n *slowNode) link(child *slowNode) {
	if !child.has(n) {
		child.parent, n.children = n, append(n.children, child)
	}
}

func (n *slowNode) unlink() {
	if n.parent != nil {
		n.parent.children = slices.DeleteFunc(n.parent.children, func(c *slowNode) bool { return c == n })
		n.parent = nil
	}
}

func (n *slowNode) prune(top bool) (instead []*slowNode) {
	var children []*slowNode
	for _, c := range n.children {
		children = append(children, c.prune(false)...)
	}
	n.children = children
	if n.facts == nil && (!top || len(children) < 2) {
		return children
	}
	return []*slowNode{n}
}

func (n *slowNode) head() *store.Facts {
	if n.facts == nil {
		return n.children[0].facts
	}
	return n.facts
}

func sortNodes(list []*slowNode) {
	for _, n := range list {
		sortNodes(n.children)
	}
	slices.SortFunc(list, func(a, b *slowNode) int {
		return cmp.Or(cmp.Compare(a.head().Sent, b.head().Sent), cmp.Compare(a.head().UID, b.head().UID))
	})
}

func (n *slowNode) latest() (at int64) {
	if n.facts != nil {
		at = n.facts.Received
	}
	for _, c := range n.children {
		at = max(at, c.latest())
	}
	return at
}

func (n *slowNode) write(b *strings.Builder) {
	if n.facts != nil {
		fmt.Fprint(b, n.facts.UID)
		if len(n.children) > 0 {
			b.WriteByte(' ')
		}
		if len(n.children) == 1 {
			n.children[0].write(b)
			return
		}
	}
	for _, c := range n.children {
		b.WriteByte('(')
		c.write(b)
		b.WriteByte(')')
	}
}

func slowThreads(algorithm string, facts []store.Facts) string {
	// 1
	known := map[uint64]*slowNode{}
	var all, own []*slowNode
	for i := range facts {
		n := &slowNode{facts: &facts[i]}
		if id := facts[i].ReplyIDs[0]; id != 0 && known[id] == nil {
			known[id] = n
		}
		all, own = append(all, n), append(own, n)
	}
	for i, n := range own {
		var before *slowNode
		for _, id := range facts[i].ReplyIDs[1:] {
			at := known[id]
			if at == nil {
				at = &slowNode{}
				known[id], all = at, append(all, at)
			}
			if before != nil && at.parent == nil {
				before.link(at)
			}
			before = at
		}
		if n.unlink(); before != nil {
			before.link(n)
		}
	}
	// 2 to 4
	var root []*slowNode
	for _, n := range all {
		if n.parent == nil {
			root = append(root, n.prune(true)...)
		}
	}
	sortNodes(root)
	if algorithm == "REFS" {
		slices.SortStableFunc(root, func(a, b *slowNode) int { return cmp.Compare(a.latest(), b.latest()) })
	} else {
		// 5
		table := map[string]*slowNode{}
		isReply := func(n *slowNode) bool { _, reply := baseSubject(n.head().Subject); return reply }
		for _, n := range root {
			subject, _ := baseSubject(n.head().Subject)
			if subject == "" {
				continue
			}
			if old := table[subject]; old == nil || old.facts != nil && (n.facts == nil || isReply(old) && !isReply(n)) {
				table[subject] = n
			}
		}
		gone := map[*slowNode]bool{}
		for _, n := range slices.Clone(root) {
			subject, _ := baseSubject(n.head().Subject)
			old := table[subject]
			switch {
			case subject == "" || old == n:
				continue
			case old.facts == nil && n.facts == nil:
				old.children = append(old.children, n.children...)
			case old.facts == nil || isReply(n) && !isReply(old):
				old.children = append(old.children, n)
			default:
				both := &slowNode{children: []*slowNode{old, n}}
				gone[old], table[subject] = true, both
				root = append(root, both)
			}
			gone[n] = true
		}
		root = slices.DeleteFunc(root, func(n *slowNode) bool { return gone[n] })
		// 6
		sortNodes(root)
	}
	var b strings.Builder
	(&slowNode{children: root}).write(&b)
	return b.String()
}

func TestThreadsAsTheRFC(t *testing.T) {
	r := rand.New(rand.NewPCG(1, 2))
	subjects := []string{"x", "re: x", "y", "re: y", "[fwd: x]", "", "re:", "z"}
	for range 20_000 {
		facts := make([]store.Facts, 1+r.IntN(12))
		ids := 2 + r.IntN(14)
		for i := range facts {
			f := &facts[i]
			f.UID, f.Sent, f.Received, f.Subject = uint32(i+1), int64(r.IntN(10)), int64(r.IntN(10)), subjects[r.IntN(len(subjects))]
			f.ReplyIDs = []uint64{uint64(r.IntN(ids))}
			for range r.IntN(5) {
				f.ReplyIDs = append(f.ReplyIDs, uint64(1+r.IntN(ids)))
			}
		}
		for _, algorithm := range []string{"REFERENCES", "REFS"} {
			if got, want := threads(algorithm, facts), slowThreads(algorithm, facts); got != want {
				t.Fatalf("%s of %+v:\n got %s\nwant %s", algorithm, facts, got, want)
			}
		}
	}
}

// Nobody can send messages that are a lot of work.
func TestThreadsThatAreHard(t *testing.T) {
	const n = 100_000
	for name, replies := range map[string]func(i int) []uint64{
		"a chain":           func(i int) []uint64 { return []uint64{uint64(i)} },
		"a chain backwards": func(i int) []uint64 { return []uint64{uint64(i + 2)} },
		"loops": func(i int) []uint64 {
			return []uint64{uint64(i), uint64(i + 2), uint64(i/2 + 1), uint64(i), 1, uint64(i + 2), 1, uint64(i + 2), 1}
		},
		"many missing": func(i int) (ids []uint64) {
			for j := range 50 {
				ids = append(ids, uint64(n+50*i+j+1))
			}
			return ids
		},
		"all to one": func(i int) []uint64 { return []uint64{1 << 40} },
	} {
		facts := make([]store.Facts, n)
		for i := range facts {
			facts[i] = store.Facts{UID: uint32(i + 1), Sent: int64(i), Subject: "x", ReplyIDs: append([]uint64{uint64(i + 1)}, replies(i)...)}
		}
		start := time.Now()
		for _, algorithm := range []string{"REFERENCES", "REFS", "ORDEREDSUBJECT"} {
			if out := threads(algorithm, facts); strings.Count(out, "(") != strings.Count(out, ")") || len(strings.FieldsFunc(out, func(r rune) bool { return r < '0' })) != n {
				t.Errorf("%s, %s: not every message is there", name, algorithm)
			}
		}
		t.Logf("%s: %v", name, time.Since(start))
		if took := time.Since(start); took > 30*time.Second {
			t.Errorf("%s: %v", name, took)
		}
	}
}

func (f *fixture) deliverAt(at time.Time, text string) store.Added {
	f.t.Helper()
	spool := f.spooler.New(1 << 20)
	defer spool.Close()
	io.WriteString(spool, strings.ReplaceAll(text, "\n", "\r\n"))
	added, err := f.store.AddMessage(f.ctx, f.ada, store.NewMessage{Content: spool, Mailboxes: []uint64{f.inbox}, ReceivedAt: at})
	if err != nil {
		f.t.Fatal(err)
	}
	return added
}

func TestSortAndThread(t *testing.T) {
	f := newFixture(t, nil)
	at := time.Date(2026, 2, 1, 10, 0, 0, 0, time.UTC)
	for i, text := range []string{
		"From: Zoë <a1@example.com>\nTo: x@example.com\nSubject: Lunch\nMessage-ID: <1@x>\nDate: Sun, 1 Feb 2026 10:00:00 +0000\n\n" + strings.Repeat("long ", 100),
		"From: b@example.com\nCc: \"Smit, Guido\" <g@example.com>\nSubject: Re: lunch\nMessage-ID: <2@x>\nReferences: <1@x>\nDate: Sun, 1 Feb 2026 12:00:00 +0200\n\nsame time\n",
		"From: \"Ada\" <c@example.com>\nTo: w@example.com\nSubject: [list] Coffee\nMessage-ID: <3@x>\nDate: Sun, 1 Feb 2026 09:00:00 +0000\n\n",
		"Subject: no date and no sender\nIn-Reply-To: <\"1\"@x> <9@x>\n\n",
		"From: éa <d@example.com>\nSubject: Re: lunch\nMessage-ID: <5@x>\nDate: Sun, 1 Feb 2026 11:00:00 +0000\n\n",
	} {
		f.deliverAt(at.Add(-time.Duration(i)*time.Minute), text)
	}
	c := f.logIn()
	c.open("INBOX")
	for _, deleted := range []bool{false, true} {
		for by, want := range map[string]string{
			"ARRIVAL":                      "5 4 3 2 1",
			"REVERSE ARRIVAL":              "1 2 3 4 5",
			"DATE":                         "3 4 1 2 5",
			"REVERSE DATE":                 "5 1 2 4 3",
			"FROM":                         "4 1 2 3 5",
			"TO":                           "2 4 5 3 1",
			"REVERSE CC":                   "2 1 3 4 5",
			"DISPLAYFROM":                  "4 3 2 5 1",
			"DISPLAYTO":                    "2 4 5 3 1",
			"SUBJECT":                      "3 1 2 5 4",
			"SUBJECT REVERSE DATE":         "3 5 1 2 4",
			"REVERSE SUBJECT REVERSE SIZE": "4 1 2 5 3",
		} {
			c.expect("SORT ("+by+") UTF-8 ALL", "* SORT "+want, "OK")
		}
		c.expect("SORT (DATE) UTF-8 SUBJECT lunch", "* SORT 1 2 5", "OK")
		c.expect(`UID SORT (REVERSE SIZE) "us-ascii" UID 1 NOT SUBJECT x`, "* SORT 1", "OK")
		c.expect("sort (date) utf-8 subject dinner", "* SORT", "OK")
		c.expect("THREAD REFERENCES UTF-8 ALL", "* THREAD (3)(1 (4)(2)(5))", "OK")
		c.expect("THREAD REFS UTF-8 ALL", "* THREAD (5)(3)(1 (4)(2))", "OK")
		c.expect("THREAD ORDEREDSUBJECT UTF-8 ALL", "* THREAD (3)(4)(1 (2)(5))", "OK")
		c.expect("UID THREAD REFS US-ASCII 1:3", "* THREAD (3)(1 2)", "OK")
		c.expect("THREAD REFS US-ASCII SUBJECT dinner", "* THREAD", "OK")
		if !deleted {
			c.ok(`STORE 2:4 +FLAGS.SILENT (\Deleted)`)
		}
	}
	for _, wrong := range []string{
		"SORT DATE UTF-8 ALL", "SORT () UTF-8 ALL", "SORT (DATE) UTF-8", "SORT (DATE) ALL", "SORT (REVERSE) UTF-8 ALL", "SORT (FOO) UTF-8 ALL", "SORT (REVERSE REVERSE DATE) UTF-8 ALL",
		"SORT (DATE" + strings.Repeat(" DATE", 30) + ") UTF-8 ALL", "THREAD FOO UTF-8 ALL", "THREAD REFS UTF-8", "THREAD UTF-8 ALL", "SORT", "THREAD",
	} {
		if lines := c.do(wrong); len(lines) != 1 || strings.HasPrefix(lines[0], "OK") {
			t.Errorf("%s: %q", wrong, lines)
		}
	}
	c.expect("SORT (DATE) latin1 ALL", "NO [BADCHARSET")

	// With sequence numbers that are not the UIDs, and only told of what is gone when they are not
	// in the answer.
	other := f.logIn()
	other.open("INBOX")
	other.ok("EXPUNGE")
	c.expect("SORT (REVERSE DATE) UTF-8 ALL", "* SORT 5 1", "OK")
	c.expect("THREAD REFERENCES UTF-8 ALL", "* THREAD (1 5)", "OK")
	c.expect("UID SORT (REVERSE DATE) UTF-8 ALL", "* SORT 5 1", "* 4 EXPUNGE", "* 3 EXPUNGE", "* 2 EXPUNGE", "OK")
	c.expect("SORT (REVERSE DATE) UTF-8 ALL", "* SORT 2 1", "OK")
	c.expect("THREAD REFERENCES UTF-8 ALL", "* THREAD (1 2)", "OK")
	c.expect("UID THREAD REFERENCES UTF-8 ALL", "* THREAD (1 5)", "OK")

	m, err := f.store.OpenMailbox(f.ctx, f.ada, f.inbox)
	if err != nil {
		t.Fatal(err)
	}
	c.ok(fmt.Sprintf("SEARCH MODSEQ %d", m.HighestModSeq))
	c.ok(`STORE 2 +FLAGS.SILENT (\Seen)`)
	c.expect(fmt.Sprintf("SORT (DATE) UTF-8 MODSEQ %d", m.HighestModSeq+1), fmt.Sprintf("* SORT 2 (MODSEQ %d)", m.HighestModSeq+1), "OK")
	c.open("Archive")
	c.expect("SORT (DATE) UTF-8 ALL", "* SORT", "OK")
	c.expect("THREAD REFS UTF-8 ALL", "* THREAD", "OK")
}
