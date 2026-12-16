// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

package imap

import (
	"cmp"
	"context"
	"slices"
	"strconv"

	"github.com/gsid-nl/misiv-server/internal/store"
)

func (c *conn) thread(ctx context.Context, p *parser, _ string) (string, error) {
	return c.threadFor(ctx, p, false)
}

func (c *conn) threadUIDs(ctx context.Context, p *parser, _ string) (string, error) {
	return c.threadFor(ctx, p, true)
}

func (c *conn) threadFor(ctx context.Context, p *parser, byUID bool) (string, error) {
	p.space()
	needs := store.FactSent
	algorithm := p.keyword()
	switch algorithm {
	case "ORDEREDSUBJECT":
		needs |= store.FactSubject
	case "REFERENCES":
		needs |= store.FactSubject | store.FactReplyIDs
	case "REFS":
		needs |= store.FactReplyIDs
	default:
		p.fail("THREAD does not know " + printable(algorithm))
	}
	p.space()
	if err := p.charset(); err != nil {
		return "", err
	}
	p.space()
	found, _, err := c.matching(ctx, &searching{parser: p})
	if err != nil {
		return "", err
	}
	list, err := c.Store.MailboxFacts(ctx, c.user.Account, c.box.id, found, needs)
	if err != nil {
		return "", err
	}
	t := newForest(list)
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

	c.out = append(c.out, "* THREAD"...)
	if len(t.trees) > 0 {
		c.out = append(c.out, ' ')
	}
	if err := t.write(func(i int32) error {
		n := list[i].UID
		if !byUID {
			n = c.box.view.seq(n)
		}
		c.out = strconv.AppendUint(c.out, uint64(n), 10)
		return c.flushIfFull()
	}, func(b byte) { c.out = append(c.out, b) }); err != nil {
		return "", err
	}
	c.out = append(c.out, "\r\n"...)
	return "", nil
}

// forest puts messages in threads, each of which is a tree (RFC 5256). A message is its place in
// the list. The numbers after those are for messages that are not in the list but that others
// answer, which the RFC calls dummies. What nobody answers is none.
//
// Anybody can send messages that answer each other in any way, so nothing here is recursive, and
// the work does not grow much faster than the number of messages.
type forest struct {
	facts []store.Facts
	// order is the messages by when they were sent.
	order []int32
	// parent is what each one answers, and children how many answer it.
	parent, children []int32
	// steps is how much looking for loops can still be done.
	steps int

	// The trees and what is in them, in the order of the answer. first is the first answer to
	// each one, and next the one after it to the same.
	trees             []int32
	first, last, next []int32
}

const none = int32(-1)

func newForest(facts []store.Facts) *forest {
	t := &forest{facts: facts, order: make([]int32, len(facts)), parent: make([]int32, len(facts)), children: make([]int32, len(facts)), steps: 50_000_000}
	for i := range t.order {
		t.order[i], t.parent[i] = int32(i), none
	}
	slices.SortFunc(t.order, func(a, b int32) int {
		return cmp.Or(cmp.Compare(facts[a].Sent, facts[b].Sent), cmp.Compare(a, b))
	})
	return t
}

// missing tells whether a number is of a message that is not in the list.
func (t *forest) missing(i int32) bool { return int(i) >= len(t.facts) }

func (t *forest) addMissing() int32 {
	t.parent, t.children = append(t.parent, none), append(t.children, 0)
	return int32(len(t.parent) - 1)
}

// bySubject makes ORDEREDSUBJECT: the first message with a subject is answered by all others.
func (t *forest) bySubject() {
	first := make(map[string]int32, len(t.facts))
	for _, i := range t.order {
		subject, _ := baseSubject(t.facts[i].Subject)
		if head, there := first[subject]; there {
			t.parent[i] = head
		} else {
			first[subject] = i
		}
	}
}

// byReferences does steps 1 to 3 of REFERENCES: what every message answers, with only the missing
// ones left that hold several messages together.
func (t *forest) byReferences() {
	known := make(map[uint64]int32, len(t.facts))
	for i, f := range t.facts {
		if len(f.ReplyIDs) > 0 && f.ReplyIDs[0] != 0 {
			if _, there := known[f.ReplyIDs[0]]; !there {
				known[f.ReplyIDs[0]] = int32(i)
			}
		}
	}
	for i := range t.facts {
		before := none
		if ids := t.facts[i].ReplyIDs; len(ids) > 1 {
			for _, id := range ids[1:] {
				at, there := known[id]
				if !there {
					at = t.addMissing()
					known[id] = at
				}
				if before != none && t.parent[at] == none {
					t.answers(at, before)
				}
				before = at
			}
		}
		// What a message says of itself is better than what others said of it.
		if old := t.parent[i]; old != none {
			t.parent[i] = none
			t.children[old]--
		}
		if before != none {
			t.answers(int32(i), before)
		}
	}

	for i := len(t.facts); i < len(t.children); i++ {
		t.children[i] = 0
	}
	for i := range t.facts {
		if t.above(int32(i)); t.parent[i] != none {
			t.children[t.parent[i]]++
		}
	}
	for i := range t.facts {
		if p := t.parent[i]; p != none && t.missing(p) && t.children[p] == 1 {
			t.parent[i] = none
		}
	}
}

// answers puts a message without a parent below another one, unless that is below it already.
func (t *forest) answers(i, parent int32) {
	if i == parent {
		return
	}
	if t.children[i] > 0 {
		for at := t.parent[parent]; at != none; at = t.parent[at] {
			if t.steps--; at == i || t.steps < 0 {
				return
			}
		}
	}
	t.parent[i] = parent
	t.children[parent]++
}

// above sets the parent of a message to what is above it without the missing ones, except when
// that is the first of the tree.
func (t *forest) above(i int32) int32 {
	found := t.parent[i]
	for found != none && t.missing(found) && t.parent[found] != none {
		found = t.parent[found]
	}
	for at := i; t.parent[at] != found; {
		at, t.parent[at] = t.parent[at], found
	}
	return found
}

// mergeSubjects does steps 4 and 5 of REFERENCES: trees with the same subject become one.
func (t *forest) mergeSubjects() {
	// The trees by when they begin, each with the subject of its first message.
	type tree struct {
		top     int32
		subject string
		reply   bool
	}
	var trees []tree
	seen := make([]bool, len(t.parent))
	for _, i := range t.order {
		top := i
		if p := t.parent[i]; p != none {
			if !t.missing(p) || seen[p] {
				continue
			}
			top, seen[p] = p, true
		}
		if subject, reply := baseSubject(t.facts[i].Subject); subject != "" {
			trees = append(trees, tree{top, subject, reply})
		}
	}
	heads := make(map[string]tree, len(trees))
	for _, now := range trees {
		head, there := heads[now.subject]
		if !there || !t.missing(head.top) && (t.missing(now.top) || head.reply && !now.reply) {
			heads[now.subject] = now
		}
	}
	for _, now := range trees {
		head := heads[now.subject]
		switch {
		case head.top == now.top:
		case t.missing(head.top) || now.reply && !head.reply:
			// When both are missing, above skips the one that is not the first any more.
			t.parent[now.top] = head.top
		default:
			both := t.addMissing()
			t.parent[now.top], t.parent[head.top] = both, both
			heads[now.subject] = tree{both, now.subject, false}
		}
	}
}

// grow makes the trees of what every message answers. It goes by the order of the messages, so
// everything in them gets that order too.
func (t *forest) grow() {
	n := len(t.parent)
	links := make([]int32, 3*n)
	for i := range links {
		links[i] = none
	}
	t.first, t.last, t.next = links[:n], links[n:2*n], links[2*n:]
	for _, i := range t.order {
		p := t.above(i)
		if p == none {
			t.trees = append(t.trees, i)
			continue
		}
		if t.first[p] == none {
			t.first[p] = i
			if t.missing(p) {
				t.trees = append(t.trees, p)
			}
		} else {
			t.next[t.last[p]] = i
		}
		t.last[p] = i
	}
}

// latestLast sorts the trees by the last message that came in, as REFS does.
func (t *forest) latestLast() {
	latest := make([]int64, len(t.parent))
	top := slices.Clone(t.parent)
	for i := range t.facts {
		found := int32(i)
		for top[found] != none {
			found = top[found]
		}
		for at := int32(i); at != found; {
			at, top[at] = top[at], found
		}
		latest[found] = max(latest[found], t.facts[i].Received)
	}
	slices.SortStableFunc(t.trees, func(a, b int32) int { return cmp.Compare(latest[a], latest[b]) })
}

// write gives the trees as IMAP has them: number is called for every message, and mark for what is
// between them.
func (t *forest) write(number func(i int32) error, mark func(b byte)) error {
	// What has to be written still, the first one last. none is a bracket.
	var left []int32
	add := func(first int32) {
		from := len(left)
		for i := first; i != none; i = t.next[i] {
			left = append(left, i)
		}
		slices.Reverse(left[from:])
	}
	for _, tree := range t.trees {
		for left = append(left, tree); len(left) > 0; {
			i := left[len(left)-1]
			left = left[:len(left)-1]
			if i == none {
				mark(')')
				continue
			}
			mark('(')
			left = append(left, none)
			if !t.missing(i) {
				if err := number(i); err != nil {
					return err
				}
				// One answer goes on in the same list, and more are each a list.
				for i = t.first[i]; i != none && t.next[i] == none; i = t.first[i] {
					mark(' ')
					if err := number(i); err != nil {
						return err
					}
				}
				if i == none {
					continue
				}
				mark(' ')
				add(i)
			} else {
				add(t.first[i])
			}
		}
	}
	return nil
}
