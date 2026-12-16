// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

package imap

import (
	"context"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/gsid-nl/misiv-server/internal/store"
	"github.com/gsid-nl/misiv-server/internal/uidset"
)

// returns is what a client wants to know of a search (RFC 4731, RFC 5182).
type returns struct{ min, max, all, count, save bool }

func (c *conn) search(ctx context.Context, p *parser, tag string) (string, error) {
	return c.searchFor(ctx, p, tag, false)
}

func (c *conn) searchUIDs(ctx context.Context, p *parser, tag string) (string, error) {
	return c.searchFor(ctx, p, tag, true)
}

func (c *conn) searchFor(ctx context.Context, p *parser, tag string, byUID bool) (string, error) {
	p.space()
	want := returns{all: true}
	// IMAP4rev2 always answers in the new form.
	extended := c.rev2
	if p.is("RETURN") {
		p.space()
		want, extended = returns{}, true
		p.list(func() {
			switch name := p.keyword(); name {
			case "MIN":
				want.min = true
			case "MAX":
				want.max = true
			case "ALL":
				want.all = true
			case "COUNT":
				want.count = true
			case "SAVE":
				want.save = true
			default:
				p.fail("SEARCH cannot return " + printable(name))
			}
		})
		if want == (returns{}) {
			want.all = true
		}
		p.space()
	}
	if p.is("CHARSET") {
		p.space()
		if err := p.charset(); err != nil {
			return "", err
		}
		p.space()
	}
	s := &searching{parser: p}
	found, modseq, err := c.matching(ctx, s)
	if err != nil {
		if want.save && p.err == nil {
			c.found = nil
		}
		return "", err
	}
	ends := uidset.Set{}
	if len(found) > 0 && !want.all && !want.count && (want.min || want.max) {
		// Only the first or the last counts then, also for what is saved and for the MODSEQ.
		first, last := found[0].First, found.Last()
		if want.min {
			ends = append(ends, uidset.Range{First: first, Last: first})
		}
		if want.max {
			ends = append(ends, uidset.Range{First: last, Last: last})
		}
		ends = uidset.Of(ends...)
		if s.modseq {
			list, err := c.messages(ctx, ends, store.FlagsOnly, ends.Len())
			if err != nil {
				return "", err
			}
			modseq = 0
			for _, m := range list {
				modseq = max(modseq, m.ModSeq)
			}
		}
	}
	if want.save {
		if c.found = found; len(ends) > 0 {
			c.found = ends
		}
	}
	if want == (returns{save: true}) {
		return "", nil
	}
	told := found
	if !byUID {
		told = c.box.view.seqs(found)
	}
	if !extended {
		return "", c.tellFound(told, modseq, s.modseq)
	}
	c.out = append(c.quote(append(c.out, "* ESEARCH (TAG "...), tag), ')')
	if byUID {
		c.out = append(c.out, " UID"...)
	}
	if len(told) > 0 {
		if want.min {
			c.out = fmt.Appendf(c.out, " MIN %d", told[0].First)
		}
		if want.max {
			c.out = fmt.Appendf(c.out, " MAX %d", told.Last())
		}
	}
	if want.count {
		c.out = fmt.Appendf(c.out, " COUNT %d", told.Len())
	}
	if len(told) > 0 {
		if want.all {
			c.out = told.Append(append(c.out, " ALL "...))
		}
		if s.modseq {
			c.out = fmt.Appendf(c.out, " MODSEQ %d", modseq)
		}
	}
	c.out = append(c.out, "\r\n"...)
	return "", nil
}

// charset reads the name of the charset that the texts of a search are in.
func (p *parser) charset() error {
	name := strings.ToUpper(p.astring())
	if p.err == nil && name != "UTF-8" && name != "US-ASCII" {
		return no("BADCHARSET (UTF-8 US-ASCII)", "Search in UTF-8")
	}
	return nil
}

// matching reads the conditions that the command ends with, and gives the messages that fit. modseq
// is the highest of them, when one of the conditions is about that.
func (c *conn) matching(ctx context.Context, s *searching) (found uidset.Set, modseq uint64, err error) {
	term := s.keys(false)
	if err := s.end(); err != nil {
		return nil, 0, err
	}
	if s.modseq {
		if err := c.tellModSeqs(ctx); err != nil {
			return nil, 0, err
		}
	} else if found, ok := c.box.view.search(term); ok {
		return found, 0, nil
	}
	found, modseq, err = c.Store.SearchMailbox(ctx, c.user.Account, c.box.id, term)
	// Without what came in since the client was told of the last one.
	return c.box.view.uids.Intersect(found), modseq, err
}

// tellFound answers a search as IMAP4rev1 does: with every number.
func (c *conn) tellFound(found uidset.Set, modseq uint64, withModSeq bool) error {
	c.out = append(c.out, "* SEARCH"...)
	for n := range found.All() {
		c.out = strconv.AppendUint(append(c.out, ' '), uint64(n), 10)
		if err := c.flushIfFull(); err != nil {
			return err
		}
	}
	if withModSeq && len(found) > 0 {
		c.out = fmt.Appendf(c.out, " (MODSEQ %d)", modseq)
	}
	c.out = append(c.out, "\r\n"...)
	return nil
}

// search answers a search that is only about numbers, which needs no database. ok is false
// for any other.
func (v *view) search(t store.Term) (found uidset.Set, ok bool) {
	switch t.Test {
	case store.InUIDs:
		return v.uids.Intersect(t.UIDs), true
	case store.And, store.Or:
		if t.Test == store.And {
			found = v.uids
		}
		for _, term := range t.Terms {
			these, ok := v.search(term)
			if !ok {
				return nil, false
			}
			if t.Test == store.And {
				found = found.Intersect(these)
			} else {
				found = uidset.Of(append(found, these...)...)
			}
		}
		return found, true
	case store.Not:
		these, ok := v.search(t.Terms[0])
		return v.uids.Without(these), ok
	}
	return nil, false
}

// searching reads the conditions of a SEARCH.
type searching struct {
	*parser
	depth int
	// modseq: one of them is MODSEQ, and then the answer has it too.
	modseq bool
}

func (s *searching) keys(inBrackets bool) store.Term {
	t := store.Term{Test: store.And}
	if s.depth++; s.depth > 50 {
		s.fail("The search is too complicated")
	}
	for s.err == nil {
		t.Terms = append(t.Terms, s.key())
		if s.err != nil || s.rest == "" || inBrackets && s.peek(')') {
			break
		}
		s.space()
	}
	s.depth--
	if len(t.Terms) == 1 {
		return t.Terms[0]
	}
	return t
}

var (
	everything = store.Term{Test: store.And}
	nothing    = store.Term{Test: store.Or}
)

func not(t store.Term) store.Term { return store.Term{Test: store.Not, Terms: []store.Term{t}} }

// flagKeys are the conditions for flags; with UN before it they are the opposite.
var flagKeys = map[string]store.Term{
	"ANSWERED": {Test: store.HasFlag, Flag: store.Answered},
	"FLAGGED":  {Test: store.HasFlag, Flag: store.Flagged},
	"SEEN":     {Test: store.HasFlag, Flag: store.Seen},
	"DRAFT":    {Test: store.HasFlag, Flag: store.Draft},
	"DELETED":  {Test: store.HasDeleted},
}

var textKeys = map[string]store.Test{
	"SUBJECT": store.InSubject, "FROM": store.InFrom, "TO": store.InTo, "CC": store.InCc, "BCC": store.InBcc, "BODY": store.InBody, "TEXT": store.InText,
}

// text is a condition for a text. Everything has nothing in it.
func textTerm(test store.Test, text string) store.Term {
	if text == "" {
		return everything
	}
	return store.Term{Test: test, Text: text}
}

func (s *searching) key() store.Term {
	if s.peek('(') {
		s.need('(')
		t := s.keys(true)
		s.need(')')
		return t
	}
	if s.peek('$') || s.peek('*') || s.rest != "" && isDigit(s.rest[0]) {
		v := &s.c.box.view
		n := s.numbers()
		if n.saved {
			return store.Term{Test: store.InUIDs, UIDs: s.c.found}
		}
		seqs := n.set(v.count()).Intersect(uidset.Set{{First: 1, Last: max(1, v.count())}})
		if v.count() == 0 {
			seqs = nil
		}
		return store.Term{Test: store.InUIDs, UIDs: v.cover(seqs)}
	}
	name := s.keyword()
	if t, ok := flagKeys[name]; ok {
		return t
	}
	if t, ok := flagKeys[strings.TrimPrefix(name, "UN")]; ok {
		return not(t)
	}
	if test, ok := textKeys[name]; ok {
		s.space()
		return textTerm(test, s.astring())
	}
	day := func(test store.Test) store.Term {
		s.space()
		return store.Term{Test: test, Time: s.date()}
	}
	on := func(since, before store.Test) store.Term {
		t := day(since)
		return store.Term{Test: store.And, Terms: []store.Term{t, {Test: before, Time: t.Time.AddDate(0, 0, 1)}}}
	}
	number := func(test store.Test) store.Term {
		s.space()
		return store.Term{Test: test, Number: s.number64()}
	}
	switch name {
	case "ALL", "OLD":
		return everything
	case "NEW", "RECENT":
		// No message is \Recent: IMAP4rev2 does not have that any more.
		return nothing
	case "NOT":
		s.space()
		if s.depth++; s.depth > 50 {
			s.fail("The search is too complicated")
			return nothing
		}
		t := s.key()
		s.depth--
		return not(t)
	case "OR":
		s.space()
		if s.depth++; s.depth > 50 {
			s.fail("The search is too complicated")
			return nothing
		}
		a := s.key()
		s.space()
		b := s.key()
		s.depth--
		return store.Term{Test: store.Or, Terms: []store.Term{a, b}}
	case "UID":
		s.space()
		n := s.numbers()
		if n.saved {
			return store.Term{Test: store.InUIDs, UIDs: s.c.found}
		}
		uids := n.set(s.c.box.view.uids.Last())
		return store.Term{Test: store.InUIDs, UIDs: uids}
	case "KEYWORD", "UNKEYWORD":
		s.space()
		t := store.Term{Test: store.HasKeyword, Text: s.atom()}
		if name == "UNKEYWORD" {
			return not(t)
		}
		return t
	case "HEADER":
		s.space()
		field := s.astring()
		s.space()
		return store.Term{Test: store.InHeader, Field: field, Text: s.astring()}
	case "SINCE":
		return day(store.ReceivedSince)
	case "BEFORE":
		return day(store.ReceivedBefore)
	case "ON":
		return on(store.ReceivedSince, store.ReceivedBefore)
	case "SENTSINCE":
		return day(store.SentSince)
	case "SENTBEFORE":
		return day(store.SentBefore)
	case "SENTON":
		return on(store.SentSince, store.SentBefore)
	case "YOUNGER", "OLDER":
		t := number(store.ReceivedSince)
		if t.Number == 0 || t.Number > 1<<32 {
			s.fail("How many seconds?")
			return nothing
		}
		t.Time = time.Now().Add(-time.Duration(t.Number) * time.Second)
		if name == "OLDER" {
			t.Test = store.ReceivedBefore
		}
		return t
	case "LARGER":
		return number(store.LargerThan)
	case "SMALLER":
		return number(store.SmallerThan)
	case "MODSEQ":
		s.space()
		if s.peek('"') {
			// For one flag alone. There is one MODSEQ for all of them.
			s.quoted()
			s.space()
			s.atom()
			s.space()
		}
		s.modseq = true
		return store.Term{Test: store.ChangedSince, Number: s.number64()}
	case "EMAILID", "THREADID":
		s.space()
		id := s.atom()
		prefix, test := emailPrefix, store.HasID
		if name == "THREADID" {
			prefix, test = threadPrefix, store.HasThread
		}
		n, err := strconv.ParseUint(strings.TrimPrefix(id, prefix), 10, 64)
		if err != nil || !strings.HasPrefix(id, prefix) {
			return nothing
		}
		return store.Term{Test: test, Number: n}
	}
	s.fail("SEARCH does not know " + printable(name))
	return nothing
}
