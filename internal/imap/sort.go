// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

package imap

import (
	"cmp"
	"context"
	"fmt"
	"slices"
	"strconv"
	"strings"

	"github.com/gsid-nl/misiv-server/internal/store"
)

// sortKey is what messages are sorted by (RFC 5256, RFC 5957): a number or a text.
type sortKey struct {
	needs  store.Fact
	number func(f *store.Facts) int64
	text   func(f *store.Facts) string
}

var sortKeys = map[string]sortKey{
	"ARRIVAL":     {number: func(f *store.Facts) int64 { return f.Received }},
	"DATE":        {needs: store.FactSent, number: func(f *store.Facts) int64 { return f.Sent }},
	"SIZE":        {needs: store.FactSize, number: func(f *store.Facts) int64 { return f.Size }},
	"SUBJECT":     {needs: store.FactSubject, text: func(f *store.Facts) string { base, _ := baseSubject(f.Subject); return base }},
	"FROM":        {needs: store.FactFrom, text: func(f *store.Facts) string { return localPart(f.From) }},
	"TO":          {needs: store.FactTo, text: func(f *store.Facts) string { return localPart(f.To) }},
	"CC":          {needs: store.FactCc, text: func(f *store.Facts) string { return localPart(f.Cc) }},
	"DISPLAYFROM": {needs: store.FactFrom, text: func(f *store.Facts) string { return displayName(f.From) }},
	"DISPLAYTO":   {needs: store.FactTo, text: func(f *store.Facts) string { return displayName(f.To) }},
}

func (c *conn) sort(ctx context.Context, p *parser, _ string) (string, error) {
	return c.sortFor(ctx, p, false)
}

func (c *conn) sortUIDs(ctx context.Context, p *parser, _ string) (string, error) {
	return c.sortFor(ctx, p, true)
}

func (c *conn) sortFor(ctx context.Context, p *parser, byUID bool) (string, error) {
	p.space()
	var by []sortKey
	var reverse []bool
	var needs store.Fact
	p.list(func() {
		backwards := false
		name := p.keyword()
		if name == "REVERSE" {
			p.space()
			backwards, name = true, p.keyword()
		}
		key, known := sortKeys[name]
		if !known {
			p.fail("SORT does not know " + printable(name))
		} else if len(by) == 2*len(sortKeys) {
			p.fail("SORT does not go by as many things")
		}
		by, reverse, needs = append(by, key), append(reverse, backwards), needs|key.needs
	})
	if p.err == nil && len(by) == 0 {
		p.fail("What to sort by?")
	}
	p.space()
	if err := p.charset(); err != nil {
		return "", err
	}
	p.space()
	s := &searching{parser: p}
	found, modseq, err := c.matching(ctx, s)
	if err != nil {
		return "", err
	}
	list, err := c.Store.MailboxFacts(ctx, c.user.Account, c.box.id, found, needs)
	if err != nil {
		return "", err
	}

	// What is compared is made once for each message, and not for every comparison.
	compare := make([]func(a, b int32) int, len(by))
	for i, key := range by {
		if key.number != nil {
			numbers := make([]int64, len(list))
			for j := range list {
				numbers[j] = key.number(&list[j])
			}
			compare[i] = func(a, b int32) int { return cmp.Compare(numbers[a], numbers[b]) }
		} else {
			texts := make([]string, len(list))
			for j := range list {
				texts[j] = key.text(&list[j])
			}
			compare[i] = func(a, b int32) int { return strings.Compare(texts[a], texts[b]) }
		}
	}
	order := make([]int32, len(list))
	for i := range order {
		order[i] = int32(i)
	}
	slices.SortFunc(order, func(a, b int32) int {
		for i, f := range compare {
			if n := f(a, b); n != 0 {
				if reverse[i] {
					return -n
				}
				return n
			}
		}
		return cmp.Compare(a, b)
	})

	c.out = append(c.out, "* SORT"...)
	for _, i := range order {
		n := list[i].UID
		if !byUID {
			n = c.box.view.seq(n)
		}
		c.out = strconv.AppendUint(append(c.out, ' '), uint64(n), 10)
		if err := c.flushIfFull(); err != nil {
			return "", err
		}
	}
	if s.modseq && len(order) > 0 {
		c.out = fmt.Appendf(c.out, " (MODSEQ %d)", modseq)
	}
	c.out = append(c.out, "\r\n"...)
	return "", nil
}

// baseSubject gives a subject as messages are sorted and compared by it: without what answering,
// forwarding and mailing lists add (RFC 5256, section 2.1). reply tells whether it is the subject
// of an answer or of something that was forwarded. The subject has no capitals.
//
// message.BaseSubject takes away more, and knows the words of other languages. But mail programs
// count on the same order as they make themselves.
func baseSubject(subject string) (base string, reply bool) {
	s := subject
	if strings.ContainsAny(s, "\t\r\n") || strings.Contains(s, "  ") {
		s = strings.Join(strings.FieldsFunc(s, func(r rune) bool { return r == ' ' || r == '\t' || r == '\r' || r == '\n' }), " ")
	}
	for {
		s = strings.TrimRight(s, " ")
		if short, ok := strings.CutSuffix(s, "(fwd)"); ok {
			s, reply = short, true
			continue
		}
		for {
			s = strings.TrimLeft(s, " ")
			if short, ok := cutAnswered(s); ok {
				s, reply = short, true
			} else if short, ok := cutTag(s); ok && short != "" {
				s = short
			} else {
				break
			}
		}
		if inside, ok := strings.CutPrefix(s, "[fwd:"); ok && strings.HasSuffix(inside, "]") {
			s, reply = inside[:len(inside)-1], true
			continue
		}
		return s, reply
	}
}

// cutTag takes away a tag, such as "[list] ".
func cutTag(s string) (rest string, ok bool) {
	if !strings.HasPrefix(s, "[") {
		return s, false
	}
	end := strings.IndexAny(s[1:], "[]") + 1
	if end == 0 || s[end] == '[' {
		return s, false
	}
	return strings.TrimLeft(s[end+1:], " "), true
}

// cutAnswered takes away "re:", "fw:" or "fwd:", also with a tag before the colon.
func cutAnswered(s string) (rest string, ok bool) {
	short, ok := strings.CutPrefix(s, "re")
	if !ok {
		if short, ok = strings.CutPrefix(s, "fw"); !ok {
			return s, false
		}
		short = strings.TrimPrefix(short, "d")
	}
	short, _ = cutTag(strings.TrimLeft(short, " "))
	if short, ok = strings.CutPrefix(short, ":"); !ok {
		return s, false
	}
	return short, true
}

// firstAddress gives the first address of a field, and the name that goes with it or nothing. The
// text is as the store has it: "name <address>, address".
func firstAddress(text string) (name, address string) {
	first, _, _ := strings.Cut(text, ", ")
	if strings.Contains(first, "@") && !strings.Contains(first, " ") {
		return "", first
	}
	// A name can have a comma in it.
	if name, rest, ok := strings.Cut(text, " <"); ok {
		address, _, _ := strings.Cut(rest, ">")
		return name, address
	}
	return "", first
}

func localPart(text string) string {
	_, address := firstAddress(text)
	if i := strings.LastIndexByte(address, '@'); i >= 0 {
		return address[:i]
	}
	return address
}

func displayName(text string) string {
	if name, address := firstAddress(text); name == "" {
		return address
	} else {
		return name
	}
}
