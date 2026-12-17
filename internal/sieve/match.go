// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

package sieve

import (
	"regexp"
	"strconv"
	"strings"
	"unicode/utf8"

	"golang.org/x/text/cases"
	"golang.org/x/text/unicode/norm"
)

// comparator compares strings as a :comparator says (RFC 4790).
type comparator struct {
	name string
	fold func(string) string
}

var unicodeFold = cases.Fold()

func newComparator(name string) comparator {
	switch strings.ToLower(name) {
	case "i;octet":
		return comparator{name: "i;octet", fold: func(s string) string { return s }}
	case "i;ascii-numeric":
		return comparator{name: "i;ascii-numeric"}
	case "i;unicode-casemap":
		return comparator{name: "i;unicode-casemap", fold: func(s string) string { return norm.NFKD.String(unicodeFold.String(s)) }}
	}
	return comparator{name: "i;ascii-casemap", fold: asciiLower}
}

func asciiLower(s string) string {
	for i := range len(s) {
		if c := s[i]; c >= 'A' && c <= 'Z' {
			b := []byte(s)
			for j := i; j < len(b); j++ {
				if b[j] >= 'A' && b[j] <= 'Z' {
					b[j] += 'a' - 'A'
				}
			}
			return string(b)
		}
	}
	return s
}

// numeric is the value of a string for i;ascii-numeric: the digits it starts with, or none,
// which is more than every number.
func numeric(s string) (n string, ok bool) {
	end := 0
	for end < len(s) && s[end] >= '0' && s[end] <= '9' {
		end++
	}
	if end == 0 {
		return "", false
	}
	n = strings.TrimLeft(s[:end], "0")
	return n, true
}

// order gives -1, 0 or 1.
func (c comparator) order(a, b string) int {
	if c.fold == nil {
		x, xok := numeric(a)
		y, yok := numeric(b)
		switch {
		case !xok && !yok:
			return 0
		case !xok:
			return 1
		case !yok:
			return -1
		case len(x) != len(y):
			if len(x) < len(y) {
				return -1
			}
			return 1
		}
		return strings.Compare(x, y)
	}
	return strings.Compare(c.fold(a), c.fold(b))
}

// matcher is a match type with a comparator, and the keys it matches.
type matcher struct {
	cmp comparator
	// how is is, contains, matches, regex, value or count; op the relation of the last two.
	how, op string
	keys    []string
	regexes []*regexp.Regexp
}

func newMatcher(r *read, keys []string) (*matcher, error) {
	m := &matcher{cmp: newComparator(r.str("comparator")), how: "is", keys: keys}
	for _, how := range []string{"is", "contains", "matches", "regex", "value", "count"} {
		if r.has(how) {
			m.how = how
		}
	}
	if m.how == "value" || m.how == "count" {
		m.op = strings.ToLower(r.str(m.how))
	}
	if m.how == "regex" {
		for _, key := range keys {
			expr := key
			if m.cmp.name != "i;octet" {
				expr = "(?i)" + expr
			}
			re, err := regexp.Compile(expr)
			if err != nil {
				return nil, runtimeError("the regular expression %q: %v", key, err)
			}
			m.regexes = append(m.regexes, re)
		}
	}
	return m, nil
}

// match tells whether one of the values matches one of the keys, and gives the match variables
// of :matches and :regex.
func (m *matcher) match(values []string) (bool, []string) {
	if m.how == "count" {
		n := strconv.Itoa(len(values))
		for _, key := range m.keys {
			if relate(m.op, comparator{name: "i;ascii-numeric"}.order(n, key)) {
				return true, nil
			}
		}
		return false, nil
	}
	for _, v := range values {
		for i, key := range m.keys {
			switch m.how {
			case "is":
				if m.cmp.order(v, key) == 0 {
					return true, nil
				}
			case "contains":
				if m.cmp.fold != nil && strings.Contains(m.cmp.fold(v), m.cmp.fold(key)) {
					return true, nil
				}
			case "matches":
				if vars, ok := glob(m.cmp, v, key); ok {
					return true, vars
				}
			case "regex":
				if found := m.regexes[i].FindStringSubmatch(v); found != nil {
					return true, found
				}
			case "value":
				if relate(m.op, m.cmp.order(v, key)) {
					return true, nil
				}
			}
		}
	}
	return false, nil
}

func relate(op string, order int) bool {
	switch op {
	case "gt":
		return order > 0
	case "ge":
		return order >= 0
	case "lt":
		return order < 0
	case "le":
		return order <= 0
	case "eq":
		return order == 0
	case "ne":
		return order != 0
	}
	return false
}

// glob matches a value with a pattern of :matches: * is any number of characters and ? one,
// \ makes the next one plain. It gives the whole value and what each wildcard matched.
func glob(c comparator, value, pattern string) ([]string, bool) {
	fold := c.fold
	if fold == nil {
		fold = func(s string) string { return s }
	}
	// Each piece of the pattern: a wildcard, or plain text.
	type piece struct {
		text string
		star bool
		one  bool
	}
	var pieces []piece
	var text strings.Builder
	flush := func() {
		if text.Len() > 0 {
			pieces = append(pieces, piece{text: fold(text.String())})
			text.Reset()
		}
	}
	for i := 0; i < len(pattern); i++ {
		switch ch := pattern[i]; ch {
		case '\\':
			if i+1 < len(pattern) {
				i++
				text.WriteByte(pattern[i])
			}
		case '*':
			flush()
			pieces = append(pieces, piece{star: true})
		case '?':
			flush()
			pieces = append(pieces, piece{one: true})
		default:
			text.WriteByte(ch)
		}
	}
	flush()
	folded := fold(value)
	if len(folded) != len(value) {
		// Folding changed the length, so positions cannot be shared: match on the folded value.
		value = folded
	}
	var vars []string
	var try func(p, at int) bool
	try = func(p, at int) bool {
		if p == len(pieces) {
			return at == len(folded)
		}
		switch pc := pieces[p]; {
		case pc.text != "":
			if !strings.HasPrefix(folded[at:], pc.text) {
				return false
			}
			return try(p+1, at+len(pc.text))
		case pc.one:
			if at == len(folded) {
				return false
			}
			_, size := utf8.DecodeRuneInString(folded[at:])
			if c.name == "i;octet" {
				size = 1
			}
			vars = append(vars, value[at:at+size])
			if try(p+1, at+size) {
				return true
			}
			vars = vars[:len(vars)-1]
			return false
		default:
			// The shortest match first, as RFC 5229 asks for the variables.
			for end := at; end <= len(folded); end++ {
				if end > at && end < len(folded) && !utf8.RuneStart(folded[end]) {
					continue
				}
				vars = append(vars, value[at:end])
				if try(p+1, end) {
					return true
				}
				vars = vars[:len(vars)-1]
			}
			return false
		}
	}
	if !try(0, 0) {
		return nil, false
	}
	return append([]string{value}, vars...), true
}
