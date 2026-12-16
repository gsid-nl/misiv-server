// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

package spf

import (
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// piece is a part of a text with macros (RFC 7208, 7): itself, or a macro.
type piece struct {
	text string
	// letter is 0 for a text. An upper case one is escaped as in a URL.
	letter byte
	// keep is how many parts of the value stay, from the right, and 0 for all.
	keep    int
	reverse bool
	// split has the characters between the parts.
	split string
}

// macro is %{d}, with what can be in it: %{ir.}, %{l1r-}.
var macro = regexp.MustCompile(`^%\{([slodiphvSLODIPHV])(\d*)([rR]?)([.+,/_=-]*)\}`)

var errMacro = errors.New("a macro that does not exist")

// macros reads a text with macros.
func macros(s string) ([]piece, error) {
	var list []piece
	for s != "" {
		i := strings.IndexByte(s, '%')
		if i < 0 {
			i = len(s)
		}
		if i > 0 {
			list = append(list, piece{text: s[:i]})
			s = s[i:]
			continue
		}
		if len(s) > 1 {
			if text, ok := map[byte]string{'%': "%", '_': " ", '-': "%20"}[s[1]]; ok {
				list = append(list, piece{text: text})
				s = s[2:]
				continue
			}
		}
		m := macro.FindStringSubmatch(s)
		if m == nil {
			return nil, errMacro
		}
		p := piece{letter: m[1][0], reverse: m[3] != "", split: m[4]}
		if m[2] != "" {
			if strings.Trim(m[2], "0") == "" {
				return nil, errMacro
			}
			// What does not fit in a number is more parts than a name has: all.
			p.keep, _ = strconv.Atoi(m[2])
		}
		if p.split == "" {
			p.split = "."
		}
		list = append(list, p)
		s = s[len(m[0]):]
	}
	return list, nil
}

// topLabel is the end of a name that is not an address.
var topLabel = regexp.MustCompile(`\.([A-Za-z0-9]*[A-Za-z][A-Za-z0-9]*|[A-Za-z0-9]+-[A-Za-z0-9-]*[A-Za-z0-9])\.?$`)

// checkDomain tells whether a text with macros can be a domain: it ends in a macro or in a
// top level domain.
func checkDomain(s string) error {
	list, err := macros(s)
	if err != nil {
		return err
	}
	if len(list) == 0 || !strings.HasSuffix(s, "}") && !topLabel.MatchString(s) && !strings.HasSuffix(s, "%%") && !strings.HasSuffix(s, "%_") && !strings.HasSuffix(s, "%-") {
		return errors.New("not a domain")
	}
	return nil
}

// expand gives the name that a text with macros stands for, in the record of a domain.
func (c *check) expand(s, domain string) (string, error) {
	list, err := macros(s)
	if err != nil {
		return "", err
	}
	var b strings.Builder
	for _, p := range list {
		if p.letter == 0 {
			b.WriteString(p.text)
			continue
		}
		value, err := c.value(p.letter|0x20, domain)
		if err != nil {
			return "", err
		}
		parts := splitAny(value, p.split)
		if p.reverse {
			slices.Reverse(parts)
		}
		if p.keep > 0 && p.keep < len(parts) {
			parts = parts[len(parts)-p.keep:]
		}
		value = strings.Join(parts, ".")
		if p.letter < 'a' {
			value = escape(value)
		}
		b.WriteString(value)
	}
	// What is too long for a name loses labels on the left.
	name := strings.TrimSuffix(b.String(), ".")
	for len(name) > 253 {
		_, rest, ok := strings.Cut(name, ".")
		if !ok {
			break
		}
		name = rest
	}
	return name, nil
}

// splitAny splits at each of the characters in split, also when that leaves nothing between
// two of them.
func splitAny(s, split string) []string {
	var parts []string
	for {
		i := strings.IndexAny(s, split)
		if i < 0 {
			return append(parts, s)
		}
		parts, s = append(parts, s[:i]), s[i+1:]
	}
}

// value gives what a macro stands for.
func (c *check) value(letter byte, domain string) (string, error) {
	switch letter {
	case 's':
		return c.local + "@" + c.domain, nil
	case 'l':
		return c.local, nil
	case 'o':
		return c.domain, nil
	case 'd':
		return domain, nil
	case 'i':
		if c.ip.Is4() {
			return c.ip.String(), nil
		}
		var digits []string
		for _, b := range c.ip.AsSlice() {
			digits = append(digits, fmt.Sprintf("%x.%x", b>>4, b&15))
		}
		return strings.Join(digits, "."), nil
	case 'v':
		if c.ip.Is4() {
			return "in-addr", nil
		}
		return "ip6", nil
	case 'h':
		return c.helo, nil
	}
	// p: a name of the server, best the domain itself or one in it.
	if err := c.count(); err != nil {
		return "", err
	}
	names := c.validated()
	if i := slices.IndexFunc(names, func(n string) bool { return strings.EqualFold(n, domain) }); i >= 0 {
		return names[i], nil
	}
	if i := slices.IndexFunc(names, func(n string) bool { return below(n, domain) }); i >= 0 {
		return names[i], nil
	}
	if len(names) > 0 {
		return names[0], nil
	}
	return "unknown", nil
}

// escape writes what a URL cannot have as %XX.
func escape(s string) string {
	var b strings.Builder
	for i := range len(s) {
		c := s[i]
		if c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || strings.IndexByte("-._~", c) >= 0 {
			b.WriteByte(c)
		} else {
			fmt.Fprintf(&b, "%%%02X", c)
		}
	}
	return b.String()
}
