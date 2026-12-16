// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

package spf

import (
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
)

// record is an SPF record. One mistake makes all of it invalid (RFC 7208, 4.6).
type record struct {
	directives []directive
	// redirect is the domain whose record counts when no directive matches.
	redirect string
}

// directive is a kind of servers, with the result for them.
type directive struct {
	result string
	name   string
	// domain can have macros. It is empty for the domain of the record.
	domain string
	// network is for ip4 and ip6.
	network netip.Prefix
	// bits4 and bits6 are how much of an address counts, for a and mx.
	bits4, bits6 int
}

var (
	results = map[byte]string{'+': Pass, '-': Fail, '~': SoftFail, '?': Neutral}
	// modifier is a name with a value. A mechanism has a : there, or a /.
	modifier = regexp.MustCompile(`^([A-Za-z][A-Za-z0-9._-]*)=(.*)$`)
	// lengths are the two at the end of a and mx: /24 for IPv4, and //64 for IPv6.
	lengths = regexp.MustCompile(`^(.*?)(?:/(\d+))?(?://(\d+))?$`)
)

func parse(text string) (record, error) {
	var r record
	if strings.ContainsFunc(text, func(r rune) bool { return r < ' ' || r > '~' }) {
		return r, errors.New("a character that is not possible")
	}
	seen := map[string]bool{}
	for _, term := range strings.Split(text, " ")[1:] {
		if term == "" {
			continue
		}
		m := modifier.FindStringSubmatch(term)
		if m == nil {
			d, err := parseDirective(term)
			if err != nil {
				return r, fmt.Errorf("%.60q: %w", term, err)
			}
			r.directives = append(r.directives, d)
			continue
		}
		name, value := strings.ToLower(m[1]), m[2]
		var err error
		switch name {
		case "redirect", "exp":
			if seen[name] {
				return r, errors.New("two times " + name)
			}
			seen[name] = true
			// The explanation is for people, and the answers of this server have their own.
			if err = checkDomain(value); err == nil && name == "redirect" {
				r.redirect = value
			}
		default:
			_, err = macros(value)
		}
		if err != nil {
			return r, fmt.Errorf("%.60q: %w", term, err)
		}
	}
	return r, nil
}

var errValue = errors.New("a value that is not possible")

func parseDirective(term string) (directive, error) {
	d := directive{result: Pass, bits4: 32, bits6: 128}
	if result, ok := results[term[0]]; ok {
		d.result, term = result, term[1:]
	}
	end := strings.IndexAny(term, ":/")
	if end < 0 {
		end = len(term)
	}
	value := term[end:]
	d.name = strings.ToLower(term[:end])
	argument, has := strings.CutPrefix(value, ":")
	switch d.name {
	case "all":
		if value != "" {
			return d, errValue
		}
		return d, nil
	case "ip4", "ip6":
		return d, d.parseNetwork(argument)
	case "include", "exists":
		d.domain = argument
		return d, checkDomain(argument)
	case "ptr":
		if value == "" {
			return d, nil
		}
		if !has {
			return d, errValue
		}
		d.domain = argument
		return d, checkDomain(argument)
	case "a", "mx":
		m := lengths.FindStringSubmatch(value)
		var err error
		if d.bits4, err = parseBits(m[2], 32); err != nil {
			return d, err
		}
		if d.bits6, err = parseBits(m[3], 128); err != nil {
			return d, err
		}
		if m[1] == "" {
			return d, nil
		}
		if d.domain, has = strings.CutPrefix(m[1], ":"); !has {
			return d, errValue
		}
		return d, checkDomain(d.domain)
	}
	return d, errors.New("an unknown mechanism")
}

// parseBits reads a length without zeros before it. Nothing is all of the address.
func parseBits(s string, most int) (int, error) {
	if s == "" {
		return most, nil
	}
	n, err := strconv.Atoi(s)
	if err != nil || n > most || len(s) > 1 && s[0] == '0' {
		return 0, errValue
	}
	return n, nil
}

func (d *directive) parseNetwork(s string) error {
	address, length, has := strings.Cut(s, "/")
	ip, err := netip.ParseAddr(address)
	if err != nil || ip.Is4() != (d.name == "ip4") || ip.Zone() != "" || has && length == "" {
		return errValue
	}
	bits, err := parseBits(length, ip.BitLen())
	if err != nil {
		return err
	}
	// Only bits has an error left, and they were checked.
	d.network, _ = ip.Prefix(bits)
	return nil
}
