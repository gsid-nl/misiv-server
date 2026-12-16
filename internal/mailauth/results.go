// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

package mailauth

import (
	"errors"
	"strings"
)

// methodResult is one result in an Authentication-Results field (RFC 8601): a check, what
// came out, and the values it was about, like header.from.
type methodResult struct {
	method, result string
	properties     map[string]string
}

var errResults = errors.New("a comment or a quoted text without an end")

// parseResults reads the results that another server wrote, after the name of that server.
// Words that are not a name with a value do not count, as servers write all kinds of things.
func parseResults(s string) ([]methodResult, error) {
	var list []methodResult
	p := scanner(s)
	for first := true; ; first = false {
		var r methodResult
		for {
			if err := p.space(); err != nil {
				return nil, err
			}
			if p == "" || p[0] == ';' {
				break
			}
			key, err := p.word("=;")
			if err != nil {
				return nil, err
			}
			if err := p.space(); err != nil {
				return nil, err
			}
			value := ""
			if p != "" && p[0] == '=' {
				p = p[1:]
				if err := p.space(); err != nil {
					return nil, err
				}
				// A value should have quotes when there is a = in it, but not all servers do that.
				if value, err = p.word(";"); err != nil {
					return nil, err
				}
			}
			key = strings.ToLower(key)
			if r.properties == nil {
				r.method, _, _ = strings.Cut(key, "/")
				r.result, r.properties = strings.ToLower(value), map[string]string{}
			} else if _, ok := r.properties[key]; !ok {
				r.properties[key] = value
			}
		}
		if !first && r.method != "" && r.result != "" {
			list = append(list, r)
		}
		if p == "" {
			return list, nil
		}
		p = p[1:]
	}
}

// scanner is the part of a field that is not read yet.
type scanner string

// space goes over white space and comments, which can have comments in them.
func (p *scanner) space() error {
	depth := 0
	for i := 0; i < len(*p); i++ {
		switch c := (*p)[i]; {
		case c == '(':
			depth++
		case c == ')' && depth > 0:
			depth--
		case c == '\\' && depth > 0:
			i++
		case depth == 0 && strings.IndexByte(" \t\r\n", c) < 0:
			*p = (*p)[i:]
			return nil
		}
	}
	*p = ""
	if depth > 0 {
		return errResults
	}
	return nil
}

// word reads up to white space, a comment or one of the characters in end. Quotes in it are
// gone after that.
func (p *scanner) word(end string) (string, error) {
	var b strings.Builder
	quoted := false
	i := 0
	for ; i < len(*p); i++ {
		c := (*p)[i]
		switch {
		case c == '"':
			quoted = !quoted
			continue
		case quoted && c == '\\' && i+1 < len(*p):
			i++
			c = (*p)[i]
		case !quoted && (strings.IndexByte(" \t\r\n(", c) >= 0 || strings.IndexByte(end, c) >= 0):
			*p = (*p)[i:]
			return b.String(), nil
		}
		b.WriteByte(c)
	}
	*p = ""
	if quoted {
		return "", errResults
	}
	return b.String(), nil
}
