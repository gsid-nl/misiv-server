// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

package sieve

import (
	"strconv"
	"strings"
	"unicode/utf8"
)

// Script is a script that is read and checked, ready to run.
type Script struct {
	commands []*Command
	have     map[string]bool
	// known are the extensions of the server, for ihave.
	known map[string]bool
	// Requires are the extensions it asks for.
	Requires []string
}

// implies are extensions that come with another one.
var implies = map[string][]string{"spamtestplus": {"spamtest"}, "vacation-seconds": {"vacation"}}

// Compile reads and checks a script. known are the extensions to allow; nil is all of
// Extensions.
func Compile(text string, known []string) (*Script, error) {
	if known == nil {
		known = Extensions
	}
	list, err := parse(text)
	if err != nil {
		return nil, err
	}
	s := &Script{commands: list, have: map[string]bool{}, known: map[string]bool{}}
	c := &checker{have: s.have, known: s.known}
	for _, e := range known {
		c.known[e] = true
	}
	for _, cmd := range list {
		if cmd.Name != "require" {
			break
		}
		if len(cmd.Args) != 1 || cmd.Args[0].Strings == nil {
			return nil, errorAt(cmd.Line, "require takes a list of extensions")
		}
		for _, e := range cmd.Args[0].Strings {
			e = strings.ToLower(e)
			if !c.known[e] {
				return nil, errorAt(cmd.Line, "this server does not have the extension %q", e)
			}
			if !s.have[e] {
				s.Requires = append(s.Requires, e)
			}
			s.have[e] = true
			for _, also := range implies[e] {
				s.have[also] = true
			}
		}
	}
	if s.have["encoded-character"] {
		if err := decodeAll(list); err != nil {
			return nil, err
		}
	}
	if err := c.commands(list, true); err != nil {
		return nil, err
	}
	return s, nil
}

// Has tells whether the script asked for an extension.
func (s *Script) Has(extension string) bool { return s.have[extension] }

func decodeAll(list []*Command) error {
	var tests func([]*Test) error
	args := func(args []Arg) error {
		for i := range args {
			for j, text := range args[i].Strings {
				decoded, err := decodeEncoded(text)
				if err != nil {
					return errorAt(args[i].Line, "%v", err)
				}
				args[i].Strings[j] = decoded
			}
		}
		return nil
	}
	tests = func(list []*Test) error {
		for _, t := range list {
			if err := args(t.Args); err != nil {
				return err
			}
			if err := tests(t.Tests); err != nil {
				return err
			}
		}
		return nil
	}
	for _, cmd := range list {
		if err := args(cmd.Args); err != nil {
			return err
		}
		if err := tests(cmd.Tests); err != nil {
			return err
		}
		if err := decodeAll(cmd.Block); err != nil {
			return err
		}
	}
	return nil
}

type encodingError string

func (e encodingError) Error() string { return string(e) }

// decodeEncoded replaces ${hex:...} and ${unicode:...} (RFC 5228, 2.4.2.4). One that is not
// well formed stays as it is.
func decodeEncoded(s string) (string, error) {
	if !strings.Contains(s, "${") {
		return s, nil
	}
	var b strings.Builder
	for {
		start := strings.Index(s, "${")
		if start < 0 {
			b.WriteString(s)
			return b.String(), nil
		}
		b.WriteString(s[:start])
		s = s[start:]
		end := strings.IndexByte(s, '}')
		if end < 0 {
			b.WriteString(s)
			return b.String(), nil
		}
		inner := s[2:end]
		kind, rest, ok := strings.Cut(inner, ":")
		var decoded string
		var good bool
		if ok {
			switch strings.ToLower(kind) {
			case "hex":
				decoded, good = decodeHex(rest)
			case "unicode":
				var err error
				if decoded, good, err = decodeUnicode(rest); err != nil {
					return "", err
				}
			}
		}
		if good {
			b.WriteString(decoded)
			s = s[end+1:]
		} else {
			b.WriteString("${")
			s = s[2:]
		}
	}
}

func hexWords(s string) ([]string, bool) {
	words := strings.FieldsFunc(s, func(r rune) bool { return r == ' ' || r == '\t' || r == '\r' || r == '\n' })
	for _, w := range words {
		for i := range len(w) {
			if !strings.ContainsRune("0123456789abcdefABCDEF", rune(w[i])) {
				return nil, false
			}
		}
	}
	return words, true
}

func decodeHex(s string) (string, bool) {
	words, ok := hexWords(s)
	if !ok {
		return "", false
	}
	var b []byte
	for _, w := range words {
		if len(w)%2 == 1 {
			w = "0" + w
		}
		for i := 0; i < len(w); i += 2 {
			n, _ := strconv.ParseUint(w[i:i+2], 16, 8)
			b = append(b, byte(n))
		}
	}
	return string(b), true
}

func decodeUnicode(s string) (string, bool, error) {
	words, ok := hexWords(s)
	if !ok {
		return "", false, nil
	}
	var b strings.Builder
	for _, w := range words {
		n, err := strconv.ParseUint(strings.TrimLeft(w, "0")+"0", 16, 32)
		if err != nil || len(strings.TrimLeft(w, "0")) > 6 {
			return "", false, encodingError("${unicode:" + w + "} is not a character")
		}
		r := rune(n >> 4)
		if !utf8.ValidRune(r) {
			return "", false, encodingError("${unicode:" + w + "} is not a character")
		}
		b.WriteRune(r)
	}
	return b.String(), true, nil
}
