// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

// Package address reads the mail addresses and domains this server has mail for, in the
// one form they are stored and compared in.
package address

import (
	"errors"
	"fmt"
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"

	"golang.org/x/net/idna"
	"golang.org/x/text/unicode/norm"
)

// Address is a mail address in its stored form.
type Address struct {
	// Local is the part before the @: lower case, Unicode NFC.
	Local string
	// Domain is in lower case ASCII (xn--... for an internationalised name).
	Domain string
}

func (a Address) String() string { return a.Local + "@" + a.Domain }

// Parse reads an address such as Ada@Example.com.
func Parse(s string) (Address, error) {
	at := strings.LastIndexByte(s, '@')
	if at < 0 {
		return Address{}, fmt.Errorf("address %q has no @", s)
	}
	domain, err := Domain(s[at+1:])
	if err != nil {
		return Address{}, err
	}
	local, err := localPart(s[:at])
	if err != nil {
		return Address{}, fmt.Errorf("address %q: %w", s, err)
	}
	return Address{Local: local, Domain: domain}, nil
}

// ParseRemote reads an address at another server. Only that server knows what the part
// before the @ means, so it stays as it is, also in the quoted form.
func ParseRemote(s string) (Address, error) {
	at := strings.LastIndexByte(s, '@')
	if at < 1 {
		return Address{}, fmt.Errorf("address %q is not complete", s)
	}
	domain, err := Domain(s[at+1:])
	if err != nil {
		return Address{}, err
	}
	local := s[:at]
	if _, err := localPart(local); err != nil && !quoted.MatchString(local) || len(local) > 64 {
		return Address{}, fmt.Errorf("address %q is not valid", s)
	}
	return Address{Local: local, Domain: domain}, nil
}

// quoted is the form "a b" (RFC 5321, 4.1.2).
var quoted = regexp.MustCompile(`^"(?:[ !#-\[\]-~]|\\[ -~])*"$`)

// Domain reads a domain name such as Bücher.example.
func Domain(s string) (string, error) {
	name, err := idna.Lookup.ToASCII(strings.TrimSuffix(s, "."))
	if err != nil {
		return "", fmt.Errorf("domain %q is not valid", s)
	}
	if len(name) > 253 || !strings.Contains(name, ".") {
		return "", fmt.Errorf("domain %q is not valid", s)
	}
	for label := range strings.SplitSeq(name, ".") {
		if label == "" || len(label) > 63 {
			return "", fmt.Errorf("domain %q is not valid", s)
		}
	}
	return name, nil
}

// localPart takes the dot-atom form, with letters of every script. The quoted form
// ("a b"@example.com) is refused: nobody has such a mailbox.
func localPart(s string) (string, error) {
	if !utf8.ValidString(s) {
		return "", errors.New("not valid UTF-8")
	}
	s = norm.NFC.String(strings.ToLower(s))
	if s == "" || len(s) > 64 {
		return "", errors.New("the part before the @ must have 1 to 64 bytes")
	}
	for atom := range strings.SplitSeq(s, ".") {
		if atom == "" {
			return "", errors.New("a dot at the start, at the end or next to another one")
		}
	}
	for _, r := range s {
		if strings.ContainsRune("\"(),:;<>@[\\]", r) || unicode.IsSpace(r) || !unicode.IsPrint(r) {
			return "", fmt.Errorf("character %q is not allowed", r)
		}
	}
	return s, nil
}
