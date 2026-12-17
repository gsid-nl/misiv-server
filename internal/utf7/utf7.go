// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

// Package utf7 writes and reads the names of mailboxes as IMAP4rev1 has them, and Dovecot on its
// disk: modified UTF-7.
package utf7

import (
	"encoding/base64"
	"strings"
	"unicode/utf16"
	"unicode/utf8"
)

// encoding is the base64 of the names of mailboxes in IMAP4rev1 (RFC 3501, 5.1.3).
var encoding = base64.NewEncoding("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+,").WithPadding(base64.NoPadding)

// Encode writes a name as IMAP4rev1 has it.
func Encode(name string) string {
	plain := func(r rune) bool { return r >= ' ' && r <= '~' }
	var b strings.Builder
	for name != "" {
		other := strings.IndexFunc(name, func(r rune) bool { return !plain(r) })
		if other < 0 {
			other = len(name)
		}
		b.WriteString(strings.ReplaceAll(name[:other], "&", "&-"))
		name = name[other:]
		end := strings.IndexFunc(name, plain)
		if end < 0 {
			end = len(name)
		}
		if end == 0 {
			continue
		}
		var units []byte
		for _, u := range utf16.Encode([]rune(name[:end])) {
			units = append(units, byte(u>>8), byte(u))
		}
		b.WriteString("&" + encoding.EncodeToString(units) + "-")
		name = name[end:]
	}
	return b.String()
}

// Decode reads a name of IMAP4rev1, and ok false for what is none.
func Decode(s string) (name string, ok bool) {
	var b strings.Builder
	for {
		plain, rest, found := strings.Cut(s, "&")
		b.WriteString(plain)
		if !found {
			return b.String(), true
		}
		encoded, rest, found := strings.Cut(rest, "-")
		if !found {
			return "", false
		}
		s = rest
		if encoded == "" {
			b.WriteByte('&')
			continue
		}
		bytes, err := encoding.DecodeString(encoded)
		if err != nil || len(bytes)%2 != 0 {
			return "", false
		}
		units := make([]uint16, len(bytes)/2)
		for i := range units {
			units[i] = uint16(bytes[2*i])<<8 | uint16(bytes[2*i+1])
		}
		for _, r := range utf16.Decode(units) {
			if r == utf8.RuneError {
				return "", false
			}
			b.WriteRune(r)
		}
	}
}
