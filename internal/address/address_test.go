// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

package address

import (
	"strings"
	"testing"
)

func TestParse(t *testing.T) {
	for in, want := range map[string]string{
		"Ada.Lovelace@Example.COM": "ada.lovelace@example.com",
		"info+tag@example.com.":    "info+tag@example.com",
		"info@Bücher.example":      "info@xn--bcher-kva.example",
		"JOSÉ@example.com":        "josé@example.com",
		"o'neil/sales@example.com": "o'neil/sales@example.com",
	} {
		got, err := Parse(in)
		if err != nil || got.String() != want {
			t.Errorf("%q: got %q, %v; want %q", in, got, err, want)
		}
	}
	for _, bad := range []string{
		"", "ada", "@example.com", "ada@", "ada@localhost", ".ada@example.com", "ada.@example.com", "a..b@example.com",
		"a b@example.com", `"a"@example.com`, "a\x00b@example.com", "a\r\nb@example.com", "a@b@example.com",
		"ada@exa mple.com", "ada@-.example", "ada@a..example", strings.Repeat("a", 65) + "@example.com", "\xff@example.com",
		"ada@" + strings.Repeat("a", 64) + ".example",
	} {
		if got, err := Parse(bad); err == nil {
			t.Errorf("%q is accepted as %q", bad, got)
		}
	}
}

func TestParseRemote(t *testing.T) {
	for in, want := range map[string]string{
		"Ada.Lovelace@Example.ORG": "Ada.Lovelace@example.org",
		"info@Bücher.example":      "info@xn--bcher-kva.example",
		`"a b\"@c"@example.org`:    `"a b\"@c"@example.org`,
	} {
		got, err := ParseRemote(in)
		if err != nil || got.String() != want {
			t.Errorf("%q: got %q, %v; want %q", in, got, err, want)
		}
	}
	for _, bad := range []string{
		"", "@example.org", "ada@", "a b@example.org", `"a"b"@example.org`, `"a\"@example.org`, "\"a\r\nb\"@example.org", "a>b@example.org",
		`"` + strings.Repeat("a", 63) + `"@example.org`,
	} {
		if got, err := ParseRemote(bad); err == nil {
			t.Errorf("%q is accepted as %q", bad, got)
		}
	}
}
