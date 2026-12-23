// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

package freemail

import "testing"

func TestIs(t *testing.T) {
	for domain, want := range map[string]bool{
		"gmail.com": true, "Hotmail.NL": true, "ziggo.nl.": true, "telenet.be": true,
		"example.com": false, "mail.gmail.com": false, "coscoshipping.nl": false, "": false,
	} {
		if got := Is(domain); got != want {
			t.Errorf("%q: %v, want %v", domain, got, want)
		}
	}
}
