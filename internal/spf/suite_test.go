// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

package spf

import (
	"encoding/json"
	"net/netip"
	"os"
	"slices"
	"testing"
)

// TestSuite runs the test suite of RFC 7208. See testdata/suite.py.
func TestSuite(t *testing.T) {
	path := os.Getenv("MISIV_SPF_SUITE")
	if path == "" {
		t.Skip("MISIV_SPF_SUITE is not set")
	}
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var scenarios []struct {
		Name  string
		Zone  zone
		Tests map[string]struct {
			IP, Helo, Sender string
			Want             []string
		}
	}
	if err := json.Unmarshal(b, &scenarios); err != nil {
		t.Fatal(err)
	}
	count := 0
	for _, s := range scenarios {
		for name, test := range s.Tests {
			count++
			got, err := Check(t.Context(), s.Zone, netip.MustParseAddr(test.IP), test.Helo, test.Sender)
			if !slices.Contains(test.Want, got) {
				t.Errorf("%s, %s: got %s (%v), want %v", s.Name, name, got, err, test.Want)
			}
		}
	}
	t.Logf("%d tests", count)
}
