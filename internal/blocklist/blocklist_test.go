// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

package blocklist

import (
	"log/slog"
	"net/netip"
	"slices"
	"strings"
	"testing"

	"github.com/gsid-nl/misiv-server/internal/testdns"
)

func TestLook(t *testing.T) {
	dns := testdns.Records{
		"25.2.0.192.bl.example":    {"127.0.0.2"},
		"25.2.0.192.other.example": {"127.0.0.9", "127.0.0.2"},
		"26.2.0.192.bl.example":    {testdns.Broken},
		"26.2.0.192.junk.example":  {"127.0.0.10"},
		"27.2.0.192.bl.example":    {"127.255.255.254"},
		"27.2.0.192.other.example": {"127.0.0.1"},
		"27.2.0.192.junk.example":  {"198.51.100.1"},
		"1.0.0.127.bl.example":     {"127.0.0.2"},
		"5.1.168.192.bl.example":   {"127.0.0.2"},
		"1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.b.d.0.1.0.0.2.bl.example": {"127.0.0.3"},
	}
	var log strings.Builder
	c := New(dns, []string{"bl.example", "other.example"}, []string{"junk.example"}, slog.New(slog.NewTextHandler(&log, nil)))
	for ip, want := range map[string][]string{
		"192.0.2.25": {"bl.example refuse", "other.example refuse"}, "192.0.2.26": {"junk.example"}, "192.0.2.27": nil, "192.0.2.28": nil,
		"::ffff:192.0.2.26": {"junk.example"}, "127.0.0.1": nil, "192.168.1.5": nil, "2001:db8::1": {"bl.example refuse"},
	} {
		var got []string
		for _, l := range c.Look(t.Context(), netip.MustParseAddr(ip)) {
			s := l.List
			if l.Refuse {
				s += " refuse"
			}
			got = append(got, s)
		}
		if !slices.Equal(got, want) {
			t.Errorf("%s: %q, want %q", ip, got, want)
		}
	}
	for _, want := range []string{"does not answer", "refuses to answer"} {
		if !strings.Contains(log.String(), want) {
			t.Errorf("not in the log: %s", want)
		}
	}
	if got := printable("See https://bl.example/?ip=1\r\n250 ok\x00é" + strings.Repeat("x", 300)); strings.ContainsAny(got, "\r\n\x00é") || len(got) != 200 {
		t.Errorf("printable gives %q", got)
	}
}
