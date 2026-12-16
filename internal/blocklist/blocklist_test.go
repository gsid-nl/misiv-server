// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

package blocklist

import (
	"fmt"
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
		"26.2.0.192.junk.example":  {"127.0.1.110"},
		"27.2.0.192.bl.example":    {"127.255.255.254"},
		"27.2.0.192.other.example": {"127.0.0.1"},
		"27.2.0.192.junk.example":  {"198.51.100.1"},
		"1.0.0.127.bl.example":     {"127.0.0.2"},
		"5.1.168.192.bl.example":   {"127.0.0.2"},
		"1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.b.d.0.1.0.0.2.bl.example": {"127.0.0.3"},
	}
	var log strings.Builder
	c := New(dns, Lists{Refuse: []string{"bl.example", "other.example"}, Junk: []string{"junk.example"}}, slog.New(slog.NewTextHandler(&log, nil)))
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

func TestLookDomains(t *testing.T) {
	dns := testdns.Records{
		"bad.example.dbl.example":           {"127.0.1.2"},
		"bad.example.uri.example":           {"127.0.0.64"},
		"shop.co.uk.uri.example":            {"127.0.0.64"},
		"co.uk.uri.example":                 {"127.0.0.64"},
		"somebody.github.io.uri.example":    {"127.0.0.64"},
		"xn--bcher-kva.example.dbl.example": {"127.0.1.4"},
		"hacked.example.dbl.example":        {"127.0.1.104"},
		"2.1.dbl.example":                   {"127.0.0.2"},
		"192.0.2.1.dbl.example":             {"127.0.1.255"},
		"broken.example.dbl.example":        {testdns.Broken},
	}
	c := New(dns, Lists{Refuse: []string{"uri.example"}, Domains: []string{"dbl.example", "uri.example"}}, slog.New(slog.DiscardHandler))
	for _, test := range []struct {
		names string
		want  []string
	}{
		{"good.example a.b.BAD.example. bad.example", []string{"bad.example dbl.example", "bad.example uri.example"}},
		{"www.shop.co.uk co.uk somebody.github.io other.github.io", []string{"shop.co.uk uri.example", "somebody.github.io uri.example"}},
		{"www.b\u00fccher.example B\u00dcCHER\u3002example", []string{"xn--bcher-kva.example dbl.example"}},
		{"a_b.bad.example", []string{"bad.example dbl.example", "bad.example uri.example"}},
		{"hacked.example broken.example 192.0.2.1 [2001:db8::1] localhost . .. a..b -.- xn--0.example", nil},
	} {
		var got []string
		for _, l := range c.LookDomains(t.Context(), strings.Split(test.names, " ")) {
			if l.Refuse {
				t.Errorf("%s is refused", l.Domain)
			}
			got = append(got, l.Domain+" "+l.List)
		}
		if !slices.Equal(got, test.want) {
			t.Errorf("%s: %q, want %q", test.names, got, test.want)
		}
	}
	var many []string
	for i := range maxDomains {
		many = append(many, fmt.Sprintf("www.%d.example", i), fmt.Sprintf("%d.example", i))
	}
	if got := c.LookDomains(t.Context(), append(many, "bad.example")); got != nil {
		t.Errorf("after %d domains: %v", maxDomains, got)
	}
	if got := c.LookDomains(t.Context(), append(many[2:], "bad.example")); len(got) != 2 {
		t.Errorf("the last of %d domains: %v", maxDomains, got)
	}
}
