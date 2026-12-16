// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

package spf

import (
	"context"
	"net"
	"net/netip"
	"slices"
	"strings"
	"testing"
)

// zone is a DNS for tests: records by name and type. A name with TIMEOUT does not answer for
// the types it has no records of.
type zone map[string]map[string][]any

func (z zone) get(name, kind string) ([]any, error) {
	if !strings.HasSuffix(name, ".") {
		panic("a name without a dot at the end: " + name)
	}
	found := z[strings.ToLower(strings.TrimSuffix(name, "."))]
	if records := found[kind]; len(records) > 0 {
		return records, nil
	}
	if _, ok := found["TIMEOUT"]; ok {
		return nil, &net.DNSError{Err: "timeout", Name: name, IsTimeout: true}
	}
	return nil, &net.DNSError{Err: "no such host", Name: name, IsNotFound: true}
}

func (z zone) LookupTXT(_ context.Context, name string) ([]string, error) {
	records, err := z.get(name, "TXT")
	var list []string
	for _, r := range records {
		list = append(list, r.(string))
	}
	return list, err
}

func (z zone) LookupMX(_ context.Context, name string) ([]*net.MX, error) {
	records, err := z.get(name, "MX")
	var list []*net.MX
	for _, r := range records {
		host, _ := r.(string)
		if pair, ok := r.([]any); ok {
			host = pair[1].(string)
		}
		list = append(list, &net.MX{Host: host + "."})
	}
	return list, err
}

func (z zone) LookupNetIP(_ context.Context, network, name string) ([]netip.Addr, error) {
	records, err := z.get(name, map[string]string{"ip4": "A", "ip6": "AAAA"}[network])
	var list []netip.Addr
	for _, r := range records {
		list = append(list, netip.MustParseAddr(r.(string)))
	}
	return list, err
}

func (z zone) LookupAddr(_ context.Context, addr string) ([]string, error) {
	var labels []string
	if ip := netip.MustParseAddr(addr); ip.Is4() {
		labels = append(strings.Split(addr, "."), "in-addr", "arpa")
		slices.Reverse(labels[:4])
	} else {
		for _, c := range slices.Backward([]byte(strings.ReplaceAll(ip.StringExpanded(), ":", ""))) {
			labels = append(labels, string(c))
		}
		labels = append(labels, "ip6", "arpa")
	}
	records, err := z.get(strings.Join(labels, ".")+".", "PTR")
	var list []string
	for _, r := range records {
		list = append(list, r.(string)+".")
	}
	return list, err
}

// rr makes the records of one type.
func rr(kind string, values ...any) map[string][]any { return map[string][]any{kind: values} }

func TestCheck(t *testing.T) {
	many := func(n int) []any {
		var list []any
		for range n {
			list = append(list, "none.example")
		}
		return list
	}
	for record, test := range map[string]struct {
		four, six string // the results for 192.0.2.1 and 2001:db8::1
		more      zone
	}{
		"":                                 {None, None, nil},
		"v=spf1":                           {Neutral, Neutral, nil},
		"V=SPF1 -ALL":                      {Fail, Fail, nil},
		"v=spf10 -all":                     {None, None, nil},
		"v=spf1 ip4:192.0.2.0/24 ~all":     {Pass, SoftFail, nil},
		"v=spf1  ip6:2001:db8::/32   ?all": {Neutral, Pass, nil},
		"v=spf1 -ip4:192.0.2.1 +all":       {Fail, Pass, nil},
		"v=spf1 ip4:192.0.2.0/0 -all":      {Pass, Fail, nil},
		"v=spf1 x=%{c} all":                {PermError, PermError, nil},
		"v=spf1 moo=a:b/c%{d} all":         {Pass, Pass, nil},
		"v=spf1 all exp=why.example.org":   {Pass, Pass, nil},

		// One mistake anywhere is enough.
		"v=spf1 all ip4:192.0.2.256":           {PermError, PermError, nil},
		"v=spf1 all ip4:192.0.2.1/33":          {PermError, PermError, nil},
		"v=spf1 all ip4:192.0.2.1/":            {PermError, PermError, nil},
		"v=spf1 all ip4:192.0.2.1/024":         {PermError, PermError, nil},
		"v=spf1 all ip4:2001:db8::1":           {PermError, PermError, nil},
		"v=spf1 all ip6:192.0.2.1":             {PermError, PermError, nil},
		"v=spf1 all ip6:fe80::1%eth0":          {PermError, PermError, nil},
		"v=spf1 all ip4":                       {PermError, PermError, nil},
		"v=spf1 all:x":                         {PermError, PermError, nil},
		"v=spf1 all a:":                        {PermError, PermError, nil},
		"v=spf1 all a:example":                 {PermError, PermError, nil},
		"v=spf1 all a:192.0.2.1":               {PermError, PermError, nil},
		"v=spf1 all a/33":                      {PermError, PermError, nil},
		"v=spf1 all a//129":                    {PermError, PermError, nil},
		"v=spf1 all include":                   {PermError, PermError, nil},
		"v=spf1 all exists:%{x}.example.org":   {PermError, PermError, nil},
		"v=spf1 all exists:%{d0}":              {PermError, PermError, nil},
		"v=spf1 all exists:100%.example.org":   {PermError, PermError, nil},
		"v=spf1 all a:é.example.org":           {PermError, PermError, nil},
		"v=spf1 all a:\n":                      {PermError, PermError, nil},
		"v=spf1 all ptr/24":                    {PermError, PermError, nil},
		"v=spf1 all mx=example.org -mx=a":      {PermError, PermError, nil},
		"v=spf1 all include=a.example.org b":   {PermError, PermError, nil},
		"v=spf1 all redirect=a.b redirect=c.d": {PermError, PermError, nil},
		"v=spf1\tall":                          {None, None, nil},

		"v=spf1 a -all":                                  {Pass, Fail, zone{"example.org": rr("A", "192.0.2.1")}},
		"v=spf1 a:www.example.org/24//64 -all":           {Pass, Pass, zone{"www.example.org": {"A": {"198.51.100.1", "192.0.2.99"}, "AAAA": {"2001:db8::99"}}}},
		"v=spf1 a:www.example.org. -all":                 {Pass, Fail, zone{"www.example.org": rr("A", "192.0.2.1")}},
		"v=spf1 mx -all":                                 {Pass, Pass, zone{"example.org": rr("MX", "a.example", "mx.example"), "mx.example": {"A": {"192.0.2.1"}, "AAAA": {"2001:db8::1"}}}},
		"v=spf1 mx//32 -all":                             {Fail, Pass, zone{"example.org": rr("MX", "mx.example"), "mx.example": rr("AAAA", "2001:db8:ffff::")}},
		"v=spf1 mx all":                                  {PermError, PermError, zone{"example.org": rr("MX", many(11)...)}},
		"v=spf1 exists:%{ir}.%{v}.list.example.org -all": {Pass, Fail, zone{"1.2.0.192.in-addr.list.example.org": rr("A", "127.0.0.2")}},
		"v=spf1 ptr -all": {Pass, Pass, zone{"1.2.0.192.in-addr.arpa": rr("PTR", "fake.example.org", "mail.Example.org"), "mail.example.org": {"A": {"192.0.2.1"}, "AAAA": {"2001:db8::1"}},
			"fake.example.org": rr("A", "192.0.2.2"), "1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.b.d.0.1.0.0.2.ip6.arpa": rr("PTR", "mail.example.org")}},
		"v=spf1 ptr:example.net -all": {Fail, Fail, zone{"1.2.0.192.in-addr.arpa": rr("PTR", "notexample.net"), "notexample.net": rr("A", "192.0.2.1")}},

		"v=spf1 include:one.example include:two.example -all":        {Pass, Fail, zone{"one.example": rr("TXT", "v=spf1 -all"), "two.example": rr("TXT", "v=spf1 ip4:192.0.2.1 ~all")}},
		"v=spf1 include:none.example all":                            {PermError, PermError, nil},
		"v=spf1 include:wrong.example all":                           {PermError, PermError, zone{"wrong.example": rr("TXT", "v=spf1 x")}},
		"v=spf1 include:away.example all":                            {TempError, TempError, zone{"away.example": rr("TIMEOUT")}},
		"v=spf1 a:away.example all":                                  {TempError, TempError, zone{"away.example": rr("TIMEOUT")}},
		"v=spf1 all a:away.example":                                  {Pass, Pass, zone{"away.example": rr("TIMEOUT")}},
		"v=spf1 redirect=two.example":                                {Pass, SoftFail, zone{"two.example": rr("TXT", "v=spf1 ip4:192.0.2.1 ~all")}},
		"v=spf1 redirect=none.example":                               {PermError, PermError, nil},
		"v=spf1 redirect=two.example -all":                           {Fail, Fail, zone{"two.example": rr("TXT", "v=spf1 +all")}},
		"v=spf1 include:example.org all":                             {PermError, PermError, nil},
		"v=spf1 redirect=example.org":                                {PermError, PermError, nil},
		"v=spf1 a:1.example.org a:2.example.org a:3.example.org all": {PermError, Pass, nil},
		"v=spf1" + strings.Repeat(" a", 10) + " all":                 {Pass, Pass, zone{"example.org": rr("A", "198.51.100.1")}},
		"v=spf1" + strings.Repeat(" a", 11) + " all":                 {PermError, PermError, zone{"example.org": rr("A", "198.51.100.1")}},
	} {
		dns := zone{}
		for name, records := range test.more {
			dns[name] = records
		}
		if record != "" {
			own := map[string][]any{"TXT": {"something else", record}}
			for kind, values := range dns["example.org"] {
				own[kind] = values
			}
			dns["example.org"] = own
		}
		for ip, want := range map[string]string{"192.0.2.1": test.four, "2001:db8::1": test.six, "::ffff:192.0.2.1": test.four} {
			got, err := Check(t.Context(), dns, netip.MustParseAddr(ip), "mail.example.org", "ada@example.org")
			if got != want || (err != nil) != (want == TempError || want == PermError) {
				t.Errorf("%q, %s: got %s, %v, want %s", record, ip, got, err, want)
			}
		}
	}
}

func TestSender(t *testing.T) {
	dns := zone{
		"example.org":            rr("TXT", "v=spf1 exists:%{l}.user.%{o} exists:%{h}.helo.example.org -all"),
		"mail.example.org":       rr("TXT", "v=spf1 exists:%{s}.example.org ~all"),
		"two.example":            rr("TXT", "v=spf1 -all", "v=spf1 +all"),
		"away.example":           rr("TIMEOUT"),
		"ada.user.example.org":   rr("A", "127.0.0.1"),
		"a.b.c.helo.example.org": rr("A", "127.0.0.1"),

		"postmaster@mail.example.org.example.org": rr("A", "127.0.0.1"),
	}
	for _, test := range []struct{ helo, sender, want string }{
		{"mail.example.org", "ada@example.org", Pass},
		{"mail.example.org", "ada@EXAMPLE.ORG", Pass},
		{"mail.example.org", "eve@example.org", Fail},
		{"mail.example.org", `"e ve"@example.org`, Fail},
		{"a.b.c", "eve@example.org", Pass},
		{"mail.example.org", "", Pass},
		{"localhost", "", None},
		{"", "", None},
		{"[192.0.2.1]", "", None},
		{"mail.example.org", "ada@a..example.org", None},
		{"mail.example.org", "ada@" + strings.Repeat("a", 64) + ".example.org", None},
		{"mail.example.org", "ada@none.example", None},
		{"mail.example.org", "ada@two.example", PermError},
		{"mail.example.org", "ada@away.example", TempError},
	} {
		if got, err := Check(t.Context(), dns, netip.MustParseAddr("192.0.2.1"), test.helo, test.sender); got != test.want {
			t.Errorf("%s, %s: got %s, %v, want %s", test.helo, test.sender, got, err, test.want)
		}
	}
}

// The examples of RFC 7208, 7.4, and some more.
func TestExpand(t *testing.T) {
	dns := zone{
		"3.2.0.192.in-addr.arpa": rr("PTR", "other.example", "mx.mail.example.com"),
		"other.example":          rr("A", "192.0.2.3"), "mx.mail.example.com": rr("A", "192.0.2.3"),
	}
	for macro, want := range map[string]string{
		"%{s}": "strong-bad@email.example.com", "%{o}": "email.example.com", "%{d}": "email.example.com", "%{d4}": "email.example.com",
		"%{d3}": "email.example.com", "%{d2}": "example.com", "%{d1}": "com", "%{dr}": "com.example.email", "%{d2r}": "example.email",
		"%{l}": "strong-bad", "%{l-}": "strong.bad", "%{lr}": "strong-bad", "%{lr-}": "bad.strong", "%{l1r-}": "strong",
		"%{ir}.%{v}._spf.%{d2}": "3.2.0.192.in-addr._spf.example.com", "%{lr-}.lp._spf.%{d2}": "bad.strong.lp._spf.example.com",
		"%{lr-}.lp.%{ir}.%{v}._spf.%{d2}":   "bad.strong.lp.3.2.0.192.in-addr._spf.example.com",
		"%{ir}.%{v}.%{l1r-}.lp._spf.%{d2}":  "3.2.0.192.in-addr.strong.lp._spf.example.com",
		"%{d2}.trusted-domains.example.net": "example.com.trusted-domains.example.net",
		"%%-%_-%-.example.org":              "%- -%20.example.org",
		"%{S}":                              "strong-bad%40email.example.com",
		"%{h}.%{p}":                         "helo.example.other.example",
		"%{d100000000000000000001}":         "email.example.com",
		strings.Repeat("%{d}.", 20) + "a.b": "example.com." + strings.Repeat("email.example.com.", 13) + "a.b",
	} {
		c := &check{ctx: t.Context(), dns: dns, ip: netip.MustParseAddr("192.0.2.3"), family: "ip4", bits: 32, local: "strong-bad", domain: "email.example.com", helo: "helo.example"}
		if got, err := c.expand(macro, "email.example.com"); err != nil || got != want {
			t.Errorf("%s: got %q, %v, want %q", macro, got, err, want)
		}
	}
	c := &check{ctx: t.Context(), dns: dns, ip: netip.MustParseAddr("2001:db8::cb01"), family: "ip6", bits: 128, local: "strong-bad", domain: "email.example.com"}
	const want = "1.0.b.c.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.b.d.0.1.0.0.2.ip6._spf.example.com"
	if got, err := c.expand("%{ir}.%{v}._spf.%{d2}", "email.example.com"); err != nil || got != want {
		t.Errorf("got %q, %v", got, err)
	}
	if got, err := c.expand("%{p}.example", "email.example.com"); err != nil || got != "unknown.example" {
		t.Errorf("got %q, %v", got, err)
	}
	// The domain itself goes first, then a name in it.
	c.namesKnown, c.names = true, []string{"a.example", "www.example.com", "example.com"}
	for domain, want := range map[string]string{"example.com": "example.com", "example.net": "a.example", "com": "www.example.com"} {
		if got, _ := c.expand("%{p}", domain); got != want {
			t.Errorf("%s: got %s, want %s", domain, got, want)
		}
	}
}

func FuzzParse(f *testing.F) {
	for _, s := range []string{"v=spf1 a:%{d}/24//64 mx -all", "v=spf1 exists:%{l1r+-}.%_ redirect=a.b exp=%%"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		Check(context.Background(), zone{"example.org": rr("TXT", s)}, netip.MustParseAddr("192.0.2.1"), "h", "a@example.org")
	})
}
