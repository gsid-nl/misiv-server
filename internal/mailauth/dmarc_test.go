// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

package mailauth

import (
	"context"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/gsid-nl/misiv-server/internal/testdns"
)

// zone is a DNS that remembers what it was asked, and knows which names have an address.
type zone struct {
	testdns.Records
	hosts []string
	mu    sync.Mutex
	asked []string
}

func (z *zone) LookupTXT(ctx context.Context, name string) ([]string, error) {
	z.mu.Lock()
	z.asked = append(z.asked, name)
	z.mu.Unlock()
	return z.Records.LookupTXT(ctx, name)
}

func (z *zone) LookupNetIP(ctx context.Context, network, name string) ([]netip.Addr, error) {
	if slices.Contains(z.hosts, name) {
		return []netip.Addr{netip.MustParseAddr("192.0.2.1")}, nil
	}
	if name == "away.example.org." {
		return nil, &net.DNSError{Err: "timeout", IsTimeout: true}
	}
	return z.Records.LookupNetIP(ctx, network, name)
}

func newFinder(t *testing.T, records testdns.Records, hosts ...string) (*finder, *zone) {
	z := &zone{Records: records, hosts: hosts}
	return &finder{ctx: t.Context(), dns: z, known: map[string]found{}}, z
}

func TestParseRecord(t *testing.T) {
	plain := record{domain: "example.org", psd: 'u'}
	with := func(change func(r *record)) *record {
		r := plain
		change(&r)
		return &r
	}
	for text, want := range map[string]*record{
		"":                       nil,
		"v=spf1 -all":            nil,
		`v=DMARC1\; p=none`:      nil,
		"v=dmarc1; p=none":       nil,
		"v=DMARC2; p=none":       nil,
		"p=none; v=DMARC1":       nil,
		" v = DMARC1 ; p = none": &plain,
		"V=DMARC1;p=reject;":     with(func(r *record) { r.own, r.below, r.missing = policyReject, policyReject, policyReject }),
		"v=DMARC1; p=Reject; sp=quarantine;; what; x=y": with(func(r *record) { r.own, r.below, r.missing = policyReject, policyQuarantine, policyQuarantine }),
		"v=DMARC1; p=none; np=reject; adkim=s; aspf=S; psd=n": with(func(r *record) {
			r.missing, r.strictDKIM, r.strictSPF, r.psd = policyReject, true, true, 'n'
		}),
		"v=DMARC1; p=none; p=reject; adkim=x; aspf=; psd=maybe; t=no; pct=50": &plain,
		"v=DMARC1; p=none; t=y":        with(func(r *record) { r.test = true }),
		"v=DMARC1; p=none; pct=0":      with(func(r *record) { r.test = true }),
		"v=DMARC1; p=none; pct=0; t=n": &plain,

		// Without a policy that can be used it counts as none, if there is somebody who reads
		// the reports.
		"v=DMARC1":                           with(func(r *record) { r.wrong = true }),
		"v=DMARC1; p=all":                    with(func(r *record) { r.wrong = true }),
		"v=DMARC1; p=reject; sp=no":          with(func(r *record) { r.wrong = true }),
		"v=DMARC1; p=reject; np=; rua=a, b":  with(func(r *record) { r.wrong = true }),
		"v=DMARC1; rua=mailto:a@example.org": &plain,
		"v=DMARC1; p=reject; sp=no; rua=x, mailto:a@example.org!10m": &plain,
	} {
		got := parseRecord("example.org", text)
		if (got == nil) != (want == nil) || got != nil && *got != *want {
			t.Errorf("%q: got %+v, want %+v", text, got, want)
		}
	}
}

func TestOrganisation(t *testing.T) {
	const plain = "v=DMARC1; p=none"
	for _, test := range []struct {
		records testdns.Records
		domain  string
		want    string
		from    string // where the record is from
	}{
		{nil, "a.mail.example.com", "a.mail.example.com", ""},
		// The examples of RFC 9989.
		{testdns.Records{"_dmarc.mail.example.com": {plain}, "_dmarc.example.com": {plain}}, "a.mail.example.com", "example.com", "example.com"},
		{testdns.Records{"_dmarc.mail.example.com": {plain + "; psd=n"}, "_dmarc.example.com": {plain}}, "a.mail.example.com", "mail.example.com", "mail.example.com"},
		{testdns.Records{"_dmarc.com": {plain + "; psd=y"}}, "a.mail.example.com", "example.com", "com"},

		{testdns.Records{"_dmarc.com": {plain + "; psd=y"}, "_dmarc.example.com": {plain}}, "a.mail.example.com", "example.com", "example.com"},
		{testdns.Records{"_dmarc.com": {plain + "; psd=y"}, "_dmarc.mail.example.com": {plain}}, "a.mail.example.com", "example.com", "com"},
		{testdns.Records{"_dmarc.example.com": {plain + "; psd=y"}, "_dmarc.com": {testdns.Broken}}, "example.com", "example.com", "example.com"},
		{testdns.Records{"_dmarc.example.com": {plain, "something else"}}, "example.com", "example.com", "example.com"},
		{testdns.Records{"_dmarc.example.com": {plain, plain}}, "a.example.com", "a.example.com", ""},
		// A registry with a record that does not say it is one.
		{testdns.Records{"_dmarc.uk": {plain}, "_dmarc.co.uk": {plain}}, "a.example.co.uk", "example.co.uk", "co.uk"},
		{testdns.Records{"_dmarc.test": {plain}}, "a.example.test", "example.test", "test"},
		{testdns.Records{"_dmarc.co.uk": {plain + "; psd=n"}}, "a.example.co.uk", "co.uk", "co.uk"},
		{testdns.Records{"_dmarc.com": {testdns.Broken}}, "a.example.com", "", ""},
		{testdns.Records{"_dmarc.7.6.5.4.3.2.1": {plain + "; psd=y"}}, "a.9.8.7.6.5.4.3.2.1", "8.7.6.5.4.3.2.1", "7.6.5.4.3.2.1"},
	} {
		f, _ := newFinder(t, test.records)
		got, r, err := f.organisation(test.domain)
		from := ""
		if r != nil {
			from = r.domain
		}
		if got != test.want || from != test.from || (err != nil) != (test.want == "") {
			t.Errorf("%v, %s: got %s, record of %s, %v", test.records, test.domain, got, from, err)
		}
	}

	// However long a name is, DNS is asked for 8, and for each only once.
	f, z := newFinder(t, nil)
	f.wish("a.b.c.d.e.f.g.h.i.j.mail.example.com")
	f.aligned("a.b.c.d.e.f.g.h.i.j.mail.example.com", "example.com", false)
	f.aligned("a.b.c.d.e.f.g.h.i.j.mail.example.com", "example.net", false)
	slices.Sort(z.asked)
	want := []string{"_dmarc.a.b.c.d.e.f.g.h.i.j.mail.example.com.", "_dmarc.com.", "_dmarc.example.com.", "_dmarc.g.h.i.j.mail.example.com.",
		"_dmarc.h.i.j.mail.example.com.", "_dmarc.i.j.mail.example.com.", "_dmarc.j.mail.example.com.", "_dmarc.mail.example.com."}
	if !slices.Equal(z.asked, want) {
		t.Errorf("asked for %s", strings.Join(z.asked, ", "))
	}
}

func TestWish(t *testing.T) {
	const record = "v=DMARC1; p=none; sp=quarantine; np=reject"
	for _, test := range []struct {
		records testdns.Records
		domain  string
		want    policy
		from    string
	}{
		{testdns.Records{"_dmarc.example.org": {record}}, "example.org", policyNone, "example.org"},
		{testdns.Records{"_dmarc.example.org": {record}}, "www.example.org", policyQuarantine, "example.org"},
		{testdns.Records{"_dmarc.example.org": {record}}, "away.example.org", policyQuarantine, "example.org"},
		{testdns.Records{"_dmarc.example.org": {record}}, "nothing.example.org", policyReject, "example.org"},
		{testdns.Records{"_dmarc.example.org": {record + "; t=y"}}, "www.example.org", policyNone, "example.org"},
		{testdns.Records{"_dmarc.example.org": {record + "; t=y"}}, "nothing.example.org", policyQuarantine, "example.org"},
		{testdns.Records{"_dmarc.example.org": {"v=DMARC1; p=none; t=y"}}, "example.org", policyNone, "example.org"},
		{testdns.Records{"_dmarc.example.org": {"v=DMARC1; p=reject"}, "_dmarc.www.example.org": {record}}, "www.example.org", policyNone, "www.example.org"},
		{testdns.Records{"_dmarc.example.org": {"v=DMARC1; p=reject"}, "_dmarc.www.example.org": {record, record}}, "www.example.org", policyReject, "example.org"},
		{testdns.Records{"_dmarc.bank": {"v=DMARC1; p=reject; sp=quarantine; psd=y"}}, "example.bank", policyQuarantine, "bank"},
		{nil, "example.org", policyNone, ""},
	} {
		f, _ := newFinder(t, test.records, "www.example.org.", "example.org.", "example.bank.")
		got := f.wish(test.domain)
		from := ""
		if got.record != nil {
			from = got.record.domain
		}
		if got.policy != test.want || from != test.from || got.err != nil {
			t.Errorf("%v, %s: got %+v, record of %s", test.records, test.domain, got, from)
		}
	}
}

func TestDMARC(t *testing.T) {
	const reject = "v=DMARC1; p=reject"
	for name, test := range map[string]struct {
		records testdns.Records
		author  string
		spf     SPF
		dkim    []DKIM
		want    string
		action  Action
	}{
		"one registry is not one organisation": {testdns.Records{"_dmarc.example.co.uk": {reject}, "_dmarc.co.uk": {reject}}, "example.co.uk",
			SPF{Result: Pass, Domain: "evil.co.uk"}, []DKIM{{Result: Pass, Domain: "evil.co.uk"}, {Result: Pass, Domain: "co.uk"}}, Fail, Reject},
		"two parts with their own mail": {testdns.Records{"_dmarc.example.org": {reject}, "_dmarc.one.example.org": {reject + "; psd=n"}}, "a.one.example.org",
			SPF{Result: None}, []DKIM{{Result: Pass, Domain: "two.example.org"}}, Fail, Reject},
		"the same part": {testdns.Records{"_dmarc.example.org": {reject}, "_dmarc.one.example.org": {reject + "; psd=n"}}, "a.one.example.org",
			SPF{Result: None}, []DKIM{{Result: Fail, Domain: "a.one.example.org"}, {Result: Pass, Domain: "b.one.example.org"}}, Pass, Accept},
		"strict, other kinds": {testdns.Records{"_dmarc.example.org": {reject + "; adkim=s"}}, "example.org",
			SPF{Result: Pass, Domain: "a.example.org"}, []DKIM{{Result: Pass, Domain: "a.example.org"}}, Pass, Accept},
		"strict": {testdns.Records{"_dmarc.example.org": {reject + "; adkim=s"}}, "example.org",
			SPF{Result: None}, []DKIM{{Result: Pass, Domain: "a.example.org"}}, Fail, Reject},
		"no answer for what could pass": {testdns.Records{"_dmarc.example.org": {reject}, "_dmarc.a.example.org": {testdns.Broken}}, "example.org",
			SPF{Result: None}, []DKIM{{Result: Pass, Domain: "a.example.org"}}, TempError, Defer},
		"no answer for what could not": {testdns.Records{"_dmarc.example.org": {reject}, "_dmarc.a.example.org": {testdns.Broken}}, "example.org",
			SPF{Result: TempError, Domain: "evil.example"}, []DKIM{{Result: Fail, Domain: "a.example.org"}}, Fail, Reject},
		"no answer, quarantine": {testdns.Records{"_dmarc.example.org": {"v=DMARC1; p=quarantine"}}, "example.org",
			SPF{Result: TempError, Domain: "example.org"}, nil, TempError, Accept},
		"no policy in the record": {testdns.Records{"_dmarc.example.org": {"v=DMARC1; sp=reject"}}, "example.org",
			SPF{Result: None}, nil, PermError, Accept},
		"no answer for a record above": {testdns.Records{"_dmarc.org": {testdns.Broken}}, "example.org",
			SPF{Result: None}, nil, TempError, Accept},
	} {
		f, _ := newFinder(t, test.records)
		got := f.dmarc(test.author, f.wish(test.author), test.spf, test.dkim)
		if got.Result != test.want || got.Action != test.action || got.Domain != test.author {
			t.Errorf("%s: got %+v", name, got)
		}
	}
}

func FuzzParseRecord(f *testing.F) {
	f.Add("v=DMARC1; p=reject; sp=none; np=quarantine; adkim=s; aspf=r; psd=n; t=y; rua=mailto:a@example.org!10m,x")
	f.Fuzz(func(t *testing.T, s string) { parseRecord("example.org", s) })
}
