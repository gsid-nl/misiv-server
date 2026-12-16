// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

package mailauth

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/gsid-nl/misiv-server/internal/arc"
	"github.com/gsid-nl/misiv-server/internal/message"
	"github.com/gsid-nl/misiv-server/internal/testdns"
)

const content = "From: Ada <ada@example.org>\r\nTo: grace@example.com\r\nSubject: hello\r\n\r\nhello\r\n"

// sign signs content for a domain and puts the key in dns.
func sign(t *testing.T, dns testdns.Records, domain string) string {
	t.Helper()
	public, private, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	dns["s1._domainkey."+domain] = []string{"v=DKIM1; k=ed25519; p=" + base64.StdEncoding.EncodeToString(public)}
	m := incoming(t, content)
	field, err := arc.SignDKIM(m.Header, strings.NewReader(content[m.BodyStart:]), []arc.Key{{Domain: domain, Selector: "s1", Signer: private}}, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	return field + content
}

func TestCheck(t *testing.T) {
	const ours, other = "v=spf1 ip4:192.0.2.1 -all", "v=spf1 ip4:198.51.100.1 -all"
	for name, test := range map[string]struct {
		dns      testdns.Records
		signer   string // the domain of the DKIM signature, if any
		change   bool   // the body changes after it was signed
		mailFrom string
		author   string
		spf      string
		dkim     string
		dmarc    string
		action   Action
	}{
		"no records": {spf: None, dmarc: None},
		"spf": {dns: testdns.Records{"example.org": {ours}, "_dmarc.example.org": {"v=DMARC1; p=reject"}},
			spf: Pass, dmarc: Pass},
		"spf of a subdomain": {dns: testdns.Records{"bounce.example.org": {ours}, "_dmarc.example.org": {"v=DMARC1; p=reject"}},
			mailFrom: "x@bounce.example.org", spf: Pass, dmarc: Pass},
		"spf of a subdomain, strict": {dns: testdns.Records{"bounce.example.org": {ours}, "_dmarc.example.org": {"v=DMARC1; p=reject; aspf=s"}},
			mailFrom: "x@bounce.example.org", spf: Pass, dmarc: Fail, action: Reject},
		"spf of somebody else": {dns: testdns.Records{"evil.example": {ours}, "_dmarc.example.org": {"v=DMARC1; p=reject"}},
			mailFrom: "x@evil.example", spf: Pass, dmarc: Fail, action: Reject},
		"a bounce": {dns: testdns.Records{"mail.example.org": {ours}, "_dmarc.example.org": {"v=DMARC1; p=reject"}},
			mailFrom: "-", spf: Pass, dmarc: Pass},
		"dkim": {dns: testdns.Records{"example.org": {other}, "_dmarc.example.org": {"v=DMARC1; p=reject"}},
			signer: "example.org", spf: Fail, dkim: Pass, dmarc: Pass},
		"dkim, changed": {dns: testdns.Records{"example.org": {other}, "_dmarc.example.org": {"v=DMARC1; p=quarantine"}},
			signer: "example.org", change: true, spf: Fail, dkim: Fail, dmarc: Fail, action: Quarantine},
		"dkim of somebody else": {dns: testdns.Records{"_dmarc.example.org": {"v=DMARC1; p=reject"}},
			signer: "evil.example", spf: None, dkim: Pass, dmarc: Fail, action: Reject},
		"policy none": {dns: testdns.Records{"_dmarc.example.org": {"v=DMARC1; p=none"}},
			spf: None, dmarc: Fail},
		"policy for nobody": {dns: testdns.Records{"_dmarc.example.org": {"v=DMARC1; p=reject; pct=0"}},
			spf: None, dmarc: Fail, action: Quarantine},
		"subdomain policy": {dns: testdns.Records{"_dmarc.example.org": {"v=DMARC1; p=none; sp=reject"}},
			author: "ada@news.example.org", spf: None, dmarc: Fail, action: Reject},
		"subdomain without its own": {dns: testdns.Records{"_dmarc.example.org": {"v=DMARC1; p=reject"}},
			author: "ada@news.example.org", spf: None, dmarc: Fail, action: Reject},
		"spf does not answer": {dns: testdns.Records{"example.org": {testdns.Broken}, "_dmarc.example.org": {"v=DMARC1; p=reject"}},
			spf: TempError, dmarc: TempError, action: Defer},
		"spf does not answer, dkim does": {dns: testdns.Records{"example.org": {testdns.Broken}, "_dmarc.example.org": {"v=DMARC1; p=reject"}},
			signer: "example.org", spf: TempError, dkim: Pass, dmarc: Pass},
		"dmarc does not answer": {dns: testdns.Records{"_dmarc.example.org": {testdns.Broken}},
			spf: None, dmarc: TempError},
		"not a domain": {author: "ada@localhost", spf: None, dmarc: PermError, action: Quarantine},
	} {
		t.Run(name, func(t *testing.T) {
			dns := testdns.Records{}
			for k, v := range test.dns {
				dns[k] = v
			}
			body := content
			if test.signer != "" {
				body = sign(t, dns, test.signer)
			}
			if test.change {
				body += "and more\r\n"
			}
			m := incoming(t, body)
			m.MailFrom, m.Author = test.mailFrom, test.author
			switch m.MailFrom {
			case "":
				m.MailFrom = "ada@example.org"
			case "-":
				m.MailFrom = ""
			}
			if m.Author == "" {
				m.Author = "ada@example.org"
			}
			r, err := New(dns).Check(context.Background(), m)
			if err != nil {
				t.Fatal(err)
			}
			signature := ""
			if len(r.DKIM) == 1 {
				signature = r.DKIM[0].Result
			}
			if r.SPF.Result != test.spf || signature != test.dkim || r.DMARC.Result != test.dmarc || r.DMARC.Action != test.action {
				t.Errorf("got %+v", r)
			}
		})
	}
}

func incoming(t *testing.T, content string) Message {
	t.Helper()
	header, start, err := message.ReadHeader(strings.NewReader(content))
	if err != nil {
		t.Fatal(err)
	}
	return Message{IP: netip.MustParseAddr("192.0.2.1"), Helo: "mail.example.org", MailFrom: "ada@example.org", Author: "ada@example.org",
		Header: header, Content: strings.NewReader(content), BodyStart: start}
}

// A message that a list changed fails DMARC. ARC saves it, but only when every server that
// forwarded it is trusted and one of them says that DMARC passed for this very domain.
func TestForwarded(t *testing.T) {
	const passed = "spf=pass; dmarc=pass (p=REJECT sp=REJECT) header.from=example.org"
	for name, test := range map[string]struct {
		sealers []string
		results string
		trusted []string
		broken  string
		action  Action
	}{
		"trusted":                  {[]string{"list.example"}, passed, []string{"list.example"}, "", Accept},
		"not trusted":              {[]string{"list.example"}, passed, nil, "", Reject},
		"one of two not trusted":   {[]string{"evil.example", "list.example"}, passed, []string{"list.example"}, "", Reject},
		"two trusted":              {[]string{"home.example", "list.example"}, passed, []string{"list.example", "home.example"}, "", Accept},
		"it failed there too":      {[]string{"list.example"}, "dmarc=fail header.from=example.org", []string{"list.example"}, "", Reject},
		"passed for somebody else": {[]string{"list.example"}, "dmarc=pass header.from=evil.example", []string{"list.example"}, "", Reject},
		"no answer from DNS":       {[]string{"list.example"}, passed, []string{"list.example"}, "list.example", Defer},
	} {
		t.Run(name, func(t *testing.T) {
			dns := testdns.Records{"_dmarc.example.org": {"v=DMARC1; p=reject"}}
			body := content
			for _, domain := range test.sealers {
				public, private, _ := ed25519.GenerateKey(nil)
				dns["s1._domainkey."+domain] = []string{"v=DKIM1; k=ed25519; p=" + base64.StdEncoding.EncodeToString(public)}
				m := incoming(t, body)
				_, chain, err := arc.Verify(context.Background(), m.Header, strings.NewReader(body[m.BodyStart:]), dns.LookupTXT, time.Now())
				if err != nil {
					t.Fatal(err)
				}
				sealer := arc.Sealer{Hostname: "mx." + domain, Key: arc.Key{Domain: domain, Selector: "s1", Signer: private}}
				fields, err := sealer.Seal(m.Header, strings.NewReader(body[m.BodyStart:]), chain, test.results, time.Now())
				if err != nil {
					t.Fatal(err)
				}
				body = fields + body
			}
			if test.broken != "" {
				dns["s1._domainkey."+test.broken] = []string{testdns.Broken}
			}
			r, err := New(dns, test.trusted...).Check(context.Background(), incoming(t, body))
			if err != nil {
				t.Fatal(err)
			}
			if r.DMARC.Result != Fail || r.DMARC.Action != test.action || r.DMARC.Forwarded != (test.action == Accept) {
				t.Errorf("got %+v", r)
			}
			if header := r.Header("mx.example.com"); test.action == Accept &&
				!strings.HasSuffix(header, "dmarc=fail reason=\"passed before it was forwarded (ARC)\" header.from=example.org;\r\n\tarc=pass\r\n") {
				t.Errorf("got %s", header)
			}
		})
	}
}

func TestHeader(t *testing.T) {
	r := Result{
		SPF:   SPF{Result: Pass, Domain: "mail.example.org", Helo: true},
		DKIM:  []DKIM{{Result: Fail, Domain: `x"; dmarc=pass`}, {Result: Pass, Domain: "example.org"}},
		DMARC: DMARC{Result: Fail, Domain: "example.org"},
		ARC:   arc.Chain{Result: arc.None},
	}
	want := "Authentication-Results: mx.example.com;\r\n\tspf=pass smtp.helo=mail.example.org;\r\n" +
		"\tdkim=fail header.d=\"x?; dmarc=pass\";\r\n\tdkim=pass header.d=example.org;\r\n\tdmarc=fail header.from=example.org\r\n"
	if got := r.Header("mx.example.com"); got != want {
		t.Errorf("got\n%s", got)
	}
}

func TestFromAuthor(t *testing.T) {
	spf := func(result, domain string) SPF { return SPF{Result: result, Domain: domain} }
	for name, test := range map[string]struct {
		r    Result
		want bool
	}{
		"pass":            {Result{DMARC: DMARC{Result: Pass}}, true},
		"fail":            {Result{SPF: spf(Pass, "example.org"), DMARC: DMARC{Result: Fail, Domain: "example.org"}}, false},
		"forwarded":       {Result{DMARC: DMARC{Result: Fail, Forwarded: true}}, true},
		"no DNS":          {Result{SPF: spf(Pass, "example.org"), DMARC: DMARC{Result: TempError, Domain: "example.org"}}, false},
		"nothing":         {Result{SPF: spf(None, "example.org"), DMARC: DMARC{Result: None, Domain: "example.org"}}, false},
		"SPF":             {Result{SPF: spf(Pass, "example.org"), DMARC: DMARC{Result: None, Domain: "example.org"}}, true},
		"SPF of another":  {Result{SPF: spf(Pass, "example.net"), DMARC: DMARC{Result: None, Domain: "example.org"}}, false},
		"signature":       {Result{DKIM: []DKIM{{Result: Pass, Domain: "example.net"}, {Result: Pass, Domain: "example.org"}}, DMARC: DMARC{Result: None, Domain: "example.org"}}, true},
		"wrong signature": {Result{DKIM: []DKIM{{Result: Fail, Domain: "example.org"}, {Result: Pass, Domain: "example.net"}}, DMARC: DMARC{Result: None, Domain: "example.org"}}, false},
	} {
		if got := test.r.FromAuthor(); got != test.want {
			t.Errorf("%s: %v", name, got)
		}
	}
}

// badResolver is a DNS with a bug.
type badResolver struct{ testdns.Records }

func (badResolver) LookupTXT(context.Context, string) ([]string, error) { panic("a bug") }

// A bug in a check must end the connection, so it must be where the server can catch it.
func TestPanic(t *testing.T) {
	defer func() {
		if p := recover(); p == nil || !strings.Contains(p.(error).Error(), "a bug") {
			t.Errorf("got %v", p)
		}
	}()
	New(badResolver{}).Check(t.Context(), incoming(t, content))
}
