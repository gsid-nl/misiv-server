// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

package mailauth

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"net"
	"strings"
	"testing"

	"github.com/emersion/go-msgauth/dkim"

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
	var out bytes.Buffer
	if err := dkim.Sign(&out, strings.NewReader(content), &dkim.SignOptions{Domain: domain, Selector: "s1", Signer: private}); err != nil {
		t.Fatal(err)
	}
	return out.String()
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
			m := Message{IP: net.ParseIP("192.0.2.1"), Helo: "mail.example.org", MailFrom: test.mailFrom, Author: test.author, Content: strings.NewReader(body)}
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

func TestHeader(t *testing.T) {
	r := Result{
		SPF:   SPF{Result: Pass, Domain: "mail.example.org", Helo: true},
		DKIM:  []DKIM{{Result: Fail, Domain: `x"; dmarc=pass`}, {Result: Pass, Domain: "example.org"}},
		DMARC: DMARC{Result: Fail, Domain: "example.org"},
	}
	want := "Authentication-Results: mx.example.com;\r\n\tspf=pass smtp.helo=mail.example.org;\r\n" +
		"\tdkim=fail header.d=\"x?; dmarc=pass\";\r\n\tdkim=pass header.d=example.org;\r\n\tdmarc=fail header.from=example.org\r\n"
	if got := r.Header("mx.example.com"); got != want {
		t.Errorf("got\n%s", got)
	}
}
