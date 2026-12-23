// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

package smtpin

import (
	"errors"
	"net/netip"
	"slices"
	"testing"

	"github.com/gsid-nl/misiv-server/internal/bayes"
	"github.com/gsid-nl/misiv-server/internal/blocklist"
)

func TestScan(t *testing.T) {
	f := newFixture(t, listed(blocklist.Listing{List: "junk.example"}))
	f.dns["example.org"] = []string{"v=spf1 ip4:127.0.0.1 -all"}
	f.dns["_dmarc.example.org"] = []string{"v=DMARC1; p=quarantine"}
	here := netip.MustParseAddr("127.0.0.1")
	for _, c := range []struct {
		name    string
		r       ScanRequest
		outcome string
		reasons []string
		spf     string
	}{
		{"from the server of the sender", ScanRequest{IP: here, MailFrom: "ada@example.org", To: "ada@example.com"}, "junk", []string{"blocklist junk.example"}, "pass"},
		{"from another server", ScanRequest{IP: netip.MustParseAddr("192.0.2.1"), Helo: "mx.example.net", MailFrom: "ada@example.org"}, "junk",
			[]string{"DMARC", "blocklist junk.example"}, "fail"},
		// Without a server, only DKIM can pass.
		{"without a server", ScanRequest{MailFrom: "ada@example.org"}, "junk", []string{"DMARC"}, "none"},
	} {
		res, err := f.options.Scan(t.Context(), ScanRequest{Content: []byte("From: Ada <ada@example.org>\nSubject: hello\n\nhello\n"), IP: c.r.IP, Helo: c.r.Helo,
			MailFrom: c.r.MailFrom, To: c.r.To})
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		if res.Outcome != c.outcome || !slices.Equal(res.Reasons, c.reasons) || res.Auth.SPF.Result != c.spf || res.Author != "ada@example.org" {
			t.Errorf("%s: got %s %q, SPF %s, author %q", c.name, res.Outcome, res.Reasons, res.Auth.SPF.Result, res.Author)
		}
		if res.Shared.Judged || res.Shared.Limit != bayes.Sure || res.Own != nil {
			t.Errorf("%s: shared %+v, own %v", c.name, res.Shared, res.Own)
		}
	}

	f.dns["_dmarc.example.org"] = []string{"v=DMARC1; p=reject"}
	res, err := f.options.Scan(t.Context(), ScanRequest{Content: []byte("From: ada@example.org\r\n\r\nhello\r\n"), IP: netip.MustParseAddr("192.0.2.1"), MailFrom: "ada@example.org"})
	if err != nil || res.Outcome != "refused" || res.Answer != errDMARC.Text || !slices.Contains(res.Reasons, "DMARC") {
		t.Errorf("refused: %+v, %v", res, err)
	}
	res, err = f.options.Scan(t.Context(), ScanRequest{Content: []byte("Subject: no From\n\nhello\n")})
	if err != nil || res.Outcome != "refused" || res.Author != "" {
		t.Errorf("without From: %+v, %v", res, err)
	}
	if _, err := f.options.Scan(t.Context(), ScanRequest{Content: []byte("From: ada@example.org\n\nhello\n"), To: "nobody@example.com"}); !errors.Is(err, ErrNotHere) {
		t.Errorf("to nobody: %v", err)
	}
	if _, err := f.options.Scan(t.Context(), ScanRequest{Content: []byte("From: ada@example.org\n\nhello\n"), To: "ada@example.net"}); !errors.Is(err, ErrNotHere) {
		t.Errorf("to another domain: %v", err)
	}
}
