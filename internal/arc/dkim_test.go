// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

package arc

import (
	"crypto/ed25519"
	"strings"
	"testing"

	"github.com/emersion/go-msgauth/dkim"

	"github.com/gsid-nl/misiv-server/internal/message"
	"github.com/gsid-nl/misiv-server/internal/testdns"
)

// What is signed here must be valid for the checker of somebody else.
func TestSignDKIM(t *testing.T) {
	_, ed, _ := ed25519.GenerateKey(nil)
	keys := []Key{{Domain: "example.com", Selector: "rsa", Signer: rsaKey(t)}, {Domain: "example.com", Selector: "ed", Signer: ed}}
	dns := testdns.Records{}
	for _, k := range keys {
		record, err := k.Record()
		if err != nil {
			t.Fatal(err)
		}
		dns[k.Selector+"._domainkey.example.com"] = []string{record}
	}
	const body = "Hello  there \r\n.\r\n\r\n\r\n"
	content := "Received: by somebody\r\nFrom: Zoë <zoe@example.com>\r\nTo: a@example.org,\r\n\tb@example.org\r\nSubject:  a  b \r\n" +
		"Date: Tue, 15 Dec 2026 12:00:00 +0100\r\nMessage-ID: <1@example.com>\r\nContent-Type: text/plain\r\nX-Mailer: x\r\n\r\n" + body
	header, _, err := message.ReadHeader(strings.NewReader(content))
	if err != nil {
		t.Fatal(err)
	}
	fields, err := SignDKIM(header, strings.NewReader(body), keys, now)
	if err != nil {
		t.Fatal(err)
	}
	for line := range strings.SplitSeq(fields, "\r\n") {
		if len(line) > 78 {
			t.Errorf("a line of %d characters: %s", len(line), line)
		}
	}
	valid := func(content string) int {
		t.Helper()
		signatures, err := dkim.VerifyWithOptions(strings.NewReader(content), &dkim.VerifyOptions{LookupTXT: func(name string) ([]string, error) {
			return dns.LookupTXT(t.Context(), name)
		}})
		if err != nil || len(signatures) != 2 {
			t.Fatalf("%d signatures, %v", len(signatures), err)
		}
		n := 0
		for _, s := range signatures {
			if s.Err == nil && s.Domain == "example.com" {
				n++
			}
		}
		return n
	}

	signed := fields + content
	for name, test := range map[string]struct {
		content string
		want    int
	}{
		"as it is":               {signed, 2},
		"a server on the way":    {"Received: from here\r\n" + strings.Replace(signed, "X-Mailer: x", "X-Spam: no", 1), 2},
		"other spaces":           {strings.NewReplacer("a  b ", "a b", "  there \r\n", " there\r\n").Replace(signed), 2},
		"another body":           {strings.Replace(signed, "Hello", "Hallo", 1), 0},
		"another subject":        {strings.Replace(signed, "a  b", "a c", 1), 0},
		"a second From":          {"From: eve@example.com\r\n" + signed, 0},
		"a second Subject":       {"Subject: win\r\n" + signed, 0},
		"a Reply-To was added":   {"Reply-To: eve@example.org\r\n" + signed, 0},
		"a second Content-Type":  {"Content-Type: text/html\r\n" + signed, 0},
		"another name in From":   {strings.Replace(signed, "Zoë", "Eve", 1), 0},
		"text below the message": {signed + "win\r\n", 0},
	} {
		if got := valid(test.content); got != test.want {
			t.Errorf("%s: %d signatures are valid, expected %d", name, got, test.want)
		}
	}
}

func BenchmarkSignDKIM(b *testing.B) {
	_, ed, _ := ed25519.GenerateKey(nil)
	keys := []Key{{Domain: "example.com", Selector: "rsa", Signer: rsaKey(b)}, {Domain: "example.com", Selector: "ed", Signer: ed}}
	header, _, _ := message.ReadHeader(strings.NewReader("From: a@example.com\r\nTo: b@example.org\r\nSubject: x\r\n\r\n"))
	body := strings.Repeat(strings.Repeat("x", 76)+"\r\n", 13_000)
	b.SetBytes(int64(len(body)))
	for b.Loop() {
		if _, err := SignDKIM(header, strings.NewReader(body), keys, now); err != nil {
			b.Fatal(err)
		}
	}
}
