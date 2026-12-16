// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

package arc

import (
	"context"
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"fmt"
	mathrand "math/rand/v2"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gsid-nl/misiv-server/internal/message"
	"github.com/gsid-nl/misiv-server/internal/testdns"
)

var now = time.Unix(1_797_000_000, 0)

// forwarder makes a sealer and puts its key in dns.
func forwarder(t testing.TB, dns testdns.Records, domain string, key crypto.Signer) *Sealer {
	t.Helper()
	sealer := &Sealer{Hostname: "mx." + domain, Key: Key{Domain: domain, Selector: "s1", Signer: key}}
	record, err := sealer.Key.Record()
	if err != nil {
		t.Fatal(err)
	}
	dns["s1._domainkey."+domain] = []string{record}
	return sealer
}

func rsaKey(t testing.TB) crypto.Signer {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func verify(t testing.TB, dns testdns.Records, content string) Chain {
	t.Helper()
	_, chain := verifyAll(t, dns, content)
	return chain
}

func verifyAll(t testing.TB, dns testdns.Records, content string) ([]DKIM, Chain) {
	t.Helper()
	header, size, err := message.ReadHeader(strings.NewReader(content))
	if err != nil {
		t.Fatal(err)
	}
	signatures, chain, err := Verify(context.Background(), header, strings.NewReader(content[size:]), dns.LookupTXT, now)
	if err != nil {
		t.Fatal(err)
	}
	return signatures, chain
}

// forward does what a server does that forwards a message: check the chain, change the
// message when it is a list, and seal it. change is pairs of old and new text.
func forward(t testing.TB, dns testdns.Records, s *Sealer, content string, change ...string) string {
	t.Helper()
	chain := verify(t, dns, content)
	content = strings.NewReplacer(change...).Replace(content)
	header, size, err := message.ReadHeader(strings.NewReader(content))
	if err != nil {
		t.Fatal(err)
	}
	fields, err := s.Seal(header, strings.NewReader(content[size:]), chain, "spf=pass smtp.mailfrom=example.org;\r\n\tdmarc=pass header.from=example.org", now)
	if err != nil {
		t.Fatal(err)
	}
	return fields + content
}

const original = "Received: from a by b\r\nFrom: Ada <ada@example.org>\r\nTo: list@example.com\r\nSubject:  a long\r\n\t subject \r\n\r\nhello  there \r\n\r\n\r\n"

func TestChain(t *testing.T) {
	dns := testdns.Records{}
	_, small, _ := ed25519.GenerateKey(nil)
	list, alumni, home := forwarder(t, dns, "list.example", rsaKey(t)), forwarder(t, dns, "alumni.example", small), forwarder(t, dns, "home.example", rsaKey(t))

	if chain := verify(t, dns, original); chain.Result != None {
		t.Errorf("without a chain: %+v", chain)
	}
	one := forward(t, dns, list, original)
	// This one adds a text, which breaks the signature of the first but not the chain.
	two := forward(t, dns, alumni, one, "hello  there \r\n", "hello  there \r\n-- \r\nthe list\r\n")
	three := forward(t, dns, home, "Received: from c by d\r\n"+two)
	for i, content := range []string{one, two, three} {
		chain := verify(t, dns, content)
		if chain.Result != Pass || len(chain.Sets) != i+1 || chain.Sets[0].Sealer != "list.example" || !strings.HasPrefix(chain.Sets[0].Results, "mx.list.example;") {
			t.Errorf("%d sets: %+v", i+1, chain)
		}
	}

	for name, test := range map[string]struct {
		from, to string
		want     string
	}{
		"the body changed":          {"the list", "the lisT", "body was changed"},
		"the subject changed":       {"Subject:  a long", "Subject: along", "last message signature"},
		"a second subject":          {"Subject: ", "Subject: x\r\nSubject: ", "last message signature"},
		"the first results changed": {"i=1; mx.list.example;\r\n\tspf=pass", "i=1; mx.list.example;\r\n\tspf=fail", "the seal of set 3"},
		"a set is missing":          {"ARC-Seal: i=2;", "X-Seal: i=2;", "set 2 is not complete"},
		"two of one":                {"ARC-Seal: i=2;", "ARC-Seal: i=1;", "set 1 has two ARC-Seal"},
		"a seal that failed":        {"cv=pass", "cv=fail", "says the chain was"},
		"a number that is too high": {"ARC-Seal: i=3;", "ARC-Seal: i=51;", "with number"},
		"a tag twice":               {"cv=none;", "cv=none; cv=none;", "malformed tags"},
		"another server signs":      {"d=home.example", "d=list.example", "not signed with the key of list.example"},
		"only a part of the body":   {"c=relaxed/relaxed;", "c=relaxed/relaxed; l=0;", "only a part of the body"},
		"expired":                   {"c=relaxed/relaxed;", "c=relaxed/relaxed; x=5;", "expired"},
	} {
		changed := strings.Replace(three, test.from, test.to, 1)
		if changed == three {
			t.Fatalf("%s: nothing changed", name)
		}
		if chain := verify(t, dns, changed); chain.Result != Fail || !strings.Contains(chain.Reason, test.want) || chain.Sets != nil {
			t.Errorf("%s: %+v", name, chain)
		}
	}
	// What a relaxed signature allows: other line breaks, and empty lines at the end.
	if chain := verify(t, dns, strings.Replace(three, "a long\r\n\t subject ", "a long subject", 1)+"\r\n\r\n"); chain.Result != Pass {
		t.Errorf("other spaces: %+v", chain)
	}

	key := dns["s1._domainkey.alumni.example"]
	dns["s1._domainkey.alumni.example"] = []string{testdns.Broken}
	if chain := verify(t, dns, three); chain.Result != TempError || len(chain.Sets) != 3 {
		t.Errorf("DNS does not answer: %+v", chain)
	}
	// A chain that is wrong stays wrong when DNS answers again.
	if chain := verify(t, dns, strings.Replace(three, "i=1; mx.list.example;\r\n\tspf=pass", "i=1; x", 1)); chain.Result != Fail {
		t.Errorf("wrong, and DNS does not answer: %+v", chain)
	}
	for name, record := range map[string][]string{
		"no key": nil, "revoked": {"v=DKIM1; p="}, "two": {key[0], key[0]}, "for something else": {key[0] + "; s=tlsrpt"}, "sha1": {key[0] + "; h=sha1"},
	} {
		if dns["s1._domainkey.alumni.example"] = record; record == nil {
			delete(dns, "s1._domainkey.alumni.example")
		}
		if chain := verify(t, dns, three); chain.Result != Fail || !strings.Contains(chain.Reason, "the seal of set 2") {
			t.Errorf("key %s: %+v", name, chain)
		}
	}
}

func randomBody(seed int) string {
	r := mathrand.New(mathrand.NewPCG(uint64(seed), 1))
	var b strings.Builder
	for range r.IntN(12) {
		b.WriteString([]string{"\r\n", "\r\n", " ", "\t", "  ", "a", "word", ".", "é"}[r.IntN(9)])
	}
	if r.IntN(4) > 0 {
		b.WriteString("\r\n")
	}
	return b.String()
}

// TestOtherImplementation writes signed chains, changed and not, with the results they have here
// to MISIV_ARC_OUT, for testdata/check.py to compare with dkimpy.
func TestOtherImplementation(t *testing.T) {
	out := os.Getenv("MISIV_ARC_OUT")
	if out == "" {
		t.Skip("MISIV_ARC_OUT is not set")
	}
	type expected struct {
		ARC  string   `json:"arc"`
		DKIM []string `json:"dkim"`
	}
	dns, results := testdns.Records{}, map[string]expected{}
	keys := []*Sealer{forwarder(t, dns, "one.example", rsaKey(t)), forwarder(t, dns, "two.example", rsaKey(t))}
	for n := range 400 {
		r := mathrand.New(mathrand.NewPCG(uint64(n), 2))
		content := fmt.Sprintf("From: ada@example.org\r\nSubject:%sx%sy\r\nX-A:\r\nTo: a@example.com,\r\n b@example.com\r\n\r\n%s",
			[]string{"", " ", "\r\n ", "\t"}[r.IntN(4)], []string{" ", "  ", "\r\n\t", " \t "}[r.IntN(4)], randomBody(n))
		// As in SMTP. dkimpy keeps spaces at the end of a last line without a line end, which
		// DKIM signers and RFC 6376 do not.
		if !strings.HasSuffix(content, "\r\n") {
			content += "\r\n"
		}
		forms := []string{"simple", "relaxed"}
		for i := range r.IntN(3) {
			content = signForms(t, keys[i].Key, forms[r.IntN(2)], forms[r.IntN(2)], content)
		}
		for i := range r.IntN(4) {
			content = forward(t, dns, keys[i%2], content)
		}
		if r.IntN(2) == 0 {
			// Change one byte that is not part of a line end.
			for {
				i := r.IntN(len(content))
				if c := content[i]; c != '\r' && c != '\n' {
					content = content[:i] + string(rune('a'+r.IntN(26))) + content[i+1:]
					break
				}
			}
		}
		if _, _, err := message.ReadHeader(strings.NewReader(content)); err != nil {
			continue
		}
		name := fmt.Sprintf("%03d.eml", n)
		signatures, chain := verifyAll(t, dns, content)
		result := expected{ARC: chain.Result, DKIM: []string{}}
		for _, s := range signatures {
			result.DKIM = append(result.DKIM, s.Result)
		}
		results[name] = result
		if err := os.WriteFile(filepath.Join(out, name), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	b, _ := json.Marshal(map[string]any{"dns": dns, "results": results})
	if err := os.WriteFile(filepath.Join(out, "expected.json"), b, 0o600); err != nil {
		t.Fatal(err)
	}
}

// signForms adds a DKIM signature with any forms of the header and the body.
func signForms(t *testing.T, key Key, headerForm, bodyForm, content string) string {
	t.Helper()
	header, size, err := message.ReadHeader(strings.NewReader(content))
	if err != nil {
		t.Fatal(err)
	}
	tags := fmt.Sprintf("DKIM-Signature: v=1; a=%s; c=%s/%s;\r\n\td=%s; s=%s; h=From:Subject:Subject:To:X-A; bh=", key.algorithm(), headerForm, bodyForm, key.Domain, key.Selector)
	bodies, err := hashBody(strings.NewReader(content[size:]), []*signature{{tags: map[string]string{"c": "simple/" + bodyForm}}})
	if err != nil {
		t.Fatal(err)
	}
	unsigned, err := newSignature(tags+base64.StdEncoding.EncodeToString(bodies[bodyForm].sum), "")
	if err != nil {
		t.Fatal(err)
	}
	digest, err := unsigned.messageDigest(header)
	if err != nil {
		t.Fatal(err)
	}
	signed, err := sign(key.Signer, unsigned, digest)
	if err != nil {
		t.Fatal(err)
	}
	return string(signed.raw) + content
}

func BenchmarkVerify(b *testing.B) {
	dns := testdns.Records{}
	content := forward(b, dns, forwarder(b, dns, "list.example", rsaKey(b)), original+strings.Repeat("a line of some text, as in most messages\r\n", 1000))
	b.SetBytes(int64(len(content)))
	for b.Loop() {
		if verify(b, dns, content).Result != Pass {
			b.Fatal("it does not pass")
		}
	}
}
