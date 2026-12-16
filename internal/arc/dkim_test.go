// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

package arc

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"strings"
	"testing"
	"time"

	"github.com/gsid-nl/misiv-server/internal/message"
	"github.com/gsid-nl/misiv-server/internal/testdns"
)

// A signature holds for what may change on the way, and not for what may not.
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
		signatures, _ := verifyAll(t, dns, content)
		if len(signatures) != 2 {
			t.Fatalf("%d signatures", len(signatures))
		}
		n := 0
		for _, s := range signatures {
			if s.Result == Pass && s.Domain == "example.com" {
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

func TestKeys(t *testing.T) {
	now := time.Date(2026, 12, 16, 0, 0, 0, 0, time.UTC)
	for _, test := range []struct{ selector, algorithm, want string }{
		{"", RSA, "rsa-202612"}, {"", Ed25519, "ed25519-202612"}, {"mail.s1", Ed25519, "mail.s1"},
		{"", "dsa", ""}, {"Mail", Ed25519, ""}, {"a..b", Ed25519, ""}, {"-a", Ed25519, ""}, {strings.Repeat("a", 64), Ed25519, ""},
	} {
		key, err := NewKey("example.com", test.selector, test.algorithm, now)
		if (err == nil) != (test.want != "") || err == nil && (key.Selector != test.want || key.Algorithm() != test.algorithm) {
			t.Errorf("%+v: %s, %v", test, key.Selector, err)
		}
	}

	in := func(kind string, der []byte, err error) string {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		return string(pem.EncodeToMemory(&pem.Block{Type: kind, Bytes: der}))
	}
	long, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		t.Fatal(err)
	}
	_, short, _ := ed25519.GenerateKey(rand.Reader)
	other, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	pkcs8 := func(key any) string { der, err := x509.MarshalPKCS8PrivateKey(key); return in("PRIVATE KEY", der, err) }
	for what, test := range map[string]struct {
		text string
		want interface{ Equal(crypto.PrivateKey) bool }
	}{
		"RSA":                {pkcs8(long), long},
		"RSA as PKCS #1":     {in("RSA PRIVATE KEY", x509.MarshalPKCS1PrivateKey(long), nil), long},
		"Ed25519":            {"a comment\n" + pkcs8(short), short},
		"another kind":       {pkcs8(other), nil},
		"no PEM":             {"MIIB", nil},
		"PEM of nothing":     {in("PRIVATE KEY", []byte("x"), nil), nil},
		"the public half":    {func() string { der, err := x509.MarshalPKIXPublicKey(long.Public()); return in("PUBLIC KEY", der, err) }(), nil},
		"nothing whatsoever": {"", nil},
	} {
		key, err := ReadKey("example.com", "s1", test.text)
		if test.want == nil {
			if err == nil {
				t.Errorf("%s is a key", what)
			}
			continue
		}
		if err != nil || !test.want.Equal(key.Signer) || key.Domain != "example.com" || key.Selector != "s1" {
			t.Errorf("%s: %+v, %v", what, key, err)
		}
	}
	if _, err := ReadKey("example.com", "not a name", pkcs8(short)); err == nil {
		t.Error("a selector that is no name")
	}
}
