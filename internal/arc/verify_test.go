// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

package arc

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"fmt"
	"strings"
	"testing"

	"github.com/gsid-nl/misiv-server/internal/message"
	"github.com/gsid-nl/misiv-server/internal/testdns"
)

// The message and the keys of RFC 8463, appendix A.
func TestExampleOfStandard(t *testing.T) {
	dns := testdns.Records{
		"brisbane._domainkey.football.example.com": {"v=DKIM1; k=ed25519; p=11qYAYKxCrfVS/7TyWQHOg7hcvPapiMlrwIaaPcHURo="},
		"test._domainkey.football.example.com": {"v=DKIM1; k=rsa; p=MIGfMA0GCSqGSIb3DQEBAQUAA4GNADCBiQKBgQDkHlOQoBTzWR" +
			"iGs5V6NpP3idY6Wk08a5qhdR6wy5bdOKb2jLQiY/J16JYi0Qvx/byYzCNb3W91y3FutAC" +
			"DfzwQ/BC/e/8uBsCR+yz1Lxj+PL6lHvqMKrM3rG4hstT5QjvHO9PzoxZyVYLzBfO2EeC3" +
			"Ip3G+2kryOTIKT+l/K4w3QIDAQAB"},
	}
	content := strings.ReplaceAll(`DKIM-Signature: v=1; a=ed25519-sha256; c=relaxed/relaxed;
 d=football.example.com; i=@football.example.com;
 q=dns/txt; s=brisbane; t=1528637909; h=from : to :
 subject : date : message-id : from : subject : date;
 bh=2jUSOH9NhtVGCQWNr9BrIAPreKQjO6Sn7XIkfJVOzv8=;
 b=/gCrinpcQOoIfuHNQIbq4pgh9kyIK3AQUdt9OdqQehSwhEIug4D11Bus
 Fa3bT3FY5OsU7ZbnKELq+eXdp1Q1Dw==
DKIM-Signature: v=1; a=rsa-sha256; c=relaxed/relaxed;
 d=football.example.com; i=@football.example.com;
 q=dns/txt; s=test; t=1528637909; h=from : to : subject :
 date : message-id : from : subject : date;
 bh=2jUSOH9NhtVGCQWNr9BrIAPreKQjO6Sn7XIkfJVOzv8=;
 b=F45dVWDfMbQDGHJFlXUNB2HKfbCeLRyhDXgFpEL8GwpsRe0IeIixNTe3
 DhCVlUrSjV4BwcVcOF6+FF3Zo9Rpo1tFOeS9mPYQTnGdaSGsgeefOsk2Jz
 dA+L10TeYt9BgDfQNZtKdN1WO//KgIqXP7OdEFE4LjFYNcUxZQ4FADY+8=
From: Joe SixPack <joe@football.example.com>
To: Suzie Q <suzie@shopping.example.net>
Subject: Is dinner ready?
Date: Fri, 11 Jul 2003 21:00:37 -0700 (PDT)
Message-ID: <20030712040037.46341.5F8J@football.example.com>

Hi.

We lost the game.  Are you hungry yet?

Joe.
`, "\n", "\r\n")
	signatures, _ := verifyAll(t, dns, content)
	if len(signatures) != 2 || signatures[0] != (DKIM{Result: Pass, Domain: "football.example.com", Selector: "brisbane"}) || signatures[1].Result != Pass {
		t.Errorf("got %+v", signatures)
	}
}

// signWith makes a DKIM signature with the tags as they are given; bh= and b= are added.
func signWith(t *testing.T, key ed25519.PrivateKey, tags, content string, bh string) string {
	t.Helper()
	header, size, err := message.ReadHeader(strings.NewReader(content))
	if err != nil {
		t.Fatal(err)
	}
	if bh == "" {
		if bh, err = relaxedBodyHash(strings.NewReader(content[size:])); err != nil {
			t.Fatal(err)
		}
	}
	unsigned, err := newSignature("DKIM-Signature: "+tags+"; bh="+bh, "")
	if err != nil {
		t.Fatal(err)
	}
	digest, err := unsigned.messageDigest(header)
	if err != nil {
		t.Fatal(err)
	}
	signed, err := sign(key, unsigned, digest)
	if err != nil {
		t.Fatal(err)
	}
	return string(signed.raw) + content
}

func TestVerifyDKIM(t *testing.T) {
	_, private, _ := ed25519.GenerateKey(nil)
	record, _ := Key{Domain: "example.org", Selector: "s1", Signer: private}.Record()
	short, _ := rsa.GenerateKey(rand.Reader, 2048)
	short.N.Rsh(short.N, 1200)
	weak, _ := Key{Signer: short}.Record()
	const good = "v=1; a=ed25519-sha256; c=relaxed/relaxed; d=example.org; s=s1; h=From:Subject"
	for name, test := range map[string]struct {
		change, to string // in the tags
		key        []string
		want       string
		reason     string
	}{
		"as it is":                  {want: Pass},
		"simple header":             {change: "c=relaxed/relaxed", to: "c=simple/relaxed", want: Pass},
		"all of the body":           {change: "v=1", to: "v=1; l=13", want: Pass},
		"a part of the body":        {change: "v=1", to: "v=1; l=12", want: Fail, reason: "only a part"},
		"the body is another":       {change: "c=relaxed/relaxed", to: "c=relaxed/simple", want: Fail, reason: "body was changed"},
		"signed for a user":         {change: "v=1", to: "v=1; i=ada@News.example.org", want: Pass},
		"signed for somebody else":  {change: "v=1", to: "v=1; i=ada@example.com", want: PermError, reason: "i= is not"},
		"not below the domain":      {change: "v=1", to: "v=1; i=@notexample.org", want: PermError, reason: "i= is not"},
		"a key for the domain only": {change: "v=1", to: "v=1; i=@news.example.org", key: []string{record + "; t=y:s"}, want: PermError, reason: "below"},
		"the domain only":           {change: "v=1", to: "v=1; i=@example.org", key: []string{record + "; t=s"}, want: Pass},
		"version 2":                 {change: "v=1", to: "v=2", want: PermError, reason: "version"},
		"no version":                {change: "v=1; ", to: "", want: PermError, reason: "version"},
		"no selector":               {change: "s=s1; ", to: "", want: PermError, reason: "there is no s="},
		"sha1":                      {change: "ed25519-sha256", to: "rsa-sha1", want: PermError, reason: "unknown algorithm"},
		"another kind of key":       {change: "ed25519-sha256", to: "rsa-sha256", want: Fail, reason: "not signed with"},
		"another form":              {change: "c=relaxed/relaxed", to: "c=relaxed/none", want: PermError, reason: "unknown canonicalization"},
		"expired":                   {change: "v=1", to: "v=1; x=1796999999", want: PermError, reason: "expired"},
		"not expired yet":           {change: "v=1", to: "v=1; x=1797000001", want: Pass},
		"a key somewhere else":      {change: "v=1", to: "v=1; q=http", want: PermError, reason: "not in DNS"},
		"DNS does not answer":       {key: []string{testdns.Broken}, want: TempError, reason: "DNS"},
		"no key":                    {change: "s=s1", to: "s=s2", want: PermError, reason: "there is no key"},
		"something else there":      {key: []string{"v=spf1 -all", record}, want: Pass},
		"only something else":       {key: []string{"v=spf1 -all"}, want: PermError},
		"two keys":                  {key: []string{record, record}, want: PermError, reason: "not one key"},
		"revoked":                   {key: []string{"v=DKIM1; k=ed25519; p="}, want: PermError, reason: "revoked"},
		"a short key":               {key: []string{weak}, want: PermError, reason: "too short"},
		"a key of another kind":     {key: []string{"k=dsa; p=AAAA"}, want: PermError, reason: "unknown kind"},
		"a key that is not one":     {key: []string{"p=AAAA"}, want: PermError, reason: "malformed"},
		"a key without version":     {key: []string{strings.TrimPrefix(record, "v=DKIM1; ")}, want: Pass},
	} {
		dns := testdns.Records{"s1._domainkey.example.org": {record}}
		if test.key != nil {
			dns["s1._domainkey.example.org"] = test.key
		}
		tags := strings.Replace(good, test.change, test.to, 1)
		if test.change != "" && tags == good {
			t.Fatalf("%s: nothing changed", name)
		}
		content := signWith(t, private, tags, original, "")
		signatures, _ := verifyAll(t, dns, content)
		if len(signatures) != 1 || signatures[0].Result != test.want || !strings.Contains(signatures[0].Reason, test.reason) {
			t.Errorf("%s: got %+v, want %s %s", name, signatures, test.want, test.reason)
		}
	}

	// Nobody can make this server look at more signatures than a few, and only the first count.
	dns := testdns.Records{"s1._domainkey.example.org": {record}}
	many := strings.Repeat("DKIM-Signature: x\r\n", maxSignatures+5) + original
	if signatures, _ := verifyAll(t, dns, many); len(signatures) != maxSignatures || signatures[0].Result != PermError || signatures[0].Reason != "malformed tags" {
		t.Errorf("got %d: %+v", len(signatures), signatures)
	}
}

// A long list of signed fields in a long header must not take long.
func TestManyFields(t *testing.T) {
	_, private, _ := ed25519.GenerateKey(nil)
	record, _ := Key{Domain: "example.org", Selector: "s1", Signer: private}.Record()
	var fields, names strings.Builder
	for i := range 20_000 {
		fmt.Fprintf(&fields, "X-%d: x\r\n", i%100)
		fmt.Fprintf(&names, ":x-%d", i%100)
	}
	content := signWith(t, private, "v=1; a=ed25519-sha256; c=relaxed/relaxed; d=example.org; s=s1; h=from"+names.String(), fields.String()+original, "")
	if signatures, _ := verifyAll(t, testdns.Records{"s1._domainkey.example.org": {record}}, content); signatures[0].Result != Pass {
		t.Errorf("got %+v", signatures)
	}
}
