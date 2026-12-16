// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

package bayes

import (
	"fmt"
	"math"
	"slices"
	"strings"
	"testing"

	"github.com/gsid-nl/misiv-server/internal/message"
)

func words(t *testing.T, raw string) []uint64 {
	t.Helper()
	raw = strings.ReplaceAll(raw, "\n", "\r\n")
	m, err := message.Parse(strings.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	list, err := Words(m, strings.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	return list
}

func TestWords(t *testing.T) {
	const raw = `Return-Path: <x@shop.example>
Authentication-Results: mx.example.com; spf=fail smtp.mailfrom=shop.example;
	dkim=none; dmarc=fail header.from=shop.example
Received: from mail.shop.example ([192.0.2.25])
	by mx.example.com with ESMTP id 1; Wed, 16 Dec 2026 12:00:00 +0100
From: "Beste Koop" <info@shop.example>
To: ada@example.com
Subject: =?utf-8?q?Gratis_geld_=E2=82=AC1.000,00?=
Content-Type: multipart/mixed; boundary=x

--x
Content-Type: text/html; charset=utf-8

<style>hidden</style><p>Klik <a href="http://u:p@www.win.example:80/a">hier</a> don't 中文字 ab</p>
--x
Content-Type: application/zip; name=Factuur.PDF.zip

--x--
`
	c := collector{seen: map[uint64]bool{}}
	for _, w := range []string{
		"auth:spf=fail", "auth:dkim=none", "auth:dmarc=fail", "ip:192.0.2", "from:info@shop.example", "from:@shop.example", "name:beste", "name:koop",
		"subject:gratis", "subject:geld", "subject:€1.000,00", "has:to", "has:subject", "lacks:date", "lacks:id", "lacks:reply", "lacks:list",
		"type:text/html", "type:application/zip", "file:.zip", "link:@www.win.example", "link:@win.example", ":klik", ":hier", ":don't", ":中文", ":文字",
	} {
		kind, word, _ := strings.Cut(w, ":")
		c.add(kind, word)
	}
	got := words(t, raw)
	for i, w := range c.words {
		if !slices.Contains(got, w) {
			t.Errorf("word %d of the list is not found", i)
		}
	}
	if len(got) != len(c.words) {
		t.Errorf("%d words, want %d", len(got), len(c.words))
	}
	for _, w := range got {
		if w == 0 || w > math.MaxInt64 {
			t.Errorf("word %d", w)
		}
	}
	// A long text is not a row in the database for each of its words.
	var long strings.Builder
	for i := range 2000 {
		fmt.Fprintf(&long, "word%d ", i)
	}
	if got := words(t, "Subject: x\n\n"+long.String()); len(got) != maxWords {
		t.Errorf("%d words of a long text", len(got))
	}
	words(t, "")
	words(t, "\n\xff\xfe € ")
}

func TestScore(t *testing.T) {
	total := Counts{Spam: 50, Ham: 100}
	list := func(n int, c Counts) []Counts { return slices.Repeat([]Counts{c}, n) }
	for _, test := range []struct {
		name        string
		total       Counts
		words       []Counts
		least, most float64
	}{
		{"only in spam", total, list(20, Counts{Spam: 10}), 0.99, 1},
		{"only in other mail", total, list(20, Counts{Ham: 10}), 0, 0.01},
		{"as often in both", total, list(50, Counts{Spam: 10, Ham: 20}), 0.5, 0.5},
		{"the same of each", total, append(list(20, Counts{Spam: 10}), list(20, Counts{Ham: 20})...), 0.3, 0.7},
		{"hardly anything known", total, list(5, Counts{Spam: 50}), 0.5, 0.5},
		{"nothing known", total, list(50, Counts{}), 0.5, 0.5},
		{"nothing learned", Counts{}, list(50, Counts{Spam: 1}), 0.5, 0.5},
		{"a very long one", total, list(5000, Counts{Spam: 50}), 0.99, 1},
		{"more than there can be", total, list(50, Counts{Spam: 500, Ham: 1}), 0.95, 1},
	} {
		if got := Score(test.total, test.words); got < test.least || got > test.most {
			t.Errorf("%s: %f", test.name, got)
		}
	}
}
