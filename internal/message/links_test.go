// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

package message

import (
	"fmt"
	"slices"
	"strings"
	"testing"
)

func linksOf(t *testing.T, raw string) []string {
	t.Helper()
	raw = strings.ReplaceAll(raw, "\n", "\r\n")
	c, err := Parse(strings.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	links, err := c.Links(strings.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	return links
}

func TestLinks(t *testing.T) {
	for name, test := range map[string]struct {
		raw  string
		want []string
	}{
		"plain text": {"Subject: x\n\nSee https://one.example/a?b=c, HTTP://Two.example:8080 and www.three.example.\n" +
			"Twice: http://one.example. Not awww.four.example or ftp://five.example, and http: nothing.\n",
			[]string{"one.example", "Two.example", "www.three.example.", "one.example."}},
		"html": {"Content-Type: text/html\n\n" + `<a href="https://one.example/">https://shown.example</a><IMG SRC=//two.example/x.png>` +
			`<a title="https://title.example" href='/on/the/page'>x</a><form action="http://three.example"/><a href="mailto:ada@four.example">`,
			[]string{"one.example", "two.example", "three.example"}},
		"hidden in html": {"Content-Type: text/html\n\n" + `<a href="&#104;ttps://&#111;ne.example/"><a href="https:\\two.example\x"><a href=" ht` + "\n" + `tp:/three.example#">` +
			`<a href="https://bank.example@four.example/@bank.example"><a href="https://user:secret@five.example:443?@bank.example"><a href="https://s%69x.example">`,
			[]string{"one.example", "two.example", "three.example", "four.example", "five.example", "six.example"}},
		"encoded": {"Content-Type: text/html; charset=utf-16le\nContent-Transfer-Encoding: base64\n\nPABhACAAaAByAGUAZgA9AGgAdAB0AHAAOgAvAC8AYQAuAGIAPgA=\n",
			[]string{"a.b"}},
		"address": {"Subject: x\n\nhttp://192.0.2.1/ http://[2001:db8::1]:80/\n", []string{"192.0.2.1", "[2001:db8::1]:80"}},
		"parts": {"Content-Type: multipart/mixed; boundary=b\n\n--b\n\nhttp://one.example\n--b\nContent-Type: text/html\n\n<a href=http://two.example>\n" +
			"--b\nContent-Type: text/plain\nContent-Disposition: attachment\n\nhttp://three.example\n" +
			"--b\nContent-Type: message/rfc822\n\nSubject: spam\n\nhttp://four.example\n--b\nContent-Type: image/png\n\nhttp://five.example\n--b--\n",
			[]string{"one.example", "two.example"}},
		"none": {"Subject: x\n\nHello\n", nil},
	} {
		if got := linksOf(t, test.raw); !slices.Equal(got, test.want) {
			t.Errorf("%s: %q, want %q", name, got, test.want)
		}
	}
	var many strings.Builder
	for i := range 2 * maxLinks {
		fmt.Fprintf(&many, "http://%d.example/\n", i)
	}
	if got := linksOf(t, "Subject: x\n\n"+many.String()); len(got) != maxLinks || got[0] != "0.example" {
		t.Errorf("%d links", len(got))
	}
}
