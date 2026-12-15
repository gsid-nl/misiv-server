// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

package message

import (
	"fmt"
	"strings"
	"testing"
)

// A part is written as a letter for its type and a number for its name.
func TestBodies(t *testing.T) {
	types := map[byte]string{'t': "text/plain", 'h': "text/html", 'i': "image/png", 'p': "application/pdf"}
	var build func(spec string) (*Part, string)
	// A multipart is m( ), r( ) or a( ) for mixed, related and alternative; a ! after a part
	// makes it an attachment, and a = gives it a file name.
	build = func(spec string) (*Part, string) {
		if len(spec) > 1 && spec[1] == '(' {
			p := &Part{Type: map[byte]string{'m': "multipart/mixed", 'r': "multipart/related", 'a': "multipart/alternative"}[spec[0]]}
			rest := spec[2:]
			for rest[0] != ')' {
				var child *Part
				child, rest = build(strings.TrimSpace(rest))
				p.Parts = append(p.Parts, child)
			}
			return p, strings.TrimSpace(rest[1:])
		}
		end := strings.IndexAny(spec+" ", " )")
		word := spec[:end]
		p := &Part{Type: types[word[0]], Description: strings.TrimRight(word, "!=")}
		if strings.HasSuffix(word, "!") {
			p.Disposition = "attachment"
		} else if strings.HasSuffix(word, "=") {
			p.Params = map[string]string{"name": "x"}
		}
		return p, strings.TrimSpace(spec[end:])
	}
	names := func(parts []*Part) string {
		var list []string
		for _, p := range parts {
			list = append(list, p.Description)
		}
		return strings.Join(list, " ")
	}
	for spec, want := range map[string]string{
		"t1":                   "t1 | t1 | ",
		"h1":                   "h1 | h1 | ",
		"p1":                   " |  | p1",
		"a(t1 h2)":             "t1 | h2 | ",
		"a(t1 h2 p3)":          "t1 | h2 | p3",
		"m(a(t1 h2) p3)":       "t1 | h2 | p3",
		"m(t1 t2)":             "t1 t2 | t1 t2 | ",
		"m(t1 t2= i3)":         "t1 i3 | t1 i3 | t2",
		"m(t1 h2! i3!)":        "t1 | t1 | h2 i3",
		"r(h1 i2)":             "h1 | h1 | i2",
		"a(t1 r(h2 i3))":       "t1 | h2 | i3",
		"a(m(t1 i2) m(h3 i4))": "t1 i2 | h3 i4 | i2 i4",
		"a(h1)":                "h1 | h1 | ",
		"a(r(h1 i2) p3)":       "h1 | h1 | i2 p3",
		"m(t1 m(a(m(t2 i3 t4) r(h5 i6)) i7! p8) t9)": "t1 t2 i3 t4 t9 | t1 h5 t9 | i3 i6 i7 p8",
	} {
		body, _ := build(spec)
		text, html, attachments := (&Content{Body: body}).Bodies()
		if got := fmt.Sprintf("%s | %s | %s", names(text), names(html), names(attachments)); got != want {
			t.Errorf("%s: %s, want %s", spec, got, want)
		}
	}
}

func TestHasAttachment(t *testing.T) {
	mixed := "Content-Type: multipart/mixed; boundary=b\n\n--b\n\ntext\n--b\nContent-Type: image/png\n"
	for raw, want := range map[string]bool{
		"\n\ntext": false,
		mixed + "Content-Disposition: attachment\n\nx\n--b--\n":                         true,
		mixed + "Content-Disposition: inline\n\nx\n--b--\n":                             false,
		"Content-Type: application/pdf\n\nx":                                            true,
		strings.ReplaceAll(mixed, "mixed", "related") + "Content-ID: <a>\n\nx\n--b--\n": false,
	} {
		if got := parse(t, raw).HasAttachment(); got != want {
			t.Errorf("%q: %v", raw, got)
		}
	}
}
