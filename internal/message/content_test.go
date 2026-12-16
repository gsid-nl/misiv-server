// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

package message

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"math/rand/v2"
	"mime/quotedprintable"
	"reflect"
	"slices"
	"strings"
	"testing"
	"testing/iotest"
)

func crlf(s string) string { return strings.ReplaceAll(s, "\n", "\r\n") }

func parse(t *testing.T, raw string) *Content {
	t.Helper()
	c, err := Parse(strings.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// outline shows the structure of a message: type, decoded body, and the parts in brackets.
func outline(raw string, p *Part) string {
	if p.Multipart() {
		var parts []string
		for _, child := range p.Parts {
			parts = append(parts, outline(raw, child))
		}
		return p.Type + "[" + strings.Join(parts, " ") + "]"
	}
	if p.Message != nil {
		return p.Type + "{" + outline(raw, p.Message.Body) + "}"
	}
	b, err := io.ReadAll(Decode(strings.NewReader(raw[p.Start:p.End]), p.Encoding))
	if err != nil {
		return err.Error()
	}
	if int64(len(b)) != p.Size {
		return fmt.Sprintf("%s %q has %d bytes, not %d", p.Type, b, len(b), p.Size)
	}
	return fmt.Sprintf("%s %q", p.Type, b)
}

func TestParseStructure(t *testing.T) {
	for name, test := range map[string]struct{ raw, want string }{
		"text":      {"Subject: a\n\nhello\n", `text/plain "hello\r\n"`},
		"no body":   {"Subject: a\n", `text/plain ""`},
		"empty":     {"", `text/plain ""`},
		"bad type":  {"Content-Type: text\n\nhello", `text/plain "hello"`},
		"odd type":  {"Content-Type: TEXT/Html ; charset = \"utf-8\" (a comment)\n\n<p>", `text/html "<p>"`},
		"base64":    {"Content-Type: image/png\nContent-Transfer-Encoding: BASE64\n\naGVs\nbG8=\n", `image/png "hello"`},
		"quoted":    {"Content-Transfer-Encoding: quoted-printable\n\ncaf=C3=A9 =\nau lait  \n=3D=zz\n", `text/plain "café au lait\r\n==zz\r\n"`},
		"two parts": {"Content-Type: multipart/mixed; boundary=b\n\npreamble\n--b\n\none\n--b\nContent-Type: text/html\n\ntwo\n\n--b--\nepilogue\n", `multipart/mixed[text/plain "one" text/html "two\r\n"]`},
		"quoted in a part": {
			"Content-Type: multipart/mixed; boundary=b\n\n--b\nContent-Transfer-Encoding: quoted-printable\n\na=3Db\n--b\nContent-Transfer-Encoding: quoted-printable\n\nc\n\n--b--\n",
			`multipart/mixed[text/plain "a=b" text/plain "c\r\n"]`,
		},
		"nested": {
			"Content-Type: multipart/mixed; boundary=\"a b\"\n\n--a b\nContent-Type: multipart/alternative; boundary=a\n\n--a\n\none\n--a\nContent-Type: text/html\n\ntwo\n--a--\n\n--a b  \nContent-Type: application/pdf\n\nthree\n--a b--\n",
			`multipart/mixed[multipart/alternative[text/plain "one" text/html "two"] application/pdf "three"]`,
		},
		"inner boundary never ends": {
			"Content-Type: multipart/mixed; boundary=out\n\n--out\nContent-Type: multipart/alternative; boundary=in\n\n--in\n\none\n--out\n\ntwo\n--out--\n",
			`multipart/mixed[multipart/alternative[text/plain "one"] text/plain "two"]`,
		},
		"cut off":        {"Content-Type: multipart/mixed; boundary=b\n\n--b\n\none\n--b\nContent-Type: text/html\n", `multipart/mixed[text/plain "one" text/html ""]`},
		"ends in header": {"Content-Type: multipart/mixed; boundary=b\n\n--b\nContent-Type: text/html\n--b\n\ntwo\n--b--", `multipart/mixed[text/html "" text/plain "two"]`},
		"no boundary":    {"Content-Type: multipart/mixed\n\n--b\n\none\n--b--\n", `text/plain "--b\r\n\r\none\r\n--b--\r\n"`},
		"message": {
			"Content-Type: multipart/mixed; boundary=b\n\n--b\nContent-Type: message/rfc822\n\nSubject: inner\nContent-Type: multipart/mixed; boundary=c\n\n--c\n\none\n--c--\n--b\n\ntwo\n--b--\n",
			`multipart/mixed[message/rfc822{multipart/mixed[text/plain "one"]} text/plain "two"]`,
		},
		"digest":             {"Content-Type: multipart/digest; boundary=b\n\n--b\n\nSubject: one\n\nhello\n--b--\n", `multipart/digest[message/rfc822{text/plain "hello"}]`},
		"almost a boundary":  {"Content-Type: multipart/mixed; boundary=b\n\n--b\n\n--bc\n --b\n--b--\n", `multipart/mixed[text/plain "--bc\r\n --b"]`},
		"no fields, no line": {"Content-Type: multipart/mixed; boundary=b\n\n--b\n--b--\n", `multipart/mixed[text/plain ""]`},
	} {
		raw := crlf(test.raw)
		c := parse(t, raw)
		if got := outline(raw, c.Body); got != test.want {
			t.Errorf("%s:\n got %s\nwant %s", name, got, test.want)
		}
		// In pieces it is the same message.
		again, err := Parse(iotest.OneByteReader(strings.NewReader(raw)))
		if err != nil || !reflect.DeepEqual(again, c) {
			t.Errorf("%s: by byte it is something else: %v", name, err)
		}
	}
}

// The number of lines is that of the line breaks: the last one of a part is of the boundary.
func TestLines(t *testing.T) {
	c := parse(t, crlf("Content-Type: multipart/mixed; boundary=b\n\n--b\n\none\ntwo\n--b\n\none\ntwo\n\n--b\n\n--b\nContent-Type: message/rfc822\n\nSubject: inner\n\none\n--b\n\none"))
	var got []int64
	for _, p := range c.Body.Parts {
		got = append(got, p.Lines)
	}
	if want := []int64{1, 2, 0, 2, 0}; !slices.Equal(got, want) {
		t.Errorf("got %d, want %d", got, want)
	}
	if c := parse(t, crlf("Subject: x\n\none\ntwo\n")); c.Body.Lines != 2 {
		t.Errorf("a message without parts has %d lines", c.Body.Lines)
	}
}

func TestParseHeader(t *testing.T) {
	c := parse(t, crlf(`From: "Lovelace, Ada" <ada@example.com>
To: Grace Hopper <grace@example.com>, alan@example.com (Alan)
Cc: Friends: =?utf-8?q?Zo=C3=AB?= <zoe@example.com>, joe@example.com;
Bcc:
Subject: old
Subject: =?UTF-8?B?w6k=?= =?utf-8?Q?_caf=C3?= =?utf-8?Q?=A9?= and
 more
Date: Tue, 15 Dec 2026 16:00:00 +0100 (CET)
Message-ID: <one@example.com>
In-Reply-To: <zero@example.com>
References: <a@example.com>
 <zero@example.com>

Hello   there,

see you.
`))
	subject, friends := "é café and more", "Friends"
	want := &Content{
		From: []Address{{"Lovelace, Ada", "ada@example.com"}}, To: []Address{{"Grace Hopper", "grace@example.com"}, {"Alan", "alan@example.com"}},
		Cc:     []Address{{"Zoë", "zoe@example.com"}, {"", "joe@example.com"}},
		Groups: map[string][]Group{"cc": {{&friends, []Address{{"Zoë", "zoe@example.com"}, {"", "joe@example.com"}}}}}, Subject: &subject, SentAt: "2026-12-15T16:00:00+01:00",
		Bcc: []Address{}, MessageID: []string{"one@example.com"}, InReplyTo: []string{"zero@example.com"}, References: []string{"a@example.com", "zero@example.com"},
		Preview: "Hello there, see you.", Body: c.Body,
	}
	if !reflect.DeepEqual(c, want) {
		t.Errorf("got  %+v\nwant %+v", c, want)
	}
	// What the database keeps is all of it.
	stored, err := json.Marshal(c)
	if err != nil {
		t.Fatal(err)
	}
	var back Content
	if err := json.Unmarshal(stored, &back); err != nil || !reflect.DeepEqual(&back, c) {
		t.Errorf("from JSON: %+v, %v", back, err)
	}
}

func TestParseAddresses(t *testing.T) {
	for in, want := range map[string][]Address{
		"":                                            {},
		"ada@example.com":                             {{"", "ada@example.com"}},
		"Smith, John <john@example.com>":              {{"", "Smith"}, {"John", "john@example.com"}},
		`"J. \"Jo\" Smith" <john@example.com>`:        {{`J. "Jo" Smith`, "john@example.com"}},
		"undisclosed-recipients:;":                    {},
		"<@relay.example:ada@example.com>":            {{"", "ada@example.com"}},
		"Ada <ada@example.com":                        {{"Ada", "ada@example.com"}},
		"<ada (work, >)@ (her) example.com>":          {{"", "ada@example.com"}},
		`<"a>b, (c)"@example.com> (Ada)`:              {{"Ada", `"a>b, (c)"@example.com`}},
		"root":                                        {{"", "root"}},
		"MAILER-DAEMON <>":                            {{"MAILER-DAEMON", ""}},
		",, ada@example.com ,":                        {{"", "ada@example.com"}},
		`"=?utf-8?q?Zo=C3=AB=2C_x?=" <z@example.com>`: {{"Zoë, x", "z@example.com"}},

		"Ada (work (old)) <ada@example.com>, b@example.com": {{"Ada", "ada@example.com"}, {"", "b@example.com"}},
		"Andr\xe9 <andre@example.com>":                      {{"André", "andre@example.com"}},
		`"half <ada@example.com>`:                           {{`"half`, "ada@example.com"}},
		"A: a@example.com; b@example.com, B: c@example.com": {{"", "a@example.com"}, {"", "b@example.com"}, {"", "c@example.com"}},
	} {
		if got := ParseAddresses(in); !reflect.DeepEqual(got, want) {
			t.Errorf("%q: got %+v, want %+v", in, got, want)
		}
	}
	a := "A"
	if got := ParseGroups("x@example.com, A: a@example.com;"); !reflect.DeepEqual(got, []Group{{nil, []Address{{"", "x@example.com"}}}, {&a, []Address{{"", "a@example.com"}}}}) {
		t.Errorf("groups: %+v", got)
	}
}

func TestParseParams(t *testing.T) {
	for in, want := range map[string]string{
		`attachment; filename="a b;c.pdf"`:                                "a b;c.pdf",
		`attachment; filename=a b.pdf; size=3`:                            "a b.pdf",
		`attachment; FileName="=?utf-8?q?caf=C3=A9?=.pdf"`:                "café.pdf",
		`attachment; filename*=UTF-8''caf%C3%A9%20.pdf`:                   "café .pdf",
		`attachment; filename="cafe.pdf"; filename*=UTF-8''caf%C3%A9.pdf`: "café.pdf",
		`attachment; filename*1*=%C3%A9.pdf; filename*0*=utf-8'nl'caf`:    "café.pdf",
		`attachment; filename*0="one "; filename*1="two.pdf"`:             "one two.pdf",
		`attachment; filename*=iso-8859-1''caf%E9.pdf`:                    "café.pdf",
		"attachment; filename=\"caf\xc3\xa9.pdf\"":                        "café.pdf",
		`attachment; filename="open`:                                      "open",
		`attachment (a; b); filename=x.pdf`:                               "x.pdf",
		`attachment; filename="a\"b.pdf"`:                                 `a"b.pdf`,
		`attachment`:                                                      "",
		`attachment;;; filename=x`:                                        "x",
	} {
		value, params := parseParams(in)
		if params["filename"] != want || strings.TrimSpace(value) != "attachment" {
			t.Errorf("%s: %q, %q; want %q", in, value, params["filename"], want)
		}
	}
}

func TestParseDate(t *testing.T) {
	for in, want := range map[string]string{
		"Tue, 15 Dec 2026 16:00:00 +0100":        "2026-12-15T16:00:00+01:00",
		"15 Dec 2026 16:00:00 GMT":               "2026-12-15T16:00:00Z",
		"Tue, 15 Dec 2026 16:00 +0100":           "2026-12-15T16:00:00+01:00",
		"Wed, 15 Dec 2026 16:00:00 +0100":        "2026-12-15T16:00:00+01:00",
		"Tue, 15 Dec 2026 16:00:00 +0100 (a(b))": "2026-12-15T16:00:00+01:00",
		"2026-12-15 16:00:00":                    "2026-12-15T16:00:00Z",
		"yesterday":                              "",
		"":                                       "",
	} {
		at, ok := ParseDate(in)
		if got := at.Format("2006-01-02T15:04:05Z07:00"); ok != (want != "") || ok && got != want {
			t.Errorf("%q: %s, %v; want %s", in, got, ok, want)
		}
	}
}

func TestDecodeText(t *testing.T) {
	for _, test := range []struct {
		in, charset, want string
		ok                bool
	}{
		{"café", "utf-8", "café", true},
		{"caf\xe9", "iso-8859-1", "café", true},
		{"caf\xe9", "UTF-8", "café", false},
		{"caf\xe9", "", "café", false},
		{"\x93hi\x94 \x80", "windows-1252", "“hi” €", true},
		{"\x1b$B$3$s$K$A$O\x1b(B", "iso-2022-jp", "こんにちは", true},
		{"hi", "x-unknown", "hi", false},
		{"caf\xc3", "utf-8", "cafÃ", false},
		{"caf\xc3\xa9 caf\xc3", "utf-8", "café caf\ufffd", false},
	} {
		if got, ok := DecodeText([]byte(test.in), test.charset); got != test.want || ok != test.ok {
			t.Errorf("%q in %s: %q, %v; want %q, %v", test.in, test.charset, got, ok, test.want, test.ok)
		}
	}
}

func TestPreview(t *testing.T) {
	long := strings.Repeat("word ", 100)
	for name, test := range map[string]struct{ raw, want string }{
		"html":               {"Content-Type: text/html\n\n<html><head><title>No</title><style>p {}</style></head><body><p>One</p><p>two &amp; three</p><script>x</script>", "One two & three"},
		"plain before html":  {"Content-Type: multipart/alternative; boundary=b\n\n--b\nContent-Type: text/html\n\n<p>html\n--b\n\nplain\n--b--\n", "plain"},
		"empty plain":        {"Content-Type: multipart/alternative; boundary=b\n\n--b\n\n \n--b\nContent-Type: text/html\n\n<p>html\n--b--\n", "html"},
		"attachment":         {"Content-Type: multipart/mixed; boundary=b\n\n--b\nContent-Disposition: attachment\n\nfile\n--b\n\ntext\n--b--\n", "text"},
		"of a message in it": {"Content-Type: multipart/mixed; boundary=b\n\n--b\nContent-Type: message/rfc822\n\nSubject: a\n\ninner\n--b\n\nouter\n--b--\n", "outer"},
		"long":               {"\n" + long, long[:256]},
		"nothing to see":     {"Content-Type: text/plain; charset=utf-8\n\n\u200c\u00a0\u200c\u00a0Hi\u00ad!\u200c", "Hi!"},
	} {
		c := parse(t, crlf(test.raw))
		if c.Preview != test.want || len([]rune(c.Preview)) > maxPreview {
			t.Errorf("%s: %q, want %q", name, c.Preview, test.want)
		}
	}
}

func TestBaseSubject(t *testing.T) {
	for in, want := range map[string]string{
		"Lunch": "lunch", "Re: Lunch": "lunch", "RE: Fwd: re[2]: Lunch ": "lunch", "Antw: AW: Lunch": "lunch",
		"[list] Re: [list] Lunch": "lunch", "[list]": "[list]", "Re:": "", "Lunch (fwd)": "lunch",
		"Report: numbers": "report:numbers", "": "",
	} {
		if got := BaseSubject(in); got != want {
			t.Errorf("%q: %q, want %q", in, got, want)
		}
	}
}

// Decoding in pieces gives the bytes that were encoded.
func TestDecode(t *testing.T) {
	random := rand.New(rand.NewPCG(1, 2))
	for size := range 300 {
		body := make([]byte, size)
		for i := range body {
			body[i] = byte(random.IntN(256))
		}
		encoded := base64.StdEncoding.EncodeToString(body)
		var lines strings.Builder
		for len(encoded) > 76 {
			lines.WriteString(encoded[:76] + "\r\n")
			encoded = encoded[76:]
		}
		lines.WriteString(encoded + "\r\n")
		if got, err := io.ReadAll(Decode(iotest.HalfReader(strings.NewReader(lines.String())), "base64")); err != nil || !bytes.Equal(got, body) {
			t.Fatalf("base64 of %d bytes: %d, %v", size, len(got), err)
		}
		var quoted bytes.Buffer
		w := quotedprintable.NewWriter(&quoted)
		w.Binary = true
		w.Write(body)
		w.Close()
		if got, err := io.ReadAll(Decode(iotest.HalfReader(&quoted), "quoted-printable")); err != nil || !bytes.Equal(got, body) {
			t.Fatalf("quoted-printable of %d bytes: %d, %v", size, len(got), err)
		}
	}
	if got, err := io.ReadAll(Decode(strings.NewReader("aGVsbG8*\r\naGV"), "base64")); err != nil || !strings.HasPrefix(string(got), "hello") {
		t.Errorf("broken base64: %q, %v", got, err)
	}
}

// Whatever the bytes are, the parts are inside the message and their sizes are right.
func FuzzParse(f *testing.F) {
	f.Add([]byte(crlf("Content-Type: multipart/mixed; boundary=b\n\n--b\n\none\n--b\nContent-Transfer-Encoding: base64\n\naGk=\n--b--\n")))
	f.Add([]byte("Content-Type: message/rfc822\n\nContent-Transfer-Encoding: quoted-printable\n\n=3D=\n x"))
	f.Add([]byte("To: a: b <c@d>;, \"e\nContent-Disposition: x; filename*0*=a'b'c%20\n\n"))
	f.Fuzz(func(t *testing.T, raw []byte) {
		c, err := Parse(bytes.NewReader(raw))
		if err != nil {
			t.Fatal(err)
		}
		if len([]rune(c.Preview)) > maxPreview {
			t.Errorf("preview of %d characters", len([]rune(c.Preview)))
		}
		var check func(p *Part, from, to int64)
		check = func(p *Part, from, to int64) {
			if p.Header < from || p.Start < p.Header || p.End < p.Start || p.End > to {
				t.Fatalf("%s from %d, %d to %d is not inside %d to %d", p.Type, p.Header, p.Start, p.End, from, to)
			}
			if !p.Multipart() && p.Message == nil {
				b, err := io.ReadAll(Decode(bytes.NewReader(raw[p.Start:p.End]), p.Encoding))
				if err != nil {
					t.Fatal(err)
				}
				// For base64 with other characters in it the size is an estimate.
				if p.Encoding != "base64" && int64(len(b)) != p.Size {
					t.Fatalf("%s %q has %d bytes, not %d", p.Encoding, raw[p.Start:p.End], len(b), p.Size)
				}
			}
			for _, child := range p.Parts {
				check(child, p.Start, p.End)
			}
			if p.Message != nil {
				check(p.Message.Body, p.Start, p.End)
			}
		}
		check(c.Body, 0, int64(len(raw)))
	})
}

func BenchmarkParse(b *testing.B) {
	line := strings.Repeat("QUJD", 19) + "\r\n"
	for name, raw := range map[string]string{
		"4KB": crlf("From: Ada <ada@example.com>\nTo: grace@example.com\nSubject: hello\nDate: Tue, 15 Dec 2026 16:00:00 +0100\nMessage-ID: <a@b>\n\n") + strings.Repeat("A line of text for a message.\r\n", 130),
		"1MB": crlf("From: Ada <ada@example.com>\nContent-Type: multipart/mixed; boundary=b\n\n--b\n\nhello\n--b\nContent-Type: application/pdf\nContent-Transfer-Encoding: base64\n\n") + strings.Repeat(line, 13000) + "--b--\r\n",
	} {
		b.Run(name, func(b *testing.B) {
			b.SetBytes(int64(len(raw)))
			for b.Loop() {
				if _, err := Parse(strings.NewReader(raw)); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}
