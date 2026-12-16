// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

package message

import (
	"bytes"
	"errors"
	"io"
	"math/rand/v2"
	"strings"
	"testing"
	"testing/iotest"
)

func TestReadHeader(t *testing.T) {
	const header = "From: ada@example.com\r\nSubject: a long\r\n\tsubject\r\nX-Old : 1\r\nsubject: two\r\n\r\n"
	h, size, err := ReadHeader(strings.NewReader(header + "body: no\r\n"))
	if err != nil {
		t.Fatal(err)
	}
	if size != int64(len(header)) || len(h) != 4 {
		t.Errorf("%d bytes, %d fields", size, len(h))
	}
	raw := ""
	for _, f := range h {
		raw += string(f.Raw)
	}
	if raw+"\r\n" != header {
		t.Errorf("the fields are not the header: %q", raw)
	}
	if s := h.All("SUBJECT"); len(s) != 2 || s[0].Value() != "a long\tsubject" || s[1].Value() != "two" {
		t.Errorf("subjects: %q", s)
	}
	if h[2].Name != "X-Old" || h[2].Value() != "1" {
		t.Errorf("a space before the colon: %q", h[2])
	}
	if h, size, err := ReadHeader(strings.NewReader("A: b\r\n")); err != nil || len(h) != 1 || size != 6 {
		t.Errorf("without a body: %v, %d, %v", h, size, err)
	}
	for name, bad := range map[string]string{
		"no colon":       "From: a\r\nhello\r\n\r\n",
		"mbox":           "From ada Tue Dec 15 12:00:00 2026\r\nSubject: x\r\n\r\n",
		"space first":    " x\r\nA: b\r\n\r\n",
		"no name":        ": x\r\n\r\n",
		"cut off":        "A: b\r\nB: c",
		"too large":      "A: " + strings.Repeat("x", maxHeader) + "\r\n\r\n",
		"too many lines": strings.Repeat("A: b\r\n", maxHeader/6+1) + "\r\n",
	} {
		if _, _, err := ReadHeader(strings.NewReader(bad)); !errors.Is(err, ErrHeader) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestAuthor(t *testing.T) {
	for in, want := range map[string]string{
		"From: ada@example.com\r\n":                            "ada@example.com",
		"From: \"bank@example.org\" <ada@example.com>\r\n":     "ada@example.com",
		"From: =?utf-8?q?Ad=C3=A1?=\r\n <ada@example.com>\r\n": "ada@example.com",
		"From: Lovelace, Ada <ada@example.com>\r\n":            "ada@example.com",
		"From: Ada @ Home <ada@example.com>\r\n":               "ada@example.com",
		"From: a@example.com, b@example.org\r\n":               "",
		"From: A, B <a@example.com>, C <c@example.org>\r\n":    "",
		"From: <a@example.com> <c@example.org\r\n":             "",
		"From: ada@example.com\r\nFrom: bank@example.org\r\n":  "",
		"From: ada\r\n": "",
		"From: friends: a@example.com, b@example.com;\r\n": "",
		"From:\r\n":                   "",
		"Sender: ada@example.com\r\n": "",
	} {
		h, _, err := ReadHeader(strings.NewReader(in + "\r\n"))
		if err != nil {
			t.Fatal(err)
		}
		got, err := h.Author()
		if got != want || (err != nil) != (want == "") {
			t.Errorf("%q: got %q, %v", in, got, err)
		}
	}
}

func TestNormalizer(t *testing.T) {
	for in, want := range map[string]string{
		"":                                "",
		"a\r\nb\r\n":                      "a\r\nb\r\n",
		"a\nb\n":                          "a\r\nb\r\n",
		"a\n.\nMAIL FROM:<x@y>\r\n":       "a\r\n.\r\nMAIL FROM:<x@y>\r\n",
		"a\rb\r\r\nc\r":                   "a b \r\nc ",
		"\n\n\r\n":                        "\r\n\r\n\r\n",
		strings.Repeat("x", 50000) + "\n": strings.Repeat("x", 50000) + "\r\n",
	} {
		for name, r := range map[string]io.Reader{
			"whole": strings.NewReader(in), "by byte": iotest.OneByteReader(strings.NewReader(in)),
		} {
			var got bytes.Buffer
			if err := Normalize(&got, r); err != nil || got.String() != want {
				t.Errorf("%.40q, %s: got %.40q, %v", in, name, got.String(), err)
			}
		}
	}
	broken := errors.New("connection reset")
	r := io.MultiReader(strings.NewReader("half\r"), iotest.ErrReader(broken))
	if err := Normalize(io.Discard, r); !errors.Is(err, broken) {
		t.Errorf("a connection that breaks: %v", err)
	}
}

// Write takes many lines at once where it can. The result is what it is byte by byte.
func TestNormalizerAgainstSimple(t *testing.T) {
	random := rand.New(rand.NewPCG(1, 2))
	for range 100_000 {
		in := make([]byte, random.IntN(60))
		for i := range in {
			in[i] = "\r\r\nab"[random.IntN(5)]
			if i > 0 && in[i-1] == '\r' && random.IntN(3) > 0 {
				in[i] = '\n'
			}
		}
		var want []byte
		for i, c := range in {
			switch {
			case c == '\n':
				want = append(want, "\r\n"...)
			case c == '\r' && (i+1 == len(in) || in[i+1] != '\n'):
				want = append(want, ' ')
			case c != '\r':
				want = append(want, c)
			}
		}
		var got bytes.Buffer
		n := NewNormalizer(&got)
		for rest := in; len(rest) > 0; {
			part := rest[:1+random.IntN(len(rest))]
			if count, err := n.Write(part); err != nil || count != len(part) {
				t.Fatal(count, err)
			}
			rest = rest[len(part):]
		}
		if err := n.Flush(); err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(got.Bytes(), want) {
			t.Fatalf("%q: got %q, want %q", in, got.Bytes(), want)
		}
	}
}
