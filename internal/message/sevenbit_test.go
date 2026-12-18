// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

package message

import (
	"bytes"
	"io"
	"strings"
	"testing"
)

// leaves gives the decoded bodies of the parts of a message without parts, with their encodings.
func leaves(t *testing.T, data []byte) (bodies []string, encodings []string) {
	t.Helper()
	c, err := Parse(bytes.NewReader(data))
	if err != nil {
		t.Fatal(err)
	}
	var walk func(p *Part)
	walk = func(p *Part) {
		switch {
		case p.Multipart():
			for _, child := range p.Parts {
				walk(child)
			}
		case p.Message != nil:
			walk(p.Message.Body)
		default:
			b, err := io.ReadAll(Decode(bytes.NewReader(data[p.Start:p.End]), p.Encoding))
			if err != nil {
				t.Fatal(err)
			}
			bodies = append(bodies, strings.TrimRight(string(b), "\r\n"))
			encodings = append(encodings, p.Encoding)
		}
	}
	walk(c.Body)
	return bodies, encodings
}

func TestSevenBit(t *testing.T) {
	binary := "\x00\x01\xff\xfe\r\n\xc3"
	for _, test := range []struct {
		what, in  string
		encodings string
		has       []string
	}{
		{"without MIME", "From: ada@example.org\r\nSubject: Coffee\r\n\r\nA café, 2 €.\r\n", "quoted-printable",
			[]string{"Subject: Coffee\r\nContent-Transfer-Encoding: quoted-printable\r\nMIME-Version: 1.0\r\n\r\nA caf=C3=A9, 2 =E2=82=AC.\r\n"}},
		{"parts", "From: ada@example.org\r\nMIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=b\r\nContent-Transfer-Encoding:\r\n 8bit\r\n\r\n" +
			"Before\xe9\r\n--b\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: 8bit\r\n\r\nGrüße\r\n" +
			"--b\r\nContent-Type: application/octet-stream\r\n\r\n" + binary + "\r\n" +
			"--b\r\nContent-Type: text/html\r\nContent-Transfer-Encoding: base64\r\n\r\nPGI+aGk8L2I+\r\n" +
			"--b\r\nContent-Type: text/plain\r\nContent-Transfer-Encoding: 8bit\r\n\r\nplain\r\n" +
			"--b\r\nContent-Type: message/rfc822\r\n\r\nSubject: inside\r\n\r\nNaïve\r\n--b--\r\n",
			"quoted-printable base64 base64 7bit quoted-printable",
			[]string{"boundary=b\r\nContent-Transfer-Encoding: 7bit\r\n\r\nBefore?\r\n", "Content-Transfer-Encoding: 7bit\r\n\r\nplain\r\n"}},
	} {
		out := SevenBit([]byte(test.in))
		if eightBit(out) {
			t.Errorf("%s: it has 8-bit bytes: %q", test.what, out)
		}
		for _, want := range test.has {
			if !bytes.Contains(out, []byte(want)) {
				t.Errorf("%s: no %q in %q", test.what, want, out)
			}
		}
		was, _ := leaves(t, []byte(test.in))
		is, encodings := leaves(t, out)
		if strings.Join(was, "|") != strings.Join(is, "|") || strings.Join(encodings, " ") != test.encodings {
			t.Errorf("%s: %q in %s, was %q", test.what, is, encodings, was)
		}
	}
	ascii := "From: ada@example.org\r\n\r\nHello\r\n"
	if out := SevenBit([]byte(ascii)); string(out) != ascii {
		t.Errorf("it changed %q", out)
	}
}
