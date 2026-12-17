// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

package sieve

import (
	"bytes"
	"io"
	"strings"
	"testing"

	"github.com/gsid-nl/misiv-server/internal/message"
)

const parts = `Return-Path: <coyote@desert.example.org>
From: Coyote <coyote@desert.example.org>
To: roadrunner@example.com
Subject: Plans
MIME-Version: 1.0
Content-Type: multipart/mixed; boundary="outer"

--outer
Content-Type: multipart/alternative; boundary="inner"

--inner
Content-Type: text/plain; charset=iso-8859-1
Content-Transfer-Encoding: quoted-printable

Caf=E9 at noon, bring the rocket.
--inner
Content-Type: text/html; charset=utf-8

<p>Café at noon</p>
--inner--
--outer
Content-Type: application/octet-stream; name="tool.exe"
Content-Disposition: attachment; filename="tool.exe"
Content-Transfer-Encoding: base64

TVqQAAMAAAAEAAAA
--outer
Content-Type: message/rfc822

From: Acme <sales@acme.example>
To: coyote@desert.example.org
Subject: Your order

Your rocket ships today.
--outer--
`

// changedMessage gives a message as a script made it.
func changedMessage(t *testing.T, in Input, c *Changed) string {
	t.Helper()
	m := in.Message
	var b bytes.Buffer
	if err := c.WriteTo(&b, io.NewSectionReader(m.Bytes, m.BodyStart, m.Size-m.BodyStart)); err != nil {
		t.Fatal(err)
	}
	if size := c.Size(m.Size - m.BodyStart); size != int64(b.Len()) {
		t.Errorf("size %d, wrote %d", size, b.Len())
	}
	return b.String()
}

func TestMIMEChecks(t *testing.T) {
	for _, script := range []string{
		`require "foreverypart"; break;`,
		`require "foreverypart"; foreverypart :name "a" { break :name "b"; }`,
		`require ["foreverypart", "extracttext", "variables"]; extracttext "a";`,
		`require ["foreverypart", "extracttext"]; foreverypart { extracttext "a"; }`,
		`require "mime"; if header :anychild "subject" "x" { stop; }`,
		`require "mime"; if header :type "content-type" "text" { stop; }`,
		`require "mime"; if header :mime :type :subtype "content-type" "text" { stop; }`,
		`if header :mime "content-type" "text" { stop; }`,
		`require "foreverypart"; foreverypart { foreverypart :name "x" { stop; } break :name "x"; }`,
	} {
		if _, err := Compile(script, nil); err == nil {
			t.Errorf("no error for %s", script)
		}
	}
	for _, script := range []string{
		`require "foreverypart"; foreverypart :name "a" { foreverypart { break :name "a"; } break; }`,
		`require ["foreverypart", "extracttext", "variables"]; foreverypart { extracttext :first 10 :upper "a"; }`,
		`require "mime"; if anyof (header :mime :anychild :param ["filename", "name"] "content-disposition" "*.exe",
			address :mime :anychild "from" "a@b.c", exists :mime "content-type") { stop; }`,
		`require ["replace", "enclose"]; replace :mime :subject "x" "Content-Type: text/plain"; enclose :headers "from" "x";`,
	} {
		if _, err := Compile(script, nil); err != nil {
			t.Errorf("%s\n%v", script, err)
		}
	}
}

func TestForEveryPart(t *testing.T) {
	in := input(t, parts)
	res := run(t, `require ["foreverypart", "mime", "variables", "fileinto"];
		foreverypart {
			if header :mime :contenttype :matches "Content-Type" "*" { set "seen" "${seen} ${1}"; } else { set "seen" "${seen} none"; }
		}
		fileinto "${seen}";`, in)
	want := " multipart/alternative text/plain text/html application/octet-stream message/rfc822 none"
	if got := into(res); len(got) != 1 || got[0] != want {
		t.Errorf("parts %q", got)
	}

	// A loop in a loop goes through the parts of the current part; break ends the one it
	// names.
	res = run(t, `require ["foreverypart", "mime", "variables", "fileinto"];
		foreverypart :name "outer" {
			if header :mime :type "Content-Type" "multipart" {
				foreverypart {
					if header :mime :subtype "Content-Type" "html" { set "seen" "${seen} html"; break :name "outer"; }
					set "seen" "${seen} inner";
				}
			}
			set "seen" "${seen} outer";
		}
		fileinto "${seen}";`, in)
	if got := into(res); len(got) != 1 || got[0] != " inner html" {
		t.Errorf("nested %q", got)
	}

	// Outside a loop, :mime looks at the top of the message, and :anychild at every part.
	res = run(t, `require ["mime", "fileinto", "relational", "comparator-i;ascii-numeric"];
		if header :mime :type "Content-Type" "multipart" { fileinto "top"; }
		if header :mime :anychild :param "filename" :matches "Content-Disposition" "*.exe" { fileinto "exe"; }
		if address :mime :anychild :domain "From" "acme.example" { fileinto "acme"; }
		if exists :mime :anychild "Content-Transfer-Encoding" { fileinto "encoded"; }
		if header :mime :anychild :type "Content-Disposition" "inline" { fileinto "inline"; }
		if header :mime :anychild :count "eq" :comparator "i;ascii-numeric" :param "charset" "Content-Type" "1" { fileinto "charset"; }`, in)
	if got := strings.Join(into(res), " "); got != "top exe acme encoded charset" {
		t.Errorf("tests %q", got)
	}
}

func TestExtractText(t *testing.T) {
	in := input(t, parts)
	res := run(t, `require ["foreverypart", "mime", "extracttext", "variables", "fileinto"];
		foreverypart {
			if header :mime :subtype "Content-Type" "plain" {
				extracttext :first 4 "text";
				fileinto "${text}";
				break;
			}
		}
		foreverypart {
			if header :mime :type "Content-Type" "application" { extracttext "binary"; }
			if header :mime :type "Content-Type" "multipart" { extracttext :length "multi"; }
		}
		fileinto "[${binary}${multi}]";`, in)
	if got := strings.Join(into(res), " "); got != "Café [0]" {
		t.Errorf("text %q", got)
	}
}

func TestReplace(t *testing.T) {
	in := input(t, parts)
	res := run(t, `require ["foreverypart", "mime", "replace"];
		foreverypart {
			if header :mime :param "filename" :matches "Content-Disposition" "*.exe" {
				replace "The attachment tool.exe was taken out.";
			}
		}
		if header :mime :anychild :contenttype "Content-Type" "application/octet-stream" { discard; }`, in)
	if !res.Keep || res.Message == nil || res.Message.Body == nil || res.Redirect != res.Message {
		t.Fatalf("result %+v", res)
	}
	got := changedMessage(t, in, res.Message)
	if strings.Contains(got, "TVqQ") || !strings.Contains(got, "The attachment tool.exe was taken out.") {
		t.Errorf("message\n%s", got)
	}
	content, err := message.Parse(strings.NewReader(got))
	if err != nil {
		t.Fatal(err)
	}
	if list := content.Body.Parts; len(list) != 3 || list[1].Type != "text/plain" || list[2].Message == nil {
		t.Errorf("parts %+v", list)
	}

	// The whole message, outside a loop: the old subject and sender stay as Original-.
	res = run(t, `require ["replace", "editheader", "mime"];
		replace :subject "Weggegooid" :from "Postmaster <postmaster@example.com>" "Het bericht had een virus.";
		deleteheader "Original-Subject";
		if header :mime :contenttype "Content-Type" "text/plain" { addheader "X-Plain" "yes"; }`, in)
	got = changedMessage(t, in, res.Message)
	for _, want := range []string{"Subject: Weggegooid\r\nOriginal-Subject: Plans\r\n", "From: Postmaster <postmaster@example.com>\r\nOriginal-From: Coyote",
		"Content-Type: text/plain; charset=utf-8", "X-Plain: yes", "\r\n\r\nHet bericht had een virus."} {
		if !strings.Contains(got, want) {
			t.Errorf("no %q in\n%s", want, got)
		}
	}
	if strings.Contains(got, "multipart") || strings.Contains(got, "TVqQ") {
		t.Errorf("old body in\n%s", got)
	}

	// With :mime, the text is a whole part, and :subject is ignored.
	res = run(t, `require ["replace"];
		replace :mime :subject "x" "Content-Type: text/html

<p>Weg</p>";`, in)
	got = changedMessage(t, in, res.Message)
	if !strings.Contains(got, "Subject: Plans\r\n") || !strings.Contains(got, "Content-Type: text/html\r\n\r\n<p>Weg</p>") {
		t.Errorf("message\n%s", got)
	}
}

func TestEnclose(t *testing.T) {
	in := input(t, parts)
	res := run(t, `require ["enclose", "mime", "fileinto", "foreverypart", "variables"];
		redirect "coyote@acme.example";
		enclose :subject "Gevonden" :headers ["to", "date"] "Dit bericht was verdacht.";
		if header :mime :anychild :contenttype "Content-Type" "message/rfc822" { fileinto "enclosed"; }
		foreverypart { if header :mime :param "filename" "Content-Disposition" "tool.exe" { fileinto "still"; } }`, in)
	if res.Redirect != nil {
		t.Errorf("redirect sends %+v", res.Redirect)
	}
	if got := strings.Join(into(res), " "); got != "enclosed still" {
		t.Errorf("tests %q", got)
	}
	got := changedMessage(t, in, res.Message)
	for _, want := range []string{"To: roadrunner@example.com\r\n", "From: roadrunner+acme@example.com\r\n", "Subject: Gevonden\r\n",
		"Content-Type: message/rfc822\r\n\r\nReturn-Path: <coyote@desert.example.org>\r\n", "Dit bericht was verdacht."} {
		if !strings.Contains(got, want) {
			t.Errorf("no %q in\n%s", want, got)
		}
	}
	content, err := message.Parse(strings.NewReader(got))
	if err != nil {
		t.Fatal(err)
	}
	if list := content.Body.Parts; len(list) != 2 || list[1].Message == nil || len(list[1].Message.Body.Parts) != 3 {
		t.Errorf("parts %+v", list)
	}

	// What redirect sends is the message before enclose, with what changed before it.
	res = run(t, `require ["enclose", "editheader"];
		addheader "X-Before" "1";
		enclose "Text";
		addheader "X-After" "1";`, in)
	if res.Redirect == nil || res.Redirect.Body != nil || res.Redirect.Header[0].Name != "X-Before" {
		t.Fatalf("redirect %+v", res.Redirect)
	}
	if res.Message.Header[0].Name != "X-After" {
		t.Errorf("header %v", res.Message.Header)
	}
}
