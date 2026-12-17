// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

package sieve

import (
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/gsid-nl/misiv-server/internal/message"
)

const mail = `Received: from mx.example.net by mx.example.com
Message-ID: <one@example.net>
Date: Tue, 1 Dec 2026 10:20:30 +0100
From: "Wile E. Coyote" <coyote@desert.example.org>
To: Road Runner <roadrunner+acme@example.com>
Cc: me@example.com
Subject: I have a present for you
List-ID: Coyote lovers <coyote.lovers@lists.example.org>
X-Caffeine: C8H10N4O2
Content-Type: text/plain; charset=utf-8

Look, I'm sorry about the whole anvil thing, and I really
didn't mean to try and drop it on you from the top of the
cliff.  I want to make it up to you.  How about a nice
case of acme explosives?
`

const multipart = `From: Shop <news@shop.example>
To: me@example.com
Subject: Deals
MIME-Version: 1.0
Content-Type: multipart/alternative; boundary=b

--b
Content-Type: text/plain; charset=utf-8

Plain words about a sale.
--b
Content-Type: text/html; charset=utf-8

<html><body><p>Big <b>discount</b> today</p><style>p{color:red}</style></body></html>
--b--
`

type env struct {
	mailboxes map[string]bool
	seen      map[string]bool
	scripts   map[string]string
}

func (e *env) MailboxExists(name string) bool { return e.mailboxes[name] }
func (e *env) SpecialUseExists(mailbox string, uses []string) bool {
	return mailbox == "" && len(uses) == 1 && uses[0] == `\Junk`
}
func (e *env) MailboxIDExists(id string) bool { return id == "m1" }
func (e *env) Duplicate(key string, period time.Duration) bool {
	return e.seen[key]
}
func (e *env) Include(name string, global bool) (*Script, error) {
	text, ok := e.scripts[name]
	if !ok || global {
		return nil, ErrNoScript
	}
	return Compile(text, nil)
}
func (e *env) Value(name string) (string, bool) {
	switch name {
	case "domain":
		return "example.com", true
	case "phase":
		return "during", true
	}
	return "", false
}

func input(t *testing.T, raw string) Input {
	t.Helper()
	raw = strings.ReplaceAll(raw, "\n", "\r\n")
	h, size, err := message.ReadHeader(strings.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	return Input{
		Message:  Message{Header: h, Bytes: strings.NewReader(raw), BodyStart: size, Size: int64(len(raw))},
		Envelope: Envelope{From: "coyote@desert.example.org", To: "roadrunner+acme@example.com"},
		Now:      time.Date(2026, 12, 17, 9, 30, 0, 0, time.UTC),
		Env:      &env{mailboxes: map[string]bool{"INBOX": true, "Lists": true}, seen: map[string]bool{"\x00<seen@example.net>": true}},
	}
}

func run(t *testing.T, script string, in Input) *Result {
	t.Helper()
	s, err := Compile(script, nil)
	if err != nil {
		t.Fatalf("%s\n%v", script, err)
	}
	res := s.Run(in)
	if res.Error != nil {
		t.Fatalf("%s\n%v", script, res.Error)
	}
	return res
}

func into(res *Result) []string {
	var list []string
	for _, f := range res.FileInto {
		list = append(list, f.Mailbox)
	}
	return list
}

func TestCompileErrors(t *testing.T) {
	for _, c := range []struct{ script, want string }{
		{`fileinto "x";`, "fileinto"},
		{`require "nonsense";`, "nonsense"},
		{`keep; require "fileinto";`, "require"},
		{`elsif true { keep; }`, "elsif"},
		{`if true { keep; } stop; else { keep; }`, "else"},
		{`if size 100 { keep; }`, "size"},
		{`if header :comparator "i;nonsense" "a" "b" { keep; }`, "comparator"},
		{`if header :count "eq" "to" "1" { keep; }`, "relational"},
		{`require "relational"; if header :value "is" "to" "1" { keep; }`, "is"},
		{`if header :is :contains "a" "b" { keep; }`, ":contains"},
		{`if header "a" { keep; }`, "header"},
		{`keep`, ";"},
		{`if true { keep;`, "}"},
		{`"string";`, ""},
		{`keep :copy;`, "copy"},
		{`require "regex"; if header :regex "a" "(" { keep; }`, "regex"},
		{`require "variables"; set "a b" "c";`, "variable"},
		{`require "vacation"; vacation :days "x" "away";`, "days"},
		{`require "date"; if date "date" "century" "1" { keep; }`, "century"},
		{`require "encoded-character"; keep :x "${hex:4G}";`, ""},
		{`require "editheader"; addheader "Bad Name" "x";`, "Bad Name"},
		{"if header :is \"a\" \"b\" /* never closed", ""},
		{"keep;\n\n if header :is \"a\" { keep; }", "line 3"},
	} {
		_, err := Compile(c.script, nil)
		if err == nil {
			t.Errorf("%s: no error", c.script)
			continue
		}
		if !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v, want %q", c.script, err, c.want)
		}
	}
	if _, err := Compile(`require "fileinto"; fileinto "x";`, []string{"envelope"}); err == nil {
		t.Error("fileinto is allowed though the server does not have it")
	}
	if _, err := Compile(strings.Repeat("if true {", 70)+strings.Repeat("}", 70), nil); err == nil {
		t.Error("deep nesting is allowed")
	}
}

// TestRFC5228 is the example of RFC 5228, section 9, with a few messages.
func TestRFC5228(t *testing.T) {
	script := `
# Declare any optional features or extension used by the script
require ["fileinto"];

# Handle messages from known mailing lists
# Move messages from IETF filter discussion list to filter mailbox
if header :is "Sender" "owner-ietf-mtgs@ietf.org"
        {
        fileinto "filter";  # move to "filter" mailbox
        }
#
# Keep all messages to or from people in my company
#
elsif address :DOMAIN :is ["From", "To"] "example.com"
        {
        keep;               # keep in "In" mailbox
        }

#
# Try and catch unsolicited email.  If a message is not to me,
# or it contains a subject known to be spam, file it away.
#
elsif anyof (NOT address :all :contains
               ["To", "Cc", "Bcc"] "me@example.com",
             header :matches "subject"
               ["*make*money*fast*", "*university*dipl*mas*"])
        {
        fileinto "spam";   # move to "spam" mailbox
        }
else
        {
        # Move all other (non-company) mail to "personal"
        # mailbox.
        fileinto "personal";
        }
`
	for _, c := range []struct {
		headers string
		keep    bool
		into    []string
	}{
		{"Sender: owner-ietf-mtgs@ietf.org\nTo: x@y.example\n", false, []string{"filter"}},
		{"From: boss@example.com\nTo: x@y.example\n", true, nil},
		{"From: a@b.example\nTo: someone@else.example\n", false, []string{"spam"}},
		{"From: a@b.example\nTo: x@y.example\nCc: me@example.com\nSubject: Make MONEY Fast now\n", false, []string{"spam"}},
		{"From: a@b.example\nTo: x@y.example\nCc: Me@Example.com\nSubject: hello\n", false, []string{"personal"}},
	} {
		res := run(t, script, input(t, c.headers+"\nbody\n"))
		if res.Keep != c.keep || !reflect.DeepEqual(into(res), c.into) {
			t.Errorf("%q: keep %v into %v, want %v %v", c.headers, res.Keep, into(res), c.keep, c.into)
		}
	}
}

func TestTests(t *testing.T) {
	spam := 0.83
	for _, c := range []struct {
		script string
		want   bool
	}{
		{`if exists ["From", "Date"] { discard; }`, true},
		{`if exists ["From", "X-Nothing"] { discard; }`, false},
		{`if size :over 100 { discard; }`, true},
		{`if size :under 1K { discard; }`, true},
		{`if size :over 1M { discard; }`, false},
		{`if header :contains "subject" "PRESENT" { discard; }`, true},
		{`if header :comparator "i;octet" :contains "subject" "PRESENT" { discard; }`, false},
		{`if header :matches "Subject" "I have * for ?ou" { discard; }`, true},
		{`if header :matches "Subject" "I have \\* for you" { discard; }`, false},
		{`if header :is "to" "Road Runner <roadrunner+acme@example.com>" { discard; }`, true},
		{`if address :is "to" "roadrunner+acme@example.com" { discard; }`, true},
		{`if address :localpart :is "from" "coyote" { discard; }`, true},
		{`require "subaddress"; if address :user :is "to" "roadrunner" { discard; }`, true},
		{`require "subaddress"; if address :detail :is "to" "acme" { discard; }`, true},
		{`require "subaddress"; if address :detail :matches "cc" "*" { discard; }`, false},
		{`require "envelope"; if envelope :domain :is "from" "desert.example.org" { discard; }`, true},
		{`require ["envelope", "subaddress"]; if envelope :detail "to" "acme" { discard; }`, true},
		{`if not true { discard; }`, false},
		{`if allof (true, false) { discard; }`, false},
		{`if anyof (false, true) { discard; }`, true},
		{`if anyof (false, false) { discard; }`, false},
		{`require ["relational", "comparator-i;ascii-numeric"]; if header :count "ge" :comparator "i;ascii-numeric" ["to", "cc"] "2" { discard; }`, true},
		{`require ["relational", "comparator-i;ascii-numeric"]; if address :count "eq" :comparator "i;ascii-numeric" ["to", "cc"] "3" { discard; }`, false},
		{`require ["relational", "comparator-i;ascii-numeric"]; if header :value "lt" :comparator "i;ascii-numeric" "x-number" "5" { discard; }`, false},
		{`require "relational"; if header :value "gt" "subject" "H" { discard; }`, true},
		{`require "regex"; if header :regex "x-caffeine" "^C[0-9]+H" { discard; }`, true},
		{`require "body"; if body :contains "anvil" { discard; }`, true},
		{`require "body"; if body :raw :contains "ANVIL THING" { discard; }`, true},
		{`require "body"; if body :content "image" :contains "anvil" { discard; }`, false},
		{`require ["date", "relational"]; if date :value "ge" :originalzone "date" "hour" "10" { discard; }`, true},
		{`require ["date", "relational"]; if date :zone "+0000" "date" "hour" "09" { discard; }`, true},
		{`require "date"; if date :is "date" "date" "2026-12-01" { discard; }`, true},
		{`require "date"; if currentdate :is "weekday" "4" { discard; }`, true},
		{`require "date"; if currentdate :zone "+0100" :is "time" "10:30:00" { discard; }`, true},
		{`require "date"; if currentdate :is "julian" "61391" { discard; }`, true},
		{`require ["spamtest", "relational", "comparator-i;ascii-numeric"]; if spamtest :value "ge" :comparator "i;ascii-numeric" "8" { discard; }`, true},
		{`require ["spamtestplus", "relational", "comparator-i;ascii-numeric"]; if spamtest :percent :value "eq" :comparator "i;ascii-numeric" "83" { discard; }`, true},
		{`require ["virustest", "relational", "comparator-i;ascii-numeric"]; if virustest :value "eq" :comparator "i;ascii-numeric" "1" { discard; }`, true},
		{`require "environment"; if environment :is "domain" "example.com" { discard; }`, true},
		{`require "environment"; if environment :is "remote-host" "x" { discard; }`, false},
		{`require "mailbox"; if mailboxexists ["INBOX", "Lists"] { discard; }`, true},
		{`require "mailbox"; if mailboxexists "Nope" { discard; }`, false},
		{`require "special-use"; if specialuse_exists "\\Junk" { discard; }`, true},
		{`require "mailboxid"; if mailboxidexists "m1" { discard; }`, true},
		{`require "ihave"; if ihave "fileinto" { discard; }`, true},
		{`require "ihave"; if ihave "nonsense" { nonsense "x"; }`, false},
		{`require "duplicate"; if duplicate { discard; }`, false},
		{`require "duplicate"; if duplicate :uniqueid "<seen@example.net>" { discard; }`, true},
		{`require "enotify"; if valid_notify_method "mailto:me@example.com" { discard; }`, true},
		{`require "enotify"; if valid_notify_method "xmpp:me@example.com" { discard; }`, false},
		{`require "enotify"; if notify_method_capability "mailto:me@example.com" "Online" "maybe" { discard; }`, true},
		{`require "variables"; if string :is "" "" { discard; }`, true},
		{`require ["variables", "relational"]; if string :count "eq" ["a", ""] "1" { discard; }`, true},
		{`require "imap4flags"; addflag "\\Seen"; if hasflag :is "\\seen" { discard; }`, true},
		{`require ["imap4flags", "variables", "relational", "comparator-i;ascii-numeric"]; addflag "f" ["a", "b c"]; if hasflag :count "eq" :comparator "i;ascii-numeric" "f" "3" { discard; }`, true},
		{`require "index"; if header :index 2 :is "received" "x" { discard; }`, false},
		{`require "index"; if header :index 1 :last :contains "received" "mx.example.net" { discard; }`, true},
		{`require "comparator-i;unicode-casemap"; if header :comparator "i;unicode-casemap" :is "subject" "I HAVE A PRESENT FOR YOU" { discard; }`, true},
	} {
		in := input(t, mail)
		in.Spam = &spam
		in.Virus = 1
		res := run(t, c.script, in)
		if res.Keep == c.want {
			t.Errorf("%s: %v, want %v", c.script, !res.Keep, c.want)
		}
	}
}

func TestBodyParts(t *testing.T) {
	for _, c := range []struct {
		script string
		want   bool
	}{
		{`require "body"; if body :text :contains "discount" { discard; }`, true},
		{`require "body"; if body :text :contains "color" { discard; }`, false},
		{`require "body"; if body :content "text/html" :contains "<b>" { discard; }`, true},
		{`require "body"; if body :content "text/plain" :contains "discount" { discard; }`, false},
		{`require "body"; if body :content "text" :contains "sale" { discard; }`, true},
	} {
		res := run(t, c.script, input(t, multipart))
		if res.Keep == c.want {
			t.Errorf("%s: %v, want %v", c.script, !res.Keep, c.want)
		}
	}
}

func TestActions(t *testing.T) {
	in := input(t, mail)
	res := run(t, `require ["fileinto", "copy", "imap4flags", "mailbox"];
		redirect :copy "other@example.net";
		redirect "Other@example.net";
		fileinto :flags ["\\Flagged", "\\flagged work"] :create "Work";
		fileinto "Work";
		addflag "\\Seen";
		keep;`, in)
	if !res.Keep || !reflect.DeepEqual(res.KeepFlags, []string{`\Seen`}) {
		t.Errorf("keep %v %v", res.Keep, res.KeepFlags)
	}
	if len(res.Redirects) != 1 || res.Redirects[0].Address != "other@example.net" {
		t.Errorf("redirects %v", res.Redirects)
	}
	if len(res.FileInto) != 1 || len(res.FileInto[0].Flags) != 0 || res.FileInto[0].Create {
		t.Errorf("fileinto %+v", res.FileInto)
	}

	res = run(t, `require "imap4flags"; setflag "\\Seen"; removeflag "\\seen"; addflag ["$Work", "\\Answered"];`, in)
	if !res.Keep || !reflect.DeepEqual(res.KeepFlags, []string{"$Work", `\Answered`}) {
		t.Errorf("implicit keep %v %v", res.Keep, res.KeepFlags)
	}

	res = run(t, `if true { discard; stop; } keep;`, in)
	if res.Keep {
		t.Error("stop did not stop")
	}

	res = run(t, `require "reject"; reject text:
I do not want this.
..
.
;`, in)
	if res.Keep || res.Reject == nil || res.Reject.Reason != "I do not want this.\r\n.\r\n" {
		t.Errorf("reject %+v", res.Reject)
	}

	res = run(t, `require ["fileinto", "special-use", "mailboxid"]; fileinto :specialuse "\\Junk" :mailboxid "m1" "Spam";`, in)
	if f := res.FileInto[0]; f.SpecialUse != `\Junk` || f.MailboxID != "m1" || f.Mailbox != "Spam" {
		t.Errorf("fileinto %+v", f)
	}

	s, err := Compile(`require ["reject", "fileinto"]; fileinto "x"; reject "no";`, nil)
	if err != nil {
		t.Fatal(err)
	}
	if res := s.Run(in); res.Error == nil || !res.Keep || len(res.FileInto) > 0 {
		t.Errorf("reject with fileinto: %+v", res)
	}

	s, err = Compile(`redirect "a@x.example"; redirect "b@x.example"; redirect "c@x.example"; redirect "d@x.example"; redirect "e@x.example";`, nil)
	if err != nil {
		t.Fatal(err)
	}
	if res := s.Run(in); res.Error == nil || !res.Keep || len(res.Redirects) > 0 {
		t.Errorf("five redirects: %+v", res)
	}

	s, err = Compile(`redirect "not an address";`, nil)
	if err != nil {
		t.Fatal(err)
	}
	if res := s.Run(in); res.Error == nil {
		t.Error("redirect to a bad address worked")
	}

	s, err = Compile(`require "ihave"; error "Stop right there";`, nil)
	if err != nil {
		t.Fatal(err)
	}
	if res := s.Run(in); res.Error == nil || res.Error.Error() != "Stop right there" {
		t.Errorf("error: %v", res.Error)
	}
}

func TestVariables(t *testing.T) {
	in := input(t, mail)
	res := run(t, `require ["variables", "fileinto"];
		if header :matches "List-ID" "*<*@*" {
			fileinto "INBOX.lists.${2}"; stop;
		}`, in)
	if !reflect.DeepEqual(into(res), []string{"INBOX.lists.coyote.lovers"}) {
		t.Errorf("fileinto %v", into(res))
	}

	res = run(t, `require ["variables", "fileinto", "regex"];
		if header :regex "subject" "^I (have) a (.*) for" { fileinto "${2}-${1}-${3}"; }`, in)
	if !reflect.DeepEqual(into(res), []string{"present-have-"}) {
		t.Errorf("regex %v", into(res))
	}

	for _, c := range []struct{ set, want string }{
		{`set "b" "${a}";`, "juMBlEd lETteRS"},
		{`set :length "b" "${a}";`, "15"},
		{`set :lower "b" "${a}";`, "jumbled letters"},
		{`set :upperfirst "b" "${a}";`, "JuMBlEd lETteRS"},
		{`set :lower :upperfirst "b" "${a}";`, "Jumbled letters"},
		{`set :quotewildcard "b" "Rock*";`, `Rock\*`},
		{`set :quoteregex "b" "a.b(c)";`, `a\.b\(c\)`},
		{`set :encodeurl "b" "a b&c";`, "a%20b%26c"},
		{`set "b" "${A}${unknown}${ a}";`, "juMBlEd lETteRS${ a}"},
		{`set "b" "$${a}}";`, "$juMBlEd lETteRS}"},
		{`set "honorific" "Mr"; set "last_name" "Coyote"; set "b" text:
Dear ${HONORIFIC} ${last_name},
.
;`, "Dear Mr Coyote,\r\n"},
	} {
		res := run(t, `require ["variables", "fileinto", "regex", "enotify"]; set "a" "juMBlEd lETteRS"; `+c.set+` fileinto "${b}";`, in)
		if got := into(res); len(got) != 1 || got[0] != c.want {
			t.Errorf("%s: %q, want %q", c.set, got, c.want)
		}
	}

	res = run(t, `require ["fileinto", "encoded-character"]; fileinto "${hex:40 41}${unicode:20ac}$${hex:41}";`, in)
	if !reflect.DeepEqual(into(res), []string{"@A€$A"}) {
		t.Errorf("encoded %v", into(res))
	}

	res = run(t, `require "fileinto"; fileinto "${hex:40}";`, in)
	if !reflect.DeepEqual(into(res), []string{"${hex:40}"}) {
		t.Errorf("without extensions %v", into(res))
	}
}

func TestVacation(t *testing.T) {
	in := input(t, mail)
	res := run(t, `require "vacation";
		vacation :days 23 :addresses ["tjs@example.edu", "ts4z@landru.example.edu"]
			"I'm away until October 19.  If it's an emergency, call 911, I guess." ;`, in)
	v := res.Vacation
	if !res.Keep || v == nil || v.Period != 23*24*time.Hour || len(v.Addresses) != 2 || !strings.HasPrefix(v.Reason, "I'm away") {
		t.Fatalf("vacation %+v", v)
	}
	res = run(t, `require ["vacation-seconds", "variables", "fcc"];
		if header :matches "subject" "*" { set "s" "${1}"; }
		vacation :seconds 60 :subject "Away: ${s}" :handle "h" :fcc "Sent" :mime "Content-Type: text/plain

Away";`, in)
	if v := res.Vacation; v.Period != time.Minute || v.Subject != "Away: I have a present for you" || !v.MIME || v.Handle != "h" || v.Fcc == nil || v.Fcc.Mailbox != "Sent" {
		t.Errorf("vacation %+v", v)
	}
	res = run(t, `require "vacation"; vacation :days 0 "x";`, in)
	if res.Vacation.Period != 24*time.Hour {
		t.Errorf("days 0 gives %v", res.Vacation.Period)
	}
}

func TestInclude(t *testing.T) {
	in := input(t, mail)
	e := in.Env.(*env)
	e.scripts = map[string]string{
		"lists": `require ["include", "variables", "fileinto"]; global "box"; fileinto "${box}"; return; fileinto "never";`,
		"self":  `require "include"; include "self";`,
		"once":  `require ["include", "variables"]; global "n"; set "n" "${n}x";`,
	}
	res := run(t, `require ["include", "variables", "fileinto"];
		global "box"; set "box" "Lists";
		include "lists";
		include :optional "missing";
		include :once "once"; include :once "once";
		global "n"; fileinto "n=${n}";
		set "local" "1";`, in)
	if !reflect.DeepEqual(into(res), []string{"Lists", "n=x"}) {
		t.Errorf("include %v", into(res))
	}
	s, err := Compile(`require "include"; include "self";`, nil)
	if err != nil {
		t.Fatal(err)
	}
	if res := s.Run(in); res.Error == nil {
		t.Error("a script that includes itself ran")
	}
	s, err = Compile(`require "include"; include "missing";`, nil)
	if err != nil {
		t.Fatal(err)
	}
	if res := s.Run(in); res.Error == nil || !errors.Is(res.Error, res.Error) {
		t.Error("a missing script was no error")
	}
}

func TestEditHeader(t *testing.T) {
	in := input(t, mail)
	res := run(t, `require ["editheader", "index"];
		addheader "X-Sieve" "seen by Misiv";
		addheader :last "X-Last" "Grüße";
		deleteheader "x-caffeine";
		deleteheader "received";
		deleteheader :index 1 :contains "cc" "nobody";
		if header :is "x-sieve" "seen by Misiv" { discard; }`, in)
	if res.Keep {
		t.Error("the new field was not seen")
	}
	if res.Message == nil || res.Message.Body != nil || res.Redirect != res.Message {
		t.Fatalf("message %+v, redirect %+v", res.Message, res.Redirect)
	}
	h := res.Message.Header
	if h[0].Name != "X-Sieve" || h[len(h)-1].Name != "X-Last" || h[1].Name != "Received" {
		t.Errorf("header %v", h)
	}
	if got := message.DecodeWords(h[len(h)-1].Value()); got != "Grüße" {
		t.Errorf("X-Last is %q", got)
	}
	for _, f := range h {
		if f.Name == "X-Caffeine" {
			t.Error("X-Caffeine is still there")
		}
	}
	if res := run(t, `keep;`, in); res.Message != nil || res.Redirect != nil {
		t.Error("an unchanged header is given")
	}
}

func TestDuplicate(t *testing.T) {
	in := input(t, mail)
	res := run(t, `require "duplicate"; if duplicate :handle "h" :seconds 60 { discard; }`, in)
	if !res.Keep || len(res.Duplicates) != 1 || res.Duplicates[0] != (Duplicate{Key: "h\x00<one@example.net>", Period: time.Minute, Refresh: true}) {
		t.Errorf("duplicate %+v", res.Duplicates)
	}
}

func TestNotify(t *testing.T) {
	in := input(t, mail)
	res := run(t, `require ["enotify", "variables"];
		if header :matches "from" "*" { set "from" "${1}"; }
		notify :importance "1" :message "From ${from}" "mailto:me@example.com";`, in)
	if len(res.Notify) != 1 || res.Notify[0].Importance != "1" || !strings.Contains(res.Notify[0].Message, "Coyote") {
		t.Errorf("notify %+v", res.Notify)
	}
}

func TestRequires(t *testing.T) {
	s, err := Compile(`require ["fileinto", "FileInto", "vacation-seconds"];`, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(s.Requires, []string{"fileinto", "vacation-seconds"}) || !s.Has("vacation") {
		t.Errorf("requires %v", s.Requires)
	}
}
