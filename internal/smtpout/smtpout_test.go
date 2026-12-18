// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

package smtpout

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"slices"
	"strings"
	"testing"
	"testing/iotest"
	"time"
)

// script is a server that gives fixed answers: the one to a command is the one for the
// first word of the command, or all of it. "." is the end of the content.
type script struct {
	answers map[string]string
	got     []string
	content bytes.Buffer
	// together is how many commands came in before one was answered, at most.
	together int
}

func (s *script) serve(conn net.Conn) {
	defer conn.Close()
	r := bufio.NewReader(conn)
	say := func(key string) bool {
		answer, ok := s.answers[key]
		if !ok {
			answer = s.answers[strings.Fields(key + " ")[0]]
		}
		if answer == "" {
			return false
		}
		_, err := io.WriteString(conn, strings.ReplaceAll(answer, "\n", "\r\n")+"\r\n")
		return err == nil && !strings.HasPrefix(answer, "421")
	}
	if !say("greeting") {
		return
	}
	for {
		line, err := r.ReadString('\n')
		if err != nil {
			return
		}
		line = strings.TrimSuffix(line, "\r\n")
		s.got = append(s.got, line)
		waiting, _ := r.Peek(r.Buffered())
		s.together = max(s.together, 1+bytes.Count(waiting, []byte("\r\n")))
		if line == "QUIT" || !say(line) {
			return
		}
		if line == "DATA" && strings.HasPrefix(s.answers["DATA"], "354") {
			for {
				line, err := r.ReadString('\n')
				if err != nil {
					return
				}
				if line == ".\r\n" {
					break
				}
				s.content.WriteString(strings.TrimPrefix(line, "."))
			}
			if !say(".") {
				return
			}
		}
	}
}

func (s *script) connect(t *testing.T) *Client {
	t.Helper()
	c, err := s.dial(t)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func (s *script) dial(t *testing.T) (*Client, error) {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		if conn, err := listener.Accept(); err == nil {
			s.serve(conn)
		}
	}()
	conn, err := net.Dial("tcp", listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close(); listener.Close(); <-done })
	return New(t.Context(), conn, "mx.example.com")
}

// with gives a server that takes everything, with other answers for some commands.
func with(pairs ...string) *script {
	s := &script{answers: map[string]string{
		"greeting": "220 hello", "EHLO": "250-mx.example.org\n250-PIPELINING\n250-size 1000\n250-8BITMIME\n250-DSN\n250 SMTPUTF8",
		"MAIL": "250 2.1.0 ok", "RCPT": "250 2.1.5 ok", "DATA": "354 go on", ".": "250 2.0.0 queued as 1", "RSET": "250 ok",
	}}
	for pair := range slices.Chunk(pairs, 2) {
		s.answers[pair[0]] = pair[1]
	}
	return s
}

func mail(body string) Message {
	return Message{Sender: "ada@example.com", Size: int64(len(body)), Open: func() (io.ReadCloser, error) { return io.NopCloser(strings.NewReader(body)), nil }}
}

func recipients(list ...string) []Recipient {
	var to []Recipient
	for _, a := range list {
		to = append(to, Recipient{Address: a})
	}
	return to
}

func TestSend(t *testing.T) {
	const noPipelining = "250 mx.example.org"
	for name, test := range map[string]struct {
		server *script
		to     []Recipient
		want   string // the answers, separated by |
		err    bool
		usable bool
	}{
		"all":                   {with(), recipients("a@example.org", "b@example.org"), "250 2.0.0 queued as 1|250 2.0.0 queued as 1", false, true},
		"one by one":            {with("EHLO", noPipelining), recipients("a@example.org", "b@example.org"), "250 2.0.0 queued as 1|250 2.0.0 queued as 1", false, true},
		"one is unknown":        {with("RCPT TO:<b@example.org>", "550-5.1.1 no such\n550 5.1.1 user"), recipients("a@example.org", "b@example.org"), "250 2.0.0 queued as 1|550 5.1.1 no such user", false, true},
		"nobody is known":       {with("RCPT", "550 no", ".", "554 5.5.1 nobody"), recipients("a@example.org"), "550 no", false, true},
		"nobody, and no DATA":   {with("RCPT", "550 no", "DATA", "503 no recipients"), recipients("a@example.org"), "550 no", false, true},
		"nobody, one by one":    {with("EHLO", noPipelining, "RCPT", "450 later"), recipients("a@example.org"), "450 later", false, true},
		"the sender is refused": {with("MAIL", "550 5.7.1 not you", "RCPT", "503 no sender", "DATA", "503 no sender"), recipients("a@example.org", "b@example.org"), "550 5.7.1 not you|550 5.7.1 not you", false, true},
		"that, one by one":      {with("EHLO", noPipelining, "MAIL", "451 4.7.1 later"), recipients("a@example.org"), "451 4.7.1 later", false, true},
		"no DATA":               {with("DATA", "451 no space"), recipients("a@example.org"), "451 no space", false, true},
		"a strange DATA":        {with("DATA", "250 thanks"), recipients("a@example.org"), "451 4.5.0 The server gave an answer that makes no sense: 250 thanks", false, true},
		"the message is junk":   {with(".", "550 5.7.1 spam"), recipients("a@example.org", "b@example.org"), "550 5.7.1 spam|550 5.7.1 spam", false, true},
		"it stops at MAIL":      {with("MAIL", "421 4.3.2 closing"), recipients("a@example.org"), "421 4.3.2 closing", false, false},
		"it stops at the end":   {with(".", "421 closing"), recipients("a@example.org"), "421 closing", false, false},
		"it breaks off":         {with("RCPT", ""), recipients("a@example.org"), "", true, false},
		"it breaks off later":   {with("RCPT TO:<b@example.org>", "550 no", ".", ""), recipients("a@example.org", "b@example.org"), "|550 no", true, false},
		"that is no answer":     {with("MAIL", "hello"), recipients("a@example.org"), "", true, false},
	} {
		t.Run(name, func(t *testing.T) {
			c := test.server.connect(t)
			replies, err := c.Send(mail("Subject: x\r\n\r\n"), test.to)
			var got []string
			for _, r := range replies {
				if r == (Reply{}) {
					got = append(got, "")
				} else {
					got = append(got, r.String())
				}
			}
			if strings.Join(got, "|") != test.want || (err != nil) != test.err || c.Usable() != test.usable {
				t.Errorf("got %q, %v, usable %v", got, err, c.Usable())
			}
			if lost := strings.HasSuffix(name, "later"); test.err && errors.Is(err, ErrNotSent) == lost {
				t.Errorf("whether it was sent is wrong in %v", err)
			}
			if test.usable {
				// The next message must not get an answer that was for this one.
				for key, answer := range with().answers {
					if key != "EHLO" {
						test.server.answers[key] = answer
					}
				}
				test.server.answers["RCPT TO:<b@example.org>"] = "250 ok"
				if replies, err := c.Send(mail("x\r\n"), test.to); err != nil || replies[0].String() != "250 2.0.0 queued as 1" {
					t.Errorf("the next message: %v, %v", replies, err)
				}
			}
			c.Close()
		})
	}
}

func TestParameters(t *testing.T) {
	s := with()
	c := s.connect(t)
	m := mail("x\r\n")
	m.UTF8, m.EightBit, m.HeaderOnly, m.EnvelopeID, m.Sender = true, true, true, "a=b c", ""
	if _, err := c.Send(m, []Recipient{{Address: "é@example.org", Notify: "SUCCESS,FAILURE", Original: "rfc822;a+b@example.org"}}); err != nil {
		t.Fatal(err)
	}
	want := []string{"EHLO mx.example.com", "MAIL FROM:<> SIZE=3 BODY=8BITMIME SMTPUTF8 RET=HDRS ENVID=a+3Db+20c",
		"RCPT TO:<é@example.org> NOTIFY=SUCCESS,FAILURE ORCPT=rfc822;a+2Bb@example.org", "DATA"}
	if !slices.Equal(s.got, want) {
		t.Errorf("got %q", s.got)
	}
	if s.together != 3 {
		t.Errorf("%d commands at once", s.together)
	}

	m.Size = 1001
	if replies, err := c.Send(m, recipients("a@example.org")); err != nil || replies[0].Enhanced != "5.3.4" {
		t.Errorf("too large: %v, %v", replies, err)
	}
	c = with("EHLO", "250 old").connect(t)
	if replies, err := c.Send(m, recipients("a@example.org")); err != nil || replies[0].Enhanced != "5.6.7" {
		t.Errorf("without SMTPUTF8: %v, %v", replies, err)
	}
	old := with("EHLO", "502 what?", "HELO", "250 hello")
	c = old.connect(t)
	if replies, err := c.Send(mail("x\r\n"), recipients("a@example.org")); err != nil || !replies[0].Positive() || old.got[2] != "MAIL FROM:<ada@example.com>" {
		t.Errorf("a server without extensions: %v, %v, %q", replies, err, old.got)
	}
}

// A server without 8BITMIME gets 8-bit text in quoted-printable.
func TestSevenBit(t *testing.T) {
	s := with("EHLO", "250-mx.example.org\n250 SIZE 1000")
	c := s.connect(t)
	m := mail("Subject: x\r\n\r\nCaf\xc3\xa9\r\n")
	m.EightBit = true
	if _, err := c.Send(m, recipients("a@example.org")); err != nil {
		t.Fatal(err)
	}
	if s.got[1] != "MAIL FROM:<ada@example.com> SIZE=89" || !strings.Contains(s.content.String(), "Caf=C3=A9") {
		t.Errorf("%q: %q", s.got, s.content.String())
	}
}

// Dots at the start of a line must arrive as they are, however the content is read.
func TestDots(t *testing.T) {
	for _, body := range []string{".", "..\r\n.\r\n", "a\r\n.b\r\n..\r\n", ".\r\n.\r\n.\r\n", "a.\r\nb", "", "\r\n.", strings.Repeat("\r\n.", 50_000)} {
		for name, reader := range map[string]func(io.Reader) io.Reader{
			"whole": func(r io.Reader) io.Reader { return r }, "bytes": iotest.OneByteReader, "halves": iotest.HalfReader, "data with EOF": iotest.DataErrReader,
		} {
			if len(body) > 1000 && name == "bytes" {
				continue
			}
			s := with()
			m := mail(body)
			m.Size = 0
			m.Open = func() (io.ReadCloser, error) { return io.NopCloser(reader(strings.NewReader(body))), nil }
			c := s.connect(t)
			replies, err := c.Send(m, recipients("a@example.org"))
			if err != nil || !replies[0].Positive() {
				t.Fatal(replies, err)
			}
			want := body
			if body != "" && !strings.HasSuffix(body, "\r\n") {
				want += "\r\n"
			}
			if s.content.String() != want {
				t.Errorf("%s %.20q: got %.40q", name, body, s.content.String())
			}
			c.Close()
		}
	}
}

func TestGreeting(t *testing.T) {
	for _, greeting := range []string{"554 5.7.1 you are on a list", "421 busy", "", "hello", "220"} {
		_, err := with("greeting", greeting).dial(t)
		if (err == nil) != (greeting == "220") {
			t.Errorf("%q: %v", greeting, err)
		}
	}
	if _, err := with("EHLO", strings.Repeat("250-x\n", 300)+"250 x").dial(t); err == nil {
		t.Error("an answer without an end is read")
	}
}

// A server that does not answer must not hold up a server that stops.
func TestStop(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	conn, err := net.Dial("tcp", listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 50*time.Millisecond)
	defer cancel()
	start := time.Now()
	if _, err := New(ctx, conn, "x"); err == nil || time.Since(start) > 5*time.Second {
		t.Error(err, time.Since(start))
	}
}

func TestLogin(t *testing.T) {
	for name, test := range map[string]struct {
		server *script
		ok     bool
		got    string
	}{
		"plain":   {with("EHLO", "250-x\n250 AUTH LOGIN PLAIN", "AUTH", "235 ok"), true, "AUTH PLAIN AHUAcA=="},
		"login":   {with("EHLO", "250-x\n250 AUTH LOGIN", "AUTH", "334 VXNlcm5hbWU6", "dQ==", "334 UGFzc3dvcmQ6", "cA==", "235 ok"), true, "cA=="},
		"refused": {with("EHLO", "250-x\n250 AUTH PLAIN", "AUTH", "535 no"), false, "AUTH PLAIN AHUAcA=="},
	} {
		c := test.server.connect(t)
		if err := c.Login("u", "p"); (err == nil) != test.ok || test.server.got[len(test.server.got)-1] != test.got {
			t.Errorf("%s: %v, %q", name, err, test.server.got)
		}
	}
}
