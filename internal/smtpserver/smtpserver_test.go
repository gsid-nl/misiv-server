// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

package smtpserver

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/rand/v2"
	"net"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gsid-nl/misiv-server/internal/testcert"
)

// fake is a server that remembers what it gets.
type fake struct {
	address string
	stop    func()
	stopped chan error

	mu       sync.Mutex
	messages []string
}

// got gives the messages since the last time.
func (f *fake) got() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	list := f.messages
	f.messages = nil
	return list
}

// session takes everything, except for a few names.
type session struct {
	f    *fake
	c    *Conn
	from string
	to   []string
}

func (s *session) Mail(from string, _ MailOptions) error {
	if strings.HasPrefix(from, "refused@") {
		return Reply(550, 5, 7, 1, "Not you")
	}
	s.from = from
	return nil
}

func (s *session) Rcpt(to string, _ RcptOptions) error {
	switch name, _, _ := strings.Cut(to, "@"); name {
	case "refused":
		return Reply(550, 5, 1, 1, "Unknown")
	case "broken":
		return errors.New("the database is away")
	case "panic":
		panic("a mistake")
	case "bye":
		s.c.HangUp()
	}
	s.to = append(s.to, to)
	return nil
}

func (s *session) Data(content *Content) (string, error) {
	var b strings.Builder
	if err := content.CopyTo(&b); err != nil {
		return "", err
	}
	s.f.mu.Lock()
	defer s.f.mu.Unlock()
	s.f.messages = append(s.f.messages, fmt.Sprintf("%s %s: %s", s.from, strings.Join(s.to, ","), b.String()))
	return "7", nil
}

func (s *session) Reset() { s.from, s.to = "", nil }

// person is a session that takes passwords.
type person struct{ *session }

func (person) Login(username, password string) error {
	if username != "ada" || password != "secret" {
		return Reply(535, 5, 7, 8, "Wrong")
	}
	return nil
}

func serve(t *testing.T, login bool, change func(*server)) *fake {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	f := &fake{address: listener.Addr().String(), stopped: make(chan error, 1)}
	s := &server{
		Options: Options{
			Hostname: "mx.example.com", MaxMessageBytes: 3 << 20, MaxRecipients: 3, Log: slog.New(slog.DiscardHandler),
			MaxConnections: 100, MaxConnectionsPerIP: 100,
		},
		session: func(c *Conn) Session {
			if login {
				return person{&session{f: f, c: c}}
			}
			return &session{f: f, c: c}
		},
		open: map[*Conn]struct{}{}, perIP: map[netip.Prefix]int{},
		commandTimeout: 10 * time.Second, messageTimeout: 10 * time.Second, stopTimeout: 5 * time.Second,
	}
	if change != nil {
		change(s)
	}
	ctx, stop := context.WithCancel(context.Background())
	f.stop = stop
	go func() { f.stopped <- s.serve(ctx, listener) }()
	t.Cleanup(stop)
	return f
}

func certificate(t *testing.T) *tls.Config {
	certFile, keyFile := testcert.Write(t, t.TempDir(), "mx.example.com")
	cert, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		t.Fatal(err)
	}
	return &tls.Config{Certificates: []tls.Certificate{cert}}
}

func (f *fake) dial(t *testing.T) net.Conn {
	t.Helper()
	conn, err := net.Dial("tcp", f.address)
	if err != nil {
		t.Fatal(err)
	}
	conn.SetDeadline(time.Now().Add(20 * time.Second))
	t.Cleanup(func() { conn.Close() })
	return conn
}

// talk sends all of the input at once, as with PIPELINING, and gives the answers: the codes,
// and the text of refusals.
func (f *fake) talk(t *testing.T, input string) string {
	t.Helper()
	conn := f.dial(t)
	sent := make(chan struct{})
	go func() { io.WriteString(conn, input); conn.(*net.TCPConn).CloseWrite(); close(sent) }()
	all, err := io.ReadAll(conn)
	if err != nil {
		t.Errorf("%.100q: %v", input, err)
	}
	<-sent
	return codes(string(all))
}

// codes shortens answers: the codes only, without the greeting, and of EHLO only the end.
func codes(text string) string {
	var list []string
	for line := range strings.Lines(text) {
		line = strings.TrimSuffix(line, "\r\n")
		if len(line) < 4 {
			return "not an answer: " + text
		}
		if line[3] == '-' {
			continue
		}
		code := line[:3]
		if code >= "400" {
			code, _, _ = strings.Cut(line[4:], " ")
			code = line[:3] + " " + code
		}
		list = append(list, code)
	}
	return strings.TrimPrefix(strings.Join(list, ", "), "220, ")
}

func TestCommands(t *testing.T) {
	f := serve(t, false, nil)
	const mail, rcpt = "MAIL FROM:<ada@example.org>\r\n", "RCPT TO:<bob@example.com>\r\n"
	for _, test := range []struct{ name, input, answers, messages string }{
		{"a message", "EHLO a\r\n" + mail + rcpt + "DATA\r\nhello\r\n.\r\nQUIT\r\n", "250, 250, 250, 354, 250, 221", "ada@example.org bob@example.com: hello\r\n"},
		{"two messages", "HELO a\r\n" + mail + rcpt + "DATA\r\n1\r\n.\r\n" + mail + rcpt + "DATA\r\n2\r\n.\r\n", "250, 250, 250, 354, 250, 250, 250, 354, 250",
			"ada@example.org bob@example.com: 1\r\n|ada@example.org bob@example.com: 2\r\n"},
		{"an empty message", "EHLO a\r\n" + mail + rcpt + "DATA\r\n.\r\n", "250, 250, 250, 354, 250", "ada@example.org bob@example.com: "},
		{"by hand", "ehlo a\nmail from: ada@example.org\nrcpt to:bob@example.com \ndata\nhello\n.\r\n\r\n.\r\nquit\n", "250, 250, 250, 354, 250, 221",
			"ada@example.org bob@example.com: hello\r\n.\r\n\r\n"},
		{"no EHLO", mail + rcpt + "DATA\r\nRSET\r\nNOOP\r\nVRFY ada\r\n", "503 5.5.1, 503 5.5.1, 503 5.5.1, 250, 250, 252", ""},
		{"the wrong order", "EHLO a\r\n" + rcpt + "DATA\r\n" + mail + mail + "DATA\r\n" + "STARTTLS\r\n" + "EHLO a\r\n" + rcpt,
			"250, 503 5.5.1, 503 5.5.1, 250, 503 5.5.1, 554 5.5.1, 502 5.5.1, 250, 503 5.5.1", ""},
		{"a refused sender", "EHLO a\r\nMAIL FROM:<refused@example.org>\r\n" + rcpt + "DATA\r\n", "250, 550 5.7.1, 503 5.5.1, 503 5.5.1", ""},
		{"refused recipients", "EHLO a\r\n" + mail + "RCPT TO:<refused@example.com>\r\nRCPT TO:<broken@example.com>\r\nDATA\r\n", "250, 250, 550 5.1.1, 451 4.3.0, 554 5.5.1", ""},
		{"too many recipients", "EHLO a\r\n" + mail + rcpt + rcpt + rcpt + rcpt + "DATA\r\n.\r\n", "250, 250, 250, 250, 250, 452 4.5.3, 354, 250",
			"ada@example.org bob@example.com,bob@example.com,bob@example.com: "},
		{"the postmaster", "EHLO a\r\nMAIL FROM:<>\r\nRCPT TO:<postmaster>\r\nDATA\r\n.\r\n", "250, 250, 250, 354, 250", " postmaster@mx.example.com: "},
		{"bad addresses", "EHLO a\r\nMAIL FROM:<postmaster>\r\nMAIL FROM:<é@example.org>\r\nMAIL TO:<ada@example.org>\r\n" + mail + "RCPT TO:<>\r\nRCPT TO:<é@example.com>\r\n",
			"250, 553 5.1.3, 553 5.6.7, 501 5.5.4, 250, 553 5.1.3, 553 5.6.7", ""},
		{"too large", "EHLO a\r\nMAIL FROM:<ada@example.org> SIZE=99999999\r\n", "250, 552 5.3.4", ""},
		{"not here", "EHLO a\r\nAUTH PLAIN\r\nHELP\r\nMAIL FROM:<ada@example.org> RET=FULL\r\nDATA x\r\nEHLO\r\n", "250, 500 5.5.1, 500 5.5.1, 555 5.5.4, 501 5.5.4, 501 5.5.4", ""},
		{"not text", "EHLO a\r\nMAIL FROM:<a\x00@example.org>\r\nMAIL FROM:<a\r@example.org>\r\nMAIL FROM:<\xe9@example.org>\r\n", "250, 500 5.5.2, 500 5.5.2, 500 5.5.2", ""},
		{"too many errors", strings.Repeat("x\r\n", 100) + "QUIT\r\n", strings.Repeat("500 5.5.1, ", 10) + "421 4.7.0", ""},
		{"a browser", "POST / HTTP/1.1\r\nHost: x\r\n\r\nEHLO a\r\n", "500 5.5.1", ""},
		{"a long command", "EHLO a\r\nNOOP " + strings.Repeat("x", 12_000) + "\r\nNOOP " + strings.Repeat("x", 100_000) + "\r\nQUIT\r\n", "250, 250, 500 5.5.2", ""},
		{"the server hangs up", "EHLO a\r\n" + mail + "RCPT TO:<bye@example.com>\r\n" + rcpt, "250, 250, 250", ""},
		{"a panic", "EHLO a\r\n" + mail + "RCPT TO:<panic@example.com>\r\n", "421 4.3.0", ""},
		{"broken off", "EHLO a\r\n" + mail + rcpt + "DATA\r\nhello\r\n", "250, 250, 250, 354", ""},

		{"chunks", "EHLO a\r\n" + mail + rcpt + "BDAT 7\r\nhello\r\nNOOP\r\nBDAT 8\r\n.\r\na\nb\r\nBDAT 0 LAST\r\n" + mail, "250, 250, 250, 250, 250, 250, 250, 250",
			"ada@example.org bob@example.com: hello\r\n.\r\na\r\nb\r\n"},
		{"one chunk", "EHLO a\r\n" + mail + rcpt + "bdat 5 last\r\nhelloQUIT\r\n", "250, 250, 250, 250, 221", "ada@example.org bob@example.com: hello"},
		{"chunks for nobody", "EHLO a\r\nBDAT 6\r\nQUIT\r\n" + mail + "BDAT 6 LAST\r\nQUIT\r\nNOOP\r\n", "250, 503 5.5.1, 250, 554 5.5.1, 250", ""},
		{"chunks that stop", "EHLO a\r\n" + mail + rcpt + "BDAT 7\r\nhello\r\nRSET\r\n" + mail + rcpt + "BDAT 2\r\nxxDATA\r\nBDAT 2 LAST\r\nyyQUIT\r\n",
			"250, 250, 250, 250, 250, 250, 250, 250, 503 5.5.1, 503 5.5.1, 221", ""},
		{"a chunk without a size", "EHLO a\r\n" + mail + rcpt + "BDAT x LAST\r\n" + mail, "250, 250, 250, 501 5.5.4", ""},
		{"half a chunk", "EHLO a\r\n" + mail + rcpt + "BDAT 100 LAST\r\nhello", "250, 250, 250", ""},
		{"large chunks", "EHLO a\r\n" + mail + rcpt + "BDAT 2000000\r\n" + strings.Repeat("x\r\n ", 500_000) + "BDAT 2000000\r\n" + strings.Repeat("x\r\n ", 500_000) +
			"BDAT 4\r\nQUIT" + "BDAT 4 LAST\r\nQUIT" + "NOOP\r\n", "250, 250, 250, 250, 552 5.3.4, 503 5.5.1, 503 5.5.1, 250", ""},

		{"a large message", "EHLO a\r\n" + mail + rcpt + "DATA\r\n" + strings.Repeat("x\r\n.y", 1<<20) + "\r\n.\r\n" + mail, "250, 250, 250, 354, 552 5.3.4, 250", ""},
		{"a long line", "EHLO a\r\n" + mail + rcpt + "DATA\r\n" + strings.Repeat("x", maxLine+1) + "\r\n.\r\n" + mail, "250, 250, 250, 354, 550 5.6.0, 250", ""},
	} {
		if got := f.talk(t, test.input); got != test.answers {
			t.Errorf("%s: got %s, want %s", test.name, got, test.answers)
		}
		if got := strings.Join(f.got(), "|"); got != test.messages {
			t.Errorf("%s: got %.200q, want %q", test.name, got, test.messages)
		}
	}
}

// What comes out is what came in, byte by byte, however it is cut in pieces.
func TestContentAgainstSimple(t *testing.T) {
	random := rand.New(rand.NewPCG(1, 2))
	for range 20_000 {
		in := make([]byte, random.IntN(80), 100)
		for i := range in {
			in[i] = "\r\n.ab"[random.IntN(5)]
			if i > 0 && random.IntN(2) == 0 {
				in[i] = map[byte]byte{'\r': '\n', '\n': '.'}[in[i-1]]
			}
			if in[i] == 0 {
				in[i] = 'c'
			}
		}
		in = append(in, "\r\n.\r\nREST"...)

		// The end is the first line with only a dot, and one dot goes from every line that
		// begins with it.
		whole := "\r\n" + string(in)
		stop := strings.Index(whole, "\r\n.\r\n")
		text := strings.ReplaceAll(whole[:stop+2], "\r\n.", "\r\n")[2:]
		rest := whole[stop+5:]

		ours, theirs := net.Pipe()
		go func() {
			for part := in; len(part) > 0; {
				n := 1 + random.IntN(len(part))
				theirs.Write(part[:n])
				part = part[n:]
			}
			theirs.Close()
		}()
		c := &Conn{server: &server{Options: Options{MaxMessageBytes: 1000}, commandTimeout: time.Minute}, raw: ours, conn: ours, until: time.Now().Add(time.Minute)}
		c.in.buffer = c.in.small[:]
		var got bytes.Buffer
		if err := (&Content{c: c, before: [2]byte{'\r', '\n'}}).read(&got); err != nil {
			t.Fatalf("%q: %v", in, err)
		}
		left, _ := io.ReadAll(ours)
		if left := string(c.in.unread()) + string(left); got.String() != text || left != rest {
			t.Fatalf("%q: got %q and then %q, want %q and %q", in, got.String(), left, text, rest)
		}
	}
}

// The answers to commands that came together go out together.
func TestPipelining(t *testing.T) {
	f := serve(t, false, nil)
	conn := f.dial(t)
	b := make([]byte, 4096)
	exchange := func(send, want string) {
		t.Helper()
		if _, err := io.WriteString(conn, send); err != nil {
			t.Fatal(err)
		}
		n, err := conn.Read(b)
		if got := codes(string(b[:n])); err != nil || got != want {
			t.Fatalf("%q: got %s, %v, want %s", send, got, err, want)
		}
	}
	exchange("", "220")
	exchange("EHLO a\r\n", "250")
	exchange("MAIL FROM:<>\r\nRCPT TO:<bob@example.com>\r\nRCPT TO:<refused@example.com>\r\nDATA\r\n", "250, 250, 550 5.1.1, 354")
	exchange("hello\r\n.\r\nMAIL FROM:<>\r\nQUIT\r\n", "250, 250, 221")
}

func TestTLS(t *testing.T) {
	config := certificate(t)
	f := serve(t, true, func(s *server) { s.TLS = config })
	conn := f.dial(t)
	talk := func(conn net.Conn, send string) string {
		t.Helper()
		io.WriteString(conn, send)
		b := make([]byte, 4096)
		n, err := conn.Read(b)
		if err != nil {
			t.Fatal(err)
		}
		return string(b[:n])
	}
	talk(conn, "")
	if text := talk(conn, "EHLO a\r\n"); !strings.Contains(text, "-STARTTLS\r\n") || strings.Contains(text, "AUTH") {
		t.Errorf("got %q", text)
	}
	if got := codes(talk(conn, "AUTH PLAIN\r\nMAIL FROM:<>\r\nSTARTTLS\r\nRSET\r\n")); got != "523 5.7.10, 250, 503 5.5.1, 250" {
		t.Errorf("got %s", got)
	}
	talk(conn, "STARTTLS\r\n")
	encrypted := tls.Client(conn, &tls.Config{InsecureSkipVerify: true})
	if got := codes(talk(encrypted, "MAIL FROM:<>\r\nAUTH PLAIN\r\nSTARTTLS\r\n")); got != "503 5.5.1, 503 5.5.1, 503 5.5.1" {
		t.Errorf("after STARTTLS: got %s", got)
	}
	if text := talk(encrypted, "EHLO a\r\n"); strings.Contains(text, "STARTTLS") || !strings.Contains(text, "-AUTH PLAIN LOGIN\r\n") {
		t.Errorf("got %q", text)
	}
	if got := codes(talk(encrypted, "QUIT\r\n")); got != "221" {
		t.Errorf("got %s", got)
	}
	if _, err := encrypted.Read(make([]byte, 1)); err != io.EOF {
		t.Errorf("the encryption has no end: %v", err)
	}

	// Commands that come before the encryption must not seem to be part of it.
	if got := f.talk(t, "EHLO a\r\nSTARTTLS\r\nMAIL FROM:<ada@example.org>\r\n"); got != "250, 501 5.5.1" {
		t.Errorf("got %s", got)
	}
}

func TestImmediateTLS(t *testing.T) {
	config := certificate(t)
	f := serve(t, true, func(s *server) { s.TLS, s.Immediate = config, true })
	conn := tls.Client(f.dial(t), &tls.Config{InsecureSkipVerify: true})
	io.WriteString(conn, "EHLO a\r\nQUIT\r\n")
	if all, err := io.ReadAll(conn); err != nil || codes(string(all)) != "250, 221" || strings.Contains(string(all), "STARTTLS") {
		t.Errorf("got %q, %v", all, err)
	}
	if got := f.talk(t, "EHLO a\r\n"); strings.Contains(got, "250") {
		t.Errorf("without encryption: got %s", got)
	}
}

func TestLogin(t *testing.T) {
	f := serve(t, true, nil)
	b64 := func(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) }
	for input, want := range map[string]string{
		"PLAIN " + b64("\x00ada\x00secret") + "\r\nAUTH PLAIN": "235, 503 5.5.1",
		"plain " + b64("ada\x00ada\x00secret"):                 "235",
		"PLAIN\r\n" + b64("\x00ada\x00secret"):                 "334, 235",
		"PLAIN " + b64("bob\x00ada\x00secret"):                 "535 5.7.8",
		"PLAIN " + b64("\x00ada\x00"):                          "535 5.7.8",
		"PLAIN " + b64("ada\x00secret"):                        "501 5.5.2",
		"PLAIN =":                                              "501 5.5.2",
		"PLAIN %%%":                                            "501 5.5.2",
		"PLAIN\r\n*":                                           "334, 501 5.7.0",
		"LOGIN\r\n" + b64("ada") + "\r\n" + b64("secret"):      "334, 334, 235",
		"LOGIN " + b64("ada") + "\r\n" + b64("secret"):         "334, 235",
		"LOGIN " + b64("ada") + "\r\n":                         "334, 535 5.7.8",
		"CRAM-MD5":                                             "504 5.5.4",
		"":                                                     "504 5.5.4",
	} {
		if got := f.talk(t, "EHLO a\r\nAUTH "+input+"\r\n"); got != "250, "+want {
			t.Errorf("%q: got %s, want %s", input, got, want)
		}
	}
	if got := f.talk(t, "AUTH PLAIN\r\nEHLO a\r\nMAIL FROM:<>\r\nAUTH PLAIN\r\n"); got != "503 5.5.1, 250, 250, 503 5.5.1" {
		t.Errorf("got %s", got)
	}
}

func TestTimeout(t *testing.T) {
	f := serve(t, false, func(s *server) { s.commandTimeout = 100 * time.Millisecond })
	const begin = "EHLO a\r\nMAIL FROM:<>\r\nRCPT TO:<bob@example.com>\r\n"
	for input, want := range map[string]string{
		"":                                  "421 4.4.2",
		"EHLO a\r\nQUI":                     "250, 421 4.4.2",
		begin + "DATA\r\nhello":             "250, 250, 250, 354, 421 4.4.2",
		begin + "BDAT 5\r\nhello":           "250, 250, 250, 250, 421 4.4.2",
		begin + "BDAT 5\r\nhelloBDAT 5\r\n": "250, 250, 250, 250, 421 4.4.2",
	} {
		conn := f.dial(t)
		io.WriteString(conn, input)
		if all, err := io.ReadAll(conn); err != nil || codes(string(all)) != want {
			t.Errorf("%q: got %q, %v, want %s", input, all, err, want)
		}
	}

	// A message that comes in slowly does not hold a connection without end.
	f = serve(t, false, func(s *server) { s.messageTimeout = 200 * time.Millisecond })
	conn := f.dial(t)
	io.WriteString(conn, begin+"DATA\r\n")
	go func() {
		for {
			if _, err := io.WriteString(conn, "x\r\n"); err != nil {
				return
			}
			time.Sleep(20 * time.Millisecond)
		}
	}()
	if all, _ := io.ReadAll(conn); codes(string(all)) != "250, 250, 250, 354, 421 4.4.2" {
		t.Errorf("got %q", all)
	}
}

// A server that stops ends connections that wait, and only waits for messages.
func TestStop(t *testing.T) {
	f := serve(t, false, func(s *server) { s.stopTimeout = 300 * time.Millisecond })
	idle, slow, dead := f.dial(t), f.dial(t), f.dial(t)
	const begin = "EHLO a\r\nMAIL FROM:<>\r\nRCPT TO:<bob@example.com>\r\nDATA\r\n"
	for _, c := range []net.Conn{idle, slow, dead} {
		text := begin
		if c == idle {
			text = begin[:8]
		}
		io.WriteString(c, text)
		for b := make([]byte, 4096); ; {
			n, err := c.Read(b)
			if err != nil {
				t.Fatal(err)
			}
			if c == idle && bytes.Contains(b[:n], []byte("250 ")) || bytes.Contains(b[:n], []byte("354 ")) {
				break
			}
		}
	}
	f.stop()
	if all, err := io.ReadAll(idle); err != nil || codes(string(all)) != "421 4.3.2" {
		t.Errorf("got %q, %v", all, err)
	}
	io.WriteString(slow, "hello\r\n.\r\n")
	if all, err := io.ReadAll(slow); err != nil || codes(string(all)) != "250, 421 4.3.2" {
		t.Errorf("got %q, %v", all, err)
	}
	select {
	case err := <-f.stopped:
		if err != nil {
			t.Error(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the server does not stop")
	}
	if all, err := io.ReadAll(dead); err != nil && !errors.Is(err, net.ErrClosed) && len(all) > 0 {
		t.Errorf("got %q, %v", all, err)
	}
	if got := f.got(); len(got) != 1 {
		t.Errorf("got %q", got)
	}
}

func TestNetwork(t *testing.T) {
	for in, want := range map[string]string{"192.0.2.1": "192.0.2.1/32", "2001:db8:1:2:3:4:5:6": "2001:db8:1:2::/64"} {
		if got := network(netip.MustParseAddr(in)).String(); got != want {
			t.Errorf("%s: got %s, want %s", in, got, want)
		}
	}
}

// A message of 1 MB with lines as in a file in base64.
func BenchmarkContent(b *testing.B) {
	message := append(bytes.Repeat([]byte(strings.Repeat("x", 76)+"\r\n"), 13_443), ".\r\n"...)
	b.SetBytes(int64(len(message)))
	for b.Loop() {
		r := &fromMemory{data: message}
		c := &Conn{server: &server{Options: Options{MaxMessageBytes: 1 << 30}, commandTimeout: time.Minute}, raw: r, conn: r, until: time.Now().Add(time.Minute)}
		c.in.buffer = c.in.small[:]
		c.in.grow()
		if err := (&Content{c: c, before: [2]byte{'\r', '\n'}}).CopyTo(io.Discard); err != nil {
			b.Fatal(err)
		}
		c.in.shrink()
	}
}

type fromMemory struct {
	net.Conn
	data []byte
}

func (r *fromMemory) SetReadDeadline(time.Time) error { return nil }

func (r *fromMemory) Read(p []byte) (int, error) {
	n := copy(p, r.data)
	r.data = r.data[n:]
	return n, nil
}
