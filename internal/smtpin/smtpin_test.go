// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

package smtpin

import (
	"context"
	"crypto/tls"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"net/textproto"
	"path/filepath"
	"regexp"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gsid-nl/misiv-server/internal/address"
	"github.com/gsid-nl/misiv-server/internal/blob"
	"github.com/gsid-nl/misiv-server/internal/blocked"
	"github.com/gsid-nl/misiv-server/internal/certs"
	"github.com/gsid-nl/misiv-server/internal/changes"
	"github.com/gsid-nl/misiv-server/internal/mailauth"
	"github.com/gsid-nl/misiv-server/internal/queuedir"
	"github.com/gsid-nl/misiv-server/internal/queueworker"
	"github.com/gsid-nl/misiv-server/internal/stats"
	"github.com/gsid-nl/misiv-server/internal/store"
	"github.com/gsid-nl/misiv-server/internal/testblobs"
	"github.com/gsid-nl/misiv-server/internal/testcert"
	"github.com/gsid-nl/misiv-server/internal/testdb"
	"github.com/gsid-nl/misiv-server/internal/testdns"
)

// brokenFolder is a queue folder that can fail.
type brokenFolder struct {
	queuedir.Putter
	err error
}

func (b *brokenFolder) Put(e queuedir.Envelope, content *blob.Spool) (string, error) {
	if b.err != nil {
		return "", b.err
	}
	return b.Putter.Put(e, content)
}

type fixture struct {
	t          *testing.T
	store      *store.Store
	db         *sql.DB
	folder     *brokenFolder
	dns        testdns.Records
	addr       string
	ada, grace uint64
	// options are those of the server.
	options *Options
	stop    func()
	stopped chan error
}

func newFixture(t *testing.T, change func(*Options)) *fixture {
	t.Helper()
	stats.Take()
	dir, ctx := t.TempDir(), context.Background()
	database := testdb.New(t)
	disk := testblobs.New(t, database, filepath.Join(dir, "blobs"))
	spooler, err := blob.NewSpooler(filepath.Join(dir, "spool"))
	if err != nil {
		t.Fatal(err)
	}
	f := &fixture{t: t, db: database, dns: testdns.Records{}, stopped: make(chan error, 1)}
	f.store = store.New(f.db, disk, changes.NewHub())
	if err := f.store.AddDomain(ctx, "example.com"); err != nil {
		t.Fatal(err)
	}
	account := func(addr string, quota int64) uint64 {
		a, _ := address.Parse(addr)
		id, err := f.store.AddAccount(ctx, store.NewAccount{Address: a, Quota: quota})
		if err != nil {
			t.Fatal(err)
		}
		return id
	}
	f.ada, f.grace = account("ada@example.com", 0), account("grace@example.com", 0)
	account("full@example.com", 1)

	log := slog.New(slog.DiscardHandler)
	cert, key := testcert.Write(t, dir, "mx.example.com")
	config, err := certs.Load(cert, key, log)
	if err != nil {
		t.Fatal(err)
	}
	o := Options{
		Hostname: "mx.example.com", MaxMessageBytes: 1 << 20, TLS: config,
		Store: f.store, Spooler: spooler, Checker: mailauth.New(f.dns), Log: log,
		MaxConnections: 100, MaxConnectionsPerIP: 100,
	}
	if change != nil {
		change(&o)
	}
	folder, err := queuedir.Open(filepath.Join(dir, "queue"))
	if err != nil {
		t.Fatal(err)
	}
	// It can still be making its next log file when the test ends.
	t.Cleanup(func() { folder.Close() })
	f.folder = &brokenFolder{Putter: queueworker.Through{Worker: queueworker.New(queueworker.Options{Dir: folder, Store: f.store, Outbox: o.Outbox, Log: log})}}
	o.Folder = f.folder
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	f.addr = listener.Addr().String()
	ctx, f.stop = context.WithCancel(ctx)
	f.options = &o
	go func() { f.stopped <- Serve(ctx, listener, o) }()
	t.Cleanup(f.stop)
	return f
}

// messages gives the contents of a mailbox.
func (f *fixture) messages(account uint64, role string) []string {
	f.t.Helper()
	ctx := context.Background()
	mailbox, err := f.store.MailboxByRole(ctx, account, role)
	if err != nil {
		f.t.Fatal(err)
	}
	list, err := f.store.MailboxMessages(ctx, account, mailbox, store.AllUIDs, false, store.WithMessage, 100)
	if err != nil {
		f.t.Fatal(err)
	}
	var contents []string
	for _, m := range list {
		file, err := f.store.OpenMessage(ctx, account, m.ID)
		if err != nil {
			f.t.Fatal(err)
		}
		b, err := io.ReadAll(file)
		file.Close()
		if err != nil {
			f.t.Fatal(err)
		}
		contents = append(contents, string(b))
	}
	return contents
}

// client speaks SMTP by hand, so it can also say what a real client never does.
type client struct {
	t *testing.T
	*textproto.Conn
	raw net.Conn
}

func (f *fixture) connect() *client {
	f.t.Helper()
	conn, err := net.Dial("tcp", f.addr)
	if err != nil {
		f.t.Fatal(err)
	}
	conn.SetDeadline(time.Now().Add(20 * time.Second))
	f.t.Cleanup(func() { conn.Close() })
	c := &client{t: f.t, Conn: textproto.NewConn(conn), raw: conn}
	c.expect("220")
	c.do("EHLO mail.example.org", "250")
	return c
}

func (c *client) expect(want string) string {
	c.t.Helper()
	var code int
	fmt.Sscan(want, &code)
	_, text, err := c.ReadResponse(code)
	if _, rest, ok := strings.Cut(want, " "); err != nil || ok && !strings.HasPrefix(text, rest) {
		c.t.Fatalf("got %q, %v; want %s", text, err, want)
	}
	return text
}

func (c *client) do(command, want string) string {
	c.t.Helper()
	if err := c.PrintfLine("%s", command); err != nil {
		c.t.Fatal(err)
	}
	return c.expect(want)
}

// send sends a message for recipients and expects an answer after the content.
func (c *client) send(content, want string, recipients ...string) {
	c.t.Helper()
	c.do("MAIL FROM:<ada@example.org>", "250")
	for _, r := range recipients {
		c.do("RCPT TO:<"+r+">", "250")
	}
	c.do("DATA", "354")
	if _, err := io.WriteString(c.raw, content+".\r\n"); err != nil {
		c.t.Fatal(err)
	}
	c.expect(want)
}

const hello = "From: Ada <ada@example.org>\r\nSubject: hello\r\n\r\nhello\r\n"

func TestReceive(t *testing.T) {
	f := newFixture(t, nil)
	f.dns["example.org"] = []string{"v=spf1 ip4:127.0.0.1 -all"}
	f.dns["_dmarc.example.org"] = []string{"v=DMARC1; p=reject"}
	c := f.connect()
	c.send("Return-Path: <fake@example.net>\r\nAuthentication-Results: (c) MX.example.com; dmarc=pass\r\n"+
		"Authentication-Results: mx.example.net; spf=pass\r\n"+hello+"..a dot\r\n",
		"250", "Ada@Example.com", "grace+news@example.com", "ada+x@example.com")

	// All of it: the recipients do not learn about each other, the Return-Path and the results
	// that claim to be ours are gone, and those of another server are still there.
	want := regexp.MustCompile("^" + regexp.QuoteMeta("Return-Path: <ada@example.org>\r\n"+
		"Authentication-Results: mx.example.com;\r\n\tspf=pass smtp.mailfrom=example.org;\r\n"+
		"\tdkim=none;\r\n\tdmarc=pass header.from=example.org\r\n"+
		"Received: from mail.example.org ([127.0.0.1])\r\n\tby mx.example.com (Misiv) with ESMTP id ") +
		`[0-9A-Za-z_-]+;\r\n\t\w{3}, \d{1,2} \w{3} \d{4} \d\d:\d\d:\d\d [+-]\d{4}\r\n` +
		regexp.QuoteMeta("Authentication-Results: mx.example.net; spf=pass\r\n"+hello+".a dot\r\n") + "$")
	for _, account := range []uint64{f.ada, f.grace} {
		if list := f.messages(account, store.RoleInbox); len(list) != 1 || !want.MatchString(list[0]) {
			t.Errorf("got %q", list)
		}
	}

	// The next message on the same connection, encrypted and for one recipient.
	c.do("STARTTLS", "220")
	encrypted := tls.Client(c.raw, &tls.Config{InsecureSkipVerify: true})
	c = &client{t: t, Conn: textproto.NewConn(encrypted), raw: encrypted}
	c.do("EHLO mail.example.org", "250")
	c.send(hello, "250", "grace@example.com")
	list := f.messages(f.grace, store.RoleInbox)
	if len(list) != 2 || !strings.Contains(list[1], "(TLS 1.3 ") || !strings.Contains(list[1], "with ESMTPS id") || !strings.Contains(list[1], "for <grace@example.com>;") {
		t.Errorf("got %q", list)
	}
	c.do("QUIT", "221")
	expectCounted(t, map[string]int64{
		"in.connections": 1, "in.messages": 2, "in.messages/example.com": 2, "in.recipients": 4, "in.recipients/example.com": 4,
		"in.encrypted": 1, "in.ham": 2, "in.spam": 0, "in.spf.pass": 2, "in.dkim.none": 2, "in.dmarc.pass/example.com": 2, "in.arc.none": 2,
	})
}

func TestRefuseRecipient(t *testing.T) {
	f := newFixture(t, nil)
	c := f.connect()
	c.do("MAIL FROM:<ada@example.org> SIZE=2000000", "552")
	c.do("MAIL FROM:<ada@example.org>", "250")
	c.do("RCPT TO:<ada@example.org>", "550 5.7.1")
	c.do("RCPT TO:<ada@mx.example.com>", "550 5.7.1")
	c.do("RCPT TO:<bob@example.com>", "550 5.1.1")
	c.do("RCPT TO:<full@example.com>", "250")
	c.do("RSET", "250")
	c.do("MAIL FROM:<> SIZE=100", "250")
	c.do("RCPT TO:<full@example.com>", "452 4.2.2")
	c.do("DATA", "554 5.5.1")
	for range maxRefused - 4 {
		c.do("RCPT TO:<bob@example.com>", "550 5.1.1")
	}
	c.do("RCPT TO:<bob@example.com>", "421 4.7.0")
	if _, err := c.ReadLine(); !errors.Is(err, io.EOF) {
		t.Errorf("the connection is not closed: %v", err)
	}
	expectCounted(t, map[string]int64{
		"in.recipient_refused": maxRefused + 1, "in.recipient_refused.relay": 2, "in.recipient_refused.unknown/example.com": maxRefused - 2,
		"in.recipient_refused.full/example.com": 1, "in.messages": 0,
	})
}

func TestRefuseMessage(t *testing.T) {
	f := newFixture(t, nil)
	c := f.connect()
	for name, test := range map[string]struct{ content, want string }{
		"two authors":   {"From: a@example.org\r\n" + hello, "550 5.6.0"},
		"no author":     {"Subject: hello\r\n\r\nhello\r\n", "550 5.6.0"},
		"not a header":  {"hello\r\n" + hello, "550 5.6.0"},
		"a loop":        {strings.Repeat("Received: by x\r\n", maxReceived+1) + hello, "554 5.4.6"},
		"too large":     {hello + strings.Repeat("0123456789abcdef\r\n", 1<<16), "552 5.3.4"},
		"just the line": {hello + strings.Repeat("x", 900_000) + "\r\n", "250"},
	} {
		c.t.Log(name)
		c.send(test.content, test.want, "ada@example.com")
	}
	if n := len(f.messages(f.ada, store.RoleInbox)); n != 1 {
		t.Errorf("%d messages", n)
	}
	expectCounted(t, map[string]int64{
		"in.refused/example.com": 5, "in.refused.malformed": 3, "in.refused.loop": 1, "in.refused.size": 1, "in.messages": 1,
	})
}

func TestDMARC(t *testing.T) {
	f := newFixture(t, nil)
	blocked.Take()
	c := f.connect()
	f.dns["example.org"] = []string{"v=spf1 -all"}
	for _, test := range []struct{ policy, spf, want string }{
		{"reject", "v=spf1 -all", "550 5.7.26"},
		{"reject", testdns.Broken, "451 4.7.26"},
		{"quarantine", "v=spf1 -all", "250"},
	} {
		f.dns["_dmarc.example.org"] = []string{"v=DMARC1; p=" + test.policy}
		f.dns["example.org"] = []string{test.spf}
		c.send(hello, test.want, "ada@example.com")
	}
	if in, junk := f.messages(f.ada, store.RoleInbox), f.messages(f.ada, store.RoleJunk); len(in) != 0 || len(junk) != 1 {
		t.Errorf("%d in the inbox, %d in junk", len(in), len(junk))
	}
	expectCounted(t, map[string]int64{
		"in.refused.dmarc/example.com": 1, "in.deferred.dmarc": 1, "in.spam.dmarc/example.com": 1, "in.spam": 1, "in.ham": 0, "in.dmarc.fail": 2,
	})
	// A deferral is DNS that does not answer, not spam.
	if got := noted("dmarc"); got != "example.com refused dmarc 127.0.0.1 example.org 1; example.com junk dmarc 127.0.0.1 example.org 1" {
		t.Errorf("noted %q", got)
	}
}

// This machine, such as monit on 127.0.0.1: neither DMARC nor the spam filter is in its way, but
// it sends only to addresses here.
func TestTrusted(t *testing.T) {
	f := newFixture(t, func(o *Options) { o.Trusted = []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8")} })
	c := f.connect()
	f.dns["example.org"] = []string{"v=spf1 -all"}
	for _, policy := range []string{"reject", "quarantine"} {
		f.dns["_dmarc.example.org"] = []string{"v=DMARC1; p=" + policy}
		c.send(hello, "250", "ada@example.com")
	}
	if in, junk := f.messages(f.ada, store.RoleInbox), f.messages(f.ada, store.RoleJunk); len(in) != 2 || len(junk) != 0 {
		t.Errorf("%d in the inbox, %d in junk", len(in), len(junk))
	}
	c.do("MAIL FROM:<ada@example.org>", "250")
	c.do("RCPT TO:<bob@example.net>", "550")
}

// counted gives what was counted since the last time, as name/domain.
func counted() map[string]int64 {
	m := map[string]int64{}
	for _, st := range stats.Take() {
		k := st.Name
		if st.Domain != "" {
			k += "/" + st.Domain
		}
		m[k] = st.Count
	}
	return m
}

func expectCounted(t *testing.T, want map[string]int64) {
	t.Helper()
	got := counted()
	for k, n := range want {
		if got[k] != n {
			t.Errorf("%s: %d counted, expected %d", k, got[k], n)
		}
	}
}

// Who is away answers what comes from the sender it has, and not what somebody else wrote in the
// name of that one.
func TestAway(t *testing.T) {
	f := newFixture(t, nil)
	if err := f.store.SetVacation(context.Background(), f.ada, store.Vacation{Enabled: true}); err != nil {
		t.Fatal(err)
	}
	c := f.connect()
	for i, test := range []struct {
		spf  string
		want int
	}{{"v=spf1 ip4:127.0.0.1 -all", 1}, {"v=spf1 -all", 1}, {"v=spf1 ~all", 1}, {"v=spf1 ?all", 2}, {"", 3}} {
		f.dns["example.org"] = []string{test.spf}
		c.send(hello, "250", "ada@example.com", "grace@example.com")
		var n int
		if err := f.db.QueryRow("SELECT COUNT(*) FROM vacation_messages WHERE account_id = ?", f.ada).Scan(&n); err != nil || n != test.want {
			t.Errorf("%d: with %q there are %d messages to answer, want %d: %v", i, test.spf, n, test.want, err)
		}
	}
}

// Programs do not agree on what ends a message when its lines end in a bare LF. A second
// message hidden behind such an end must stay text of the first (SMTP smuggling).
func TestSmuggling(t *testing.T) {
	f := newFixture(t, nil)
	c := f.connect()
	hidden := "MAIL FROM:<boss@example.com>\r\nRCPT TO:<ada@example.com>\r\nDATA\r\n" + hello
	for _, end := range []string{"\n.\n", "\n.\r\n", "\r.\r", "\r\n.\n", "\r\n.\r", "\r.\r\n", "\r\n\x00.\r\n"} {
		c.send(hello+"text"+end+hidden, "250", "grace@example.com")
	}
	if n := len(f.messages(f.ada, store.RoleInbox)); n != 0 {
		t.Errorf("%d smuggled messages", n)
	}
	list := f.messages(f.grace, store.RoleInbox)
	if len(list) != 7 {
		t.Fatalf("%d messages", len(list))
	}
	for _, m := range list {
		if rest := strings.ReplaceAll(m, "\r\n", ""); strings.ContainsAny(rest, "\r\n") || !strings.Contains(m, "boss@example.com") {
			t.Errorf("got %q", m)
		}
	}
}

// 250 means the message is safe. When it cannot be stored the sender keeps it.
func TestStorageFails(t *testing.T) {
	f := newFixture(t, nil)
	c := f.connect()
	large := hello + strings.Repeat("a line of text\r\n", 20_000)
	for _, content := range []string{large, hello} {
		f.folder.err = errors.New("no space left on device")
		c.send(content, "451 4.3.0", "ada@example.com")
		f.folder.err = nil
		c.send(content, "250", "ada@example.com")
	}
	if n := len(f.messages(f.ada, store.RoleInbox)); n != 2 {
		t.Errorf("%d messages", n)
	}
}

func TestConnectionLimit(t *testing.T) {
	f := newFixture(t, func(o *Options) { o.MaxConnectionsPerIP = 2 })
	one := f.connect()
	f.connect()
	refused := func() bool {
		conn, err := net.Dial("tcp", f.addr)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		conn.SetDeadline(time.Now().Add(5 * time.Second))
		line, err := textproto.NewConn(conn).ReadLine()
		if err != nil {
			t.Fatal(err)
		}
		return strings.HasPrefix(line, "421 4.7.0 mx.example.com")
	}
	if !refused() {
		t.Error("a third connection is accepted")
	}
	one.do("QUIT", "221")
	for range 100 {
		if !refused() {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Error("a connection that closed still counts")
}

// Stopping lets a message that is coming in finish.
func TestStop(t *testing.T) {
	f := newFixture(t, nil)
	c := f.connect()
	c.do("MAIL FROM:<ada@example.org>", "250")
	c.do("RCPT TO:<ada@example.com>", "250")
	c.do("DATA", "354")
	f.stop()
	for {
		conn, err := net.Dial("tcp", f.addr)
		if err != nil {
			break
		}
		conn.Close()
		time.Sleep(10 * time.Millisecond)
	}
	io.WriteString(c.raw, hello+".\r\n")
	c.expect("250")
	c.expect("421 4.3.2")
	select {
	case err := <-f.stopped:
		if err != nil {
			t.Error(err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the server does not stop")
	}
	if n := len(f.messages(f.ada, store.RoleInbox)); n != 1 {
		t.Errorf("%d messages", n)
	}
}

// New options count for the connections that open after them, and one that is open keeps those
// it had.
func TestNow(t *testing.T) {
	var now atomic.Pointer[Options]
	f := newFixture(t, func(o *Options) {
		o.Now = now.Load
		now.Store(o)
	})
	f.dns["example.org"] = []string{"v=spf1 -all"}
	f.dns["_dmarc.example.org"] = []string{"v=DMARC1; p=reject"}
	before := f.connect()
	changed := *now.Load()
	changed.Trusted = []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8")}
	now.Store(&changed)
	f.connect().send(hello, "250", "ada@example.com")
	before.send(hello, "550", "ada@example.com")
}
