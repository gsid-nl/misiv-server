// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

package submission

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/textproto"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gsid-nl/misiv-server/internal/address"
	"github.com/gsid-nl/misiv-server/internal/arc"
	"github.com/gsid-nl/misiv-server/internal/auth"
	"github.com/gsid-nl/misiv-server/internal/blob"
	"github.com/gsid-nl/misiv-server/internal/certs"
	"github.com/gsid-nl/misiv-server/internal/changes"
	"github.com/gsid-nl/misiv-server/internal/clients"
	"github.com/gsid-nl/misiv-server/internal/message"
	"github.com/gsid-nl/misiv-server/internal/outbox"
	"github.com/gsid-nl/misiv-server/internal/password"
	"github.com/gsid-nl/misiv-server/internal/queueworker"
	"github.com/gsid-nl/misiv-server/internal/stats"
	"github.com/gsid-nl/misiv-server/internal/store"
	"github.com/gsid-nl/misiv-server/internal/testblobs"
	"github.com/gsid-nl/misiv-server/internal/testcert"
	"github.com/gsid-nl/misiv-server/internal/testdb"
	"github.com/gsid-nl/misiv-server/internal/testdns"
)

// fakeQueue remembers what it is told.
type fakeQueue struct {
	mu  sync.Mutex
	due []uint64
	err error
}

func (q *fakeQueue) Add(_ context.Context, due []store.Due) error {
	q.mu.Lock()
	defer q.mu.Unlock()
	for _, d := range due {
		q.due = append(q.due, d.Delivery)
	}
	return q.err
}

type fixture struct {
	t      *testing.T
	store  *store.Store
	queue  *fakeQueue
	outbox *outbox.Outbox
	keys   []arc.Key
	ada    uint64
	// tls is port 465, and starttls port 587.
	tls, starttls string
}

func newFixture(t *testing.T, change func(*outbox.Options)) *fixture {
	t.Helper()
	return newFixtureWith(t, change, 0)
}

func newFixtureWith(t *testing.T, change func(*outbox.Options), checkEvery time.Duration) *fixture {
	t.Helper()
	dir, ctx := t.TempDir(), context.Background()
	database := testdb.New(t)
	disk := testblobs.New(t, database, filepath.Join(dir, "blobs"))
	spooler, err := blob.NewSpooler(filepath.Join(dir, "spool"))
	if err != nil {
		t.Fatal(err)
	}
	f := &fixture{t: t, queue: &fakeQueue{}, store: store.New(database, disk, changes.NewHub())}
	if err := f.store.AddDomain(ctx, "example.com"); err != nil {
		t.Fatal(err)
	}
	if f.keys, err = arc.GenerateKeys("example.com", time.Now()); err != nil {
		t.Fatal(err)
	}
	for _, key := range f.keys {
		if err := f.store.AddDKIMKey(ctx, key, true); err != nil {
			t.Fatal(err)
		}
	}
	for _, name := range []string{"ada", "grace"} {
		id, err := f.store.AddAccount(ctx, store.NewAccount{Address: address.Address{Local: name, Domain: "example.com"}, PasswordHash: password.Hash("secret " + name)})
		if err != nil {
			t.Fatal(err)
		}
		if name == "ada" {
			f.ada = id
		}
	}
	log := slog.New(slog.DiscardHandler)
	cert, key := testcert.Write(t, dir, "mail.example.com")
	config, err := certs.Load(cert, key, log)
	if err != nil {
		t.Fatal(err)
	}
	options := outbox.Options{Hostname: "mail.example.com", Store: f.store, Queue: f.queue, Spooler: spooler, Log: log, RecipientsPerHour: 100}
	if change != nil {
		change(&options)
	}
	f.outbox = outbox.New(options)
	through, err := queueworker.NewThrough(filepath.Join(dir, "queue"), f.store, f.outbox, log)
	if err != nil {
		t.Fatal(err)
	}
	// It can still be making its next log file when the test ends.
	t.Cleanup(func() { through.Dir.Close() })
	o := Options{
		Hostname: "mail.example.com", MaxMessageBytes: 1 << 20, TLS: config, Auth: auth.New(f.store, log), Outbox: f.outbox, Spooler: spooler, Log: log,
		MaxConnections: 100, MaxConnectionsPerIP: 100, checkEvery: checkEvery,
	}
	ctx, stop := context.WithCancel(ctx)
	var running sync.WaitGroup
	for _, immediate := range []bool{true, false} {
		listener, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		if immediate {
			f.tls = listener.Addr().String()
		} else {
			f.starttls = listener.Addr().String()
		}
		running.Go(func() {
			if err := Serve(ctx, listener, immediate, o); err != nil {
				t.Error(err)
			}
		})
	}
	t.Cleanup(func() { stop(); running.Wait(); f.outbox.Close() })
	return f
}

// client speaks SMTP by hand, so it can also say what a real program never does.
type client struct {
	t *testing.T
	*textproto.Conn
	raw net.Conn
}

func newClient(t *testing.T, conn net.Conn) *client {
	conn.SetDeadline(time.Now().Add(20 * time.Second))
	t.Cleanup(func() { conn.Close() })
	return &client{t: t, Conn: textproto.NewConn(conn), raw: conn}
}

// connect connects with encryption.
func (f *fixture) connect() *client {
	f.t.Helper()
	conn, err := tls.Dial("tcp", f.tls, &tls.Config{InsecureSkipVerify: true})
	if err != nil {
		f.t.Fatal(err)
	}
	c := newClient(f.t, conn)
	c.expect("220")
	c.do("EHLO laptop.local", "250")
	return c
}

// login connects and logs in as ada.
func (f *fixture) login() *client {
	f.t.Helper()
	c := f.connect()
	c.do("AUTH PLAIN "+plain("", "ada@example.com", "secret ada"), "235 2.0.0")
	return c
}

func plain(as, username, pw string) string { return encode(as + "\x00" + username + "\x00" + pw) }

func encode(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) }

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

func (c *client) send(from, content, want string, recipients ...string) {
	c.t.Helper()
	c.do("MAIL FROM:<"+from+">", "250")
	for _, r := range recipients {
		c.do("RCPT TO:<"+r+">", "250")
	}
	c.do("DATA", "354")
	if _, err := io.WriteString(c.raw, content+".\r\n"); err != nil {
		c.t.Fatal(err)
	}
	c.expect(want)
}

// deliveries gives what was put in the queue since the last time.
func (f *fixture) deliveries(count int) []store.Delivery {
	f.t.Helper()
	var ids []uint64
	for range 100 {
		f.queue.mu.Lock()
		ids = slices.Clone(f.queue.due)
		f.queue.mu.Unlock()
		if len(ids) >= count {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if len(ids) != count {
		f.t.Fatalf("%d deliveries in the queue, want %d", len(ids), count)
	}
	f.queue.mu.Lock()
	f.queue.due = nil
	f.queue.mu.Unlock()
	list, err := f.store.Deliveries(context.Background(), ids)
	if err != nil || len(list) != count {
		f.t.Fatalf("%d deliveries, %v", len(list), err)
	}
	return list
}

// content gives a message as it goes out.
func (f *fixture) content(d store.Delivery) string {
	f.t.Helper()
	file, err := f.store.OpenKnownBlob(context.Background(), d.Blob)
	if err != nil {
		f.t.Fatal(err)
	}
	defer file.Close()
	b, err := io.ReadAll(file)
	if err != nil {
		f.t.Fatal(err)
	}
	return d.Header + string(b)
}

func (f *fixture) checkSignatures(content string) {
	f.t.Helper()
	records := testdns.Records{}
	for _, key := range f.keys {
		record, err := key.Record()
		if err != nil {
			f.t.Fatal(err)
		}
		records[key.Selector+"._domainkey.example.com"] = []string{record}
	}
	header, start, err := message.ReadHeader(strings.NewReader(content))
	if err != nil {
		f.t.Fatal(err)
	}
	found, _, err := arc.Verify(f.t.Context(), header, strings.NewReader(content[start:]), records.LookupTXT, time.Now())
	if err != nil || len(found) != 2 {
		f.t.Fatalf("%d signatures, %v", len(found), err)
	}
	for _, d := range found {
		if d.Result != arc.Pass || d.Domain != "example.com" {
			f.t.Errorf("%s: %s (%s)", d.Domain, d.Result, d.Reason)
		}
	}
}

const hello = "From: Ada <ada@example.com>\r\nTo: bob@example.org\r\nSubject: hello\r\n\r\nhello\r\n"

func TestSend(t *testing.T) {
	f := newFixture(t, nil)
	stats.Take()
	c := f.login()
	c.send("ada@example.com", "Bcc: eve@example.net\r\n"+hello+"..a dot\r\n", "250 2.0.0", "Bob@example.org", "carol@example.org", "eve@example.net", "grace@example.com")

	list := f.deliveries(3)
	if list[0].Domain != "example.org" || len(list[0].Recipients) != 2 || list[0].Recipients[0].Address != "Bob@example.org" || !list[2].Local ||
		list[0].Sender != "ada@example.com" || list[0].Account != f.ada || list[0].Flags != 0 || list[0].Recipients[0].Notify != store.NotifyFailure {
		t.Errorf("got %+v", list)
	}
	content := f.content(list[0])
	if int64(len(content)) != list[0].Size {
		t.Errorf("%d bytes, and it says %d", len(content), list[0].Size)
	}
	f.checkSignatures(content)
	// The fields it must have are there, and not who else got it or where the sender is.
	want := regexp.MustCompile(`^(?s:DKIM-Signature: .*)Received: by mail\.example\.com \(Misiv\) with ESMTPSA;\r\n\t\w{3}, \d\d \w{3} \d{4} \d\d:\d\d:\d\d [+-]\d{4}\r\n` +
		`Date: \w{3}, [^\r]+\r\nMessage-ID: <[0-9a-z]{26}@mail\.example\.com>\r\n` + regexp.QuoteMeta(hello+".a dot\r\n") + "$")
	if !want.MatchString(content) || strings.Contains(content, "127.0.0.1") {
		t.Errorf("got %q", content)
	}

	// What is there stays, and nobody has to store it twice.
	full := "Date: Tue, 15 Dec 2026 10:00:00 +0100\r\nMessage-ID: <a@laptop.local>\r\n" + hello
	c.send("", full, "250", "bob@example.org")
	d := f.deliveries(1)[0]
	if content := f.content(d); strings.Count(content, "Date:") != 1 || strings.Count(content, "Message-ID:") != 1 || d.Sender != "" || int64(len(d.Header)+len(full)) != d.Size {
		t.Errorf("got %q", content)
	}
	got := counted()
	for name, want := range map[string]int64{"logins.submission/example.com": 1, "out.messages/example.com": 2, "out.recipients/example.com": 5, "out.refused": 0} {
		if got[name] != want {
			t.Errorf("%s: %d counted, expected %d", name, got[name], want)
		}
	}
	if got["out.bytes/example.com"] < int64(len(full)) {
		t.Errorf("%d bytes counted", got["out.bytes/example.com"])
	}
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

func TestParameters(t *testing.T) {
	f := newFixture(t, nil)
	c := f.login()
	c.do("MAIL FROM:<ada@example.com> SMTPUTF8 BODY=8BITMIME RET=HDRS ENVID=abc+2B1", "250")
	c.do("RCPT TO:<é@example.org> NOTIFY=SUCCESS,DELAY ORCPT=rfc822;b@example.org", "250")
	c.do("RCPT TO:<never@example.org> NOTIFY=NEVER", "250")
	c.do("DATA", "354")
	fmt.Fprintf(c.raw, "From: Ada <ada@example.com>\r\nSubject: é\r\n\r\né\r\n.\r\n")
	c.expect("250")
	d := f.deliveries(1)[0]
	if d.Flags != store.SMTPUTF8|store.EightBit|store.HeaderOnly || d.EnvelopeID != "abc+1" ||
		d.Recipients[0].Notify != store.NotifySuccess|store.NotifyDelay || d.Recipients[0].Original != "rfc822;b@example.org" || d.Recipients[1].Notify != 0 {
		t.Errorf("got %+v", d)
	}
	if !strings.Contains(d.Header, "with UTF8SMTPSA;") {
		t.Errorf("got %q", d.Header)
	}

	// A program that does not know SMTPUTF8 can still have bytes outside ASCII. Servers that do
	// not know it either take such a message, so it must not come back.
	c.send("ada@example.com", "From: Ada <ada@example.com>\r\nSubject: \xe9\r\n\r\nhello\r\n", "250", "bob@example.org")
	if d := f.deliveries(1)[0]; d.Flags != store.EightBit {
		t.Errorf("flags %b", d.Flags)
	}
}

func TestLogin(t *testing.T) {
	f := newFixture(t, nil)
	conn, err := net.Dial("tcp", f.starttls)
	if err != nil {
		t.Fatal(err)
	}
	c := newClient(t, conn)
	c.expect("220")
	if text := c.do("EHLO laptop.local", "250"); strings.Contains(text, "AUTH") || !strings.Contains(text, "STARTTLS") {
		t.Errorf("without encryption it offers %q", text)
	}
	c.do("AUTH PLAIN "+plain("", "ada@example.com", "secret ada"), "523 5.7.10")
	c.do("MAIL FROM:<ada@example.com>", "530 5.7.0 Encrypt")
	c.do("STARTTLS", "220")
	encrypted := tls.Client(conn, &tls.Config{InsecureSkipVerify: true})
	c = newClient(t, encrypted)
	if text := c.do("EHLO laptop.local", "250"); !strings.Contains(text, "AUTH PLAIN LOGIN") {
		t.Errorf("with encryption it offers %q", text)
	}
	c.do("MAIL FROM:<ada@example.com>", "530 5.7.0 Log in")
	c.do("AUTH PLAIN "+plain("grace@example.com", "ada@example.com", "secret ada"), "535 5.7.8 Logging in as")
	c.do("AUTH PLAIN "+plain("", "ada@example.com", "secret grace"), "535 5.7.8 Wrong")
	c.do("MAIL FROM:<ada@example.com>", "530")
	c.do("AUTH LOGIN", "334 "+encode("Username:"))
	c.do(encode("ada@example.com"), "334 "+encode("Password:"))
	c.do(encode("secret ada"), "235")
	c.send("ada@example.com", hello, "250", "bob@example.org")

	c = f.connect()
	c.do("AUTH LOGIN "+encode("ada@example.com"), "334 "+encode("Password:"))
	c.do(encode(""), "535")
	for range maxFailures - 1 {
		c.do("AUTH PLAIN "+plain("", "nobody@example.com", "secret"), "535")
	}
	if _, err := c.ReadLine(); err == nil {
		t.Error("the connection stays open after too many wrong passwords")
	}
}

func TestRefuse(t *testing.T) {
	f := newFixture(t, nil)
	stats.Take()
	c := f.login()
	for _, from := range []string{"grace@example.com", "ada@example.org", "nobody@example.com"} {
		c.do("MAIL FROM:<"+from+">", "550 5.7.1 The sender")
	}
	c.do("MAIL FROM:<ada+list@example.com>", "250")
	c.do("RCPT TO:<nobody@example.com>", "550 5.1.1")
	c.do("RCPT TO:<bob@localhost>", "553 5.1.3")
	c.do("RSET", "250")
	for name, test := range map[string]struct{ content, want string }{
		"as another":   {"From: grace@example.com\r\n\r\nhello\r\n", "550 5.7.1 The address in From"},
		"as a tag":     {"From: ada+list@example.com\r\n\r\nhello\r\n", "250"},
		"two authors":  {"From: ada@example.com, grace@example.com\r\n\r\nhello\r\n", "550 5.6.0"},
		"no author":    {"Subject: hello\r\n\r\nhello\r\n", "550 5.6.0"},
		"not a header": {"hello\r\n" + hello, "550 5.6.0"},
		"too large":    {hello + strings.Repeat("0123456789abcdef\r\n", 1<<16), "552 5.3.4"},
	} {
		t.Log(name)
		c.send("ada@example.com", test.content, test.want, "bob@example.org")
	}
	f.deliveries(1)
	got := counted()
	for name, want := range map[string]int64{
		"out.refused/example.com": 10, "out.refused.sender": 4, "out.refused.recipient": 2, "out.refused.malformed": 3, "out.refused.size": 1, "out.messages": 1,
	} {
		if got[name] != want {
			t.Errorf("%s: %d counted, expected %d", name, got[name], want)
		}
	}
}

// A stolen password does not send without end.
func TestLimit(t *testing.T) {
	f := newFixture(t, func(o *outbox.Options) { o.RecipientsPerHour = 3 })
	c := f.login()
	c.send("ada@example.com", hello, "250", "a@example.org", "b@example.org")
	c.send("ada@example.com", hello, "450 4.7.1", "a@example.org", "b@example.org")
	c.send("ada@example.com", hello, "250", "a@example.org")
	c.send("ada@example.com", hello, "450 4.7.1", "a@example.org")
}

// A program that sends for others, such as the websites of a hosting company, sends as every
// address of the domains of its account, with a limit of its own. What is not its own goes with a
// mark, so that the spam filter looks at it here, and with the signature of its domain when that is
// one of this server.
func TestSendsAs(t *testing.T) {
	f := newFixture(t, func(o *outbox.Options) { o.RecipientsPerHour = 1 })
	ctx := t.Context()
	shop := "From: Shop <shop@example.net>\r\nSubject: your order\r\n\r\nThanks\r\n"
	c := f.login()
	c.do("MAIL FROM:<shop@example.net>", "550 5.7.1 The sender")

	domains, limit := []string{"example.net"}, 3
	if err := f.store.UpdateAccount(ctx, f.ada, store.AccountUpdate{SendsAs: &domains, RecipientsPerHour: &limit}); err != nil {
		t.Fatal(err)
	}
	// Two is more than the server allows, and less than the account.
	c.send("shop@example.net", shop, "250", "a@example.org", "b@example.org")
	d := f.deliveries(1)[0]
	if d.Flags != store.Relayed || d.Sender != "shop@example.net" || strings.Contains(f.content(d), "DKIM-Signature") {
		t.Errorf("got %+v: %q", d, f.content(d))
	}
	c.send("shop@example.net", shop, "450 4.7.1", "a@example.org", "b@example.org")
	c.send("ada@example.com", "From: grace@example.com\r\n\r\nhello\r\n", "550 5.7.1 The address in From", "a@example.org")
	// Its own is no relay.
	c.send("ada@example.com", hello, "250", "a@example.org")
	if d := f.deliveries(1)[0]; d.Flags != 0 {
		t.Errorf("own address: %+v", d)
	}

	// Every domain, also of this server, without a limit.
	grace, err := f.store.FindAccount(ctx, address.Address{Local: "grace", Domain: "example.com"})
	if err != nil {
		t.Fatal(err)
	}
	all, none := []string{store.AnyDomain}, 0
	if err := f.store.UpdateAccount(ctx, grace, store.AccountUpdate{SendsAs: &all, RecipientsPerHour: &none}); err != nil {
		t.Fatal(err)
	}
	c = f.connect()
	c.do("AUTH PLAIN "+plain("", "grace@example.com", "secret grace"), "235 2.0.0")
	c.send("grace@example.com", hello, "250", "a@example.org", "b@example.org", "c@example.org")
	d = f.deliveries(1)[0]
	if d.Flags != store.Relayed || d.Account != grace {
		t.Errorf("got %+v", d)
	}
	f.checkSignatures(f.content(d))
	got, err := f.store.Account(ctx, address.Address{Local: "grace", Domain: "example.com"})
	if err != nil || !slices.Equal(got.SendsAs, all) || got.RecipientsPerHour == nil || *got.RecipientsPerHour != 0 {
		t.Errorf("got %+v, %v", got, err)
	}
	// Back to what the server says.
	back, nothing := store.DefaultLimit, []string{}
	if err := f.store.UpdateAccount(ctx, grace, store.AccountUpdate{SendsAs: &nothing, RecipientsPerHour: &back}); err != nil {
		t.Fatal(err)
	}
	if got, err := f.store.Account(ctx, address.Address{Local: "grace", Domain: "example.com"}); err != nil || got.SendsAs != nil || got.RecipientsPerHour != nil {
		t.Errorf("got %+v, %v", got, err)
	}
	for _, wrong := range [][]string{{"Example.net"}, {"localhost"}, {"*.example.net"}} {
		if err := f.store.UpdateAccount(ctx, f.ada, store.AccountUpdate{SendsAs: &wrong}); !errors.Is(err, store.ErrInvalid) {
			t.Errorf("%q: %v", wrong, err)
		}
	}
}

// A domain without keys of its own signs with the platform key (MISIV_DKIM_KEY), as the
// domains of a control panel that publishes one key for all of them.
func TestPlatformKey(t *testing.T) {
	f := newFixture(t, nil)
	ctx := t.Context()
	private, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	platform := arc.Key{Selector: "vcp1", Signer: private}
	f.store.SetPlatformKey(platform)
	if err := f.store.AddDomain(ctx, "example.net"); err != nil {
		t.Fatal(err)
	}
	domains := []string{"example.net"}
	if err := f.store.UpdateAccount(ctx, f.ada, store.AccountUpdate{SendsAs: &domains}); err != nil {
		t.Fatal(err)
	}
	c := f.login()
	c.send("shop@example.net", "From: shop@example.net\r\nSubject: your order\r\n\r\nThanks\r\n", "250", "bob@example.org")
	content := f.content(f.deliveries(1)[0])
	platform.Domain = "example.net"
	record, err := platform.Record()
	if err != nil {
		t.Fatal(err)
	}
	header, start, err := message.ReadHeader(strings.NewReader(content))
	if err != nil {
		t.Fatal(err)
	}
	records := testdns.Records{"vcp1._domainkey.example.net": {record}}
	found, _, err := arc.Verify(ctx, header, strings.NewReader(content[start:]), records.LookupTXT, time.Now())
	if err != nil || len(found) != 1 || found[0].Result != arc.Pass || found[0].Domain != "example.net" || found[0].Selector != "vcp1" {
		t.Errorf("%+v, %v: %q", found, err, content)
	}
	// Its own keys go first.
	c.send("ada@example.com", hello, "250", "bob@example.org")
	f.checkSignatures(f.content(f.deliveries(1)[0]))
}

// Without the queue a message is still safe, and its delivery is found in the database.
func TestQueueFails(t *testing.T) {
	f := newFixture(t, nil)
	f.queue.err = errors.New("connection refused")
	c := f.login()
	c.send("ada@example.com", hello, "250", "bob@example.org")
	f.deliveries(1)
}

// A large message goes to a file, with a private field that must not be in what goes out.
func TestLarge(t *testing.T) {
	f := newFixture(t, nil)
	c := f.login()
	body := strings.Repeat("a line of text\r\n", 40_000)
	c.send("ada@example.com", "Bcc: eve@example.net\r\n"+hello+body, "250", "bob@example.org")
	content := f.content(f.deliveries(1)[0])
	if !strings.HasSuffix(content, hello+body) {
		t.Errorf("%d bytes, and not what was sent: %.2000q", len(content), content)
	}
	// With the colon and the @: the letters Bcc alone are in one of about 500 signatures.
	if strings.Contains(content, "Bcc:") || strings.Contains(content, "eve@example.net") {
		t.Errorf("the private field goes out: %.2000q", content)
	}
	f.checkSignatures(content)
}

// Who is logged in and may not be any more, has to stop: a stolen password is often used over one
// connection that stays open.
func TestSuspendWhileConnected(t *testing.T) {
	f := newFixtureWith(t, nil, time.Millisecond)
	c := f.login()
	c.send("ada@example.com", "From: ada@example.com\r\n\r\nHello\r\n", "250", "bob@example.org")
	if err := f.store.UpdateAccount(t.Context(), f.ada, store.AccountUpdate{Suspended: new(true)}); err != nil {
		t.Fatal(err)
	}
	time.Sleep(2 * time.Millisecond)
	c.do("MAIL FROM:<ada@example.com>", "530 5.7.0")
	if line, err := c.ReadLine(); err == nil {
		t.Errorf("the connection goes on: %s", line)
	}
}

// An account that cannot send now cannot log in here.
func TestNoSending(t *testing.T) {
	f := newFixture(t, nil)
	yes := true
	if err := f.store.UpdateAccount(t.Context(), f.ada, store.AccountUpdate{NoSending: &yes}); err != nil {
		t.Fatal(err)
	}
	c := f.connect()
	c.do("AUTH PLAIN "+plain("", "ada@example.com", "secret ada"), "550 5.7.1 This account cannot send mail now")
	c.do("MAIL FROM:<ada@example.com>", "530")
}

func TestClientCounted(t *testing.T) {
	f := newFixture(t, nil)
	clients.Take()
	c := f.login()
	c.send("ada@example.com", "User-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:128.0) Gecko/20100101 Thunderbird/128.5.0\r\n"+hello, "250", "bob@example.org")
	c.send("ada@example.com", "X-Mailer: Other 1.0\r\n"+hello, "250", "bob@example.org")
	c.do("QUIT", "221")
	// A login that sends nothing is counted when the connection ends.
	c = f.login()
	c.do("QUIT", "221")
	// A connection of a test before this one can end late: count those without a program as one.
	var got []string
	for _, l := range clients.Take() {
		if l.Program == "" {
			l.Logins = 1
		}
		got = append(got, fmt.Sprintf("%s %s %s %s %s %d", l.Protocol, l.Program, l.Version, l.OS, l.Security, l.Logins))
	}
	slices.Sort(got)
	if want := []string{"submission    tls 1", "submission Thunderbird 128.5.0 Windows tls 1"}; !slices.Equal(got, want) {
		t.Errorf("counted %q, expected %q", got, want)
	}
}
