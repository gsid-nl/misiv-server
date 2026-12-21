// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

package imap

import (
	"bufio"
	"context"
	"crypto/tls"
	"database/sql"
	"fmt"
	"io"
	"log/slog"
	"net"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gsid-nl/misiv-server/internal/address"
	"github.com/gsid-nl/misiv-server/internal/auth"
	"github.com/gsid-nl/misiv-server/internal/blob"
	"github.com/gsid-nl/misiv-server/internal/certs"
	"github.com/gsid-nl/misiv-server/internal/changes"
	"github.com/gsid-nl/misiv-server/internal/clients"
	"github.com/gsid-nl/misiv-server/internal/password"
	"github.com/gsid-nl/misiv-server/internal/stats"
	"github.com/gsid-nl/misiv-server/internal/store"
	"github.com/gsid-nl/misiv-server/internal/testblobs"
	"github.com/gsid-nl/misiv-server/internal/testcert"
	"github.com/gsid-nl/misiv-server/internal/testdb"
)

type fixture struct {
	t       testing.TB
	ctx     context.Context
	db      *sql.DB
	store   *store.Store
	spooler *blob.Spooler
	server  *server
	ada     uint64
	inbox   uint64
	// tls is port 993, and starttls port 143.
	tls, starttls string
	stop          func()
}

func newFixture(t testing.TB, change func(*server)) *fixture {
	t.Helper()
	dir := t.TempDir()
	ctx, stop := context.WithCancel(context.Background())
	database := testdb.New(t)
	disk := testblobs.New(t, database, filepath.Join(dir, "blobs"))
	var err error
	f := &fixture{t: t, ctx: ctx, db: database}
	if f.spooler, err = blob.NewSpooler(filepath.Join(dir, "spool")); err != nil {
		t.Fatal(err)
	}
	hub := changes.NewHub()
	f.store = store.New(f.db, disk, hub)
	if err := f.store.AddDomain(ctx, "example.com"); err != nil {
		t.Fatal(err)
	}
	if f.ada, err = f.store.AddAccount(ctx, store.NewAccount{Address: address.Address{Local: "ada", Domain: "example.com"}, PasswordHash: password.Hash("secret")}); err != nil {
		t.Fatal(err)
	}
	if f.inbox, err = f.store.MailboxByRole(ctx, f.ada, store.RoleInbox); err != nil {
		t.Fatal(err)
	}
	log := slog.New(slog.NewTextHandler(t.Output(), &slog.HandlerOptions{Level: slog.LevelError}))
	cert, key := testcert.Write(t, dir, "mail.example.com")
	config, err := certs.Load(cert, key, log)
	if err != nil {
		t.Fatal(err)
	}
	var running sync.WaitGroup
	for _, immediate := range []bool{true, false} {
		s := &server{
			Options: Options{
				Hostname: "mail.example.com", MaxMessageBytes: 1 << 20, TLS: config, Auth: auth.New(f.store, log), Store: f.store, Hub: hub,
				Spooler: f.spooler, Log: log, MaxConnections: 100, MaxConnectionsPerIP: 100,
			},
			immediate: immediate, loginTimeout: loginTimeout, commandTimeout: commandTimeout, stopTimeout: stopTimeout, checkEvery: checkEvery, helpers: make(chan struct{}, 8),
		}
		if change != nil {
			change(s)
		}
		listener, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		if immediate {
			f.tls, f.server = listener.Addr().String(), s
		} else {
			f.starttls = listener.Addr().String()
		}
		running.Go(func() {
			if err := s.serve(ctx, listener); err != nil {
				t.Error(err)
			}
		})
	}
	f.stop = func() { stop(); running.Wait() }
	t.Cleanup(f.stop)
	return f
}

// deliver puts a message in the inbox, received at the first minutes of February 2026.
func (f *fixture) deliver(text string) store.Added {
	f.t.Helper()
	return f.deliverTo(f.inbox, text)
}

func (f *fixture) deliverTo(mailbox uint64, text string) store.Added {
	f.t.Helper()
	spool := f.spooler.New(1 << 20)
	defer spool.Close()
	io.WriteString(spool, strings.ReplaceAll(text, "\n", "\r\n"))
	added, err := f.store.AddMessage(f.ctx, f.ada, store.NewMessage{
		Content: spool, Mailboxes: []uint64{mailbox}, ReceivedAt: time.Date(2026, 2, 1, 10, 0, 0, 0, time.UTC),
	})
	if err != nil {
		f.t.Fatal(err)
	}
	return added
}

// client speaks IMAP by hand.
type client struct {
	t    testing.TB
	conn net.Conn
	r    *bufio.Reader
	tags int
}

func (f *fixture) dial() *client {
	f.t.Helper()
	conn, err := tls.Dial("tcp", f.tls, &tls.Config{InsecureSkipVerify: true})
	if err != nil {
		f.t.Fatal(err)
	}
	f.t.Cleanup(func() { conn.Close() })
	c := &client{t: f.t, conn: conn, r: bufio.NewReader(conn)}
	c.read("* OK ")
	return c
}

// logIn gives a connection of ada. enable is what it turns on.
func (f *fixture) logIn(enable ...string) *client {
	f.t.Helper()
	c := f.dial()
	c.ok("LOGIN ada@example.com secret")
	if len(enable) > 0 {
		c.ok("ENABLE " + strings.Join(enable, " "))
	}
	return c
}

func (c *client) send(text string) {
	c.t.Helper()
	if _, err := io.WriteString(c.conn, text); err != nil {
		c.t.Fatal(err)
	}
}

var literalEnd = regexp.MustCompile(`\{(\d+)\}\r\n$`)

// line reads a line, with the literals in it.
func (c *client) line() string {
	c.t.Helper()
	c.conn.SetReadDeadline(time.Now().Add(20 * time.Second))
	var b strings.Builder
	for {
		line, err := c.r.ReadString('\n')
		if err != nil {
			c.t.Fatalf("after %q: %v", b.String()+line, err)
		}
		b.WriteString(line)
		m := literalEnd.FindStringSubmatch(line)
		if m == nil {
			return strings.TrimSuffix(b.String(), "\r\n")
		}
		n, _ := strconv.Atoi(m[1])
		literal := make([]byte, n)
		if _, err := io.ReadFull(c.r, literal); err != nil {
			c.t.Fatal(err)
		}
		b.Write(literal)
	}
}

// read reads a line that starts with want.
func (c *client) read(want string) string {
	c.t.Helper()
	line := c.line()
	if !strings.HasPrefix(line, want) {
		c.t.Fatalf("got %q, not %q", line, want)
	}
	return line
}

// do sends a command, and gives the lines of the answer. The last one is without the tag.
func (c *client) do(command string) []string {
	c.t.Helper()
	c.tags++
	tag := fmt.Sprintf("A%d", c.tags)
	c.send(tag + " " + command + "\r\n")
	return c.answer(tag)
}

func (c *client) answer(tag string) []string {
	c.t.Helper()
	var lines []string
	for {
		line := c.line()
		if last, ok := strings.CutPrefix(line, tag+" "); ok {
			return append(lines, last)
		}
		lines = append(lines, line)
	}
}

// ok does a command that must work, and gives the answer without the last line.
func (c *client) ok(command string) []string {
	c.t.Helper()
	lines := c.do(command)
	last := len(lines) - 1
	if !strings.HasPrefix(lines[last], "OK") {
		c.t.Fatalf("%s: %q", command, lines)
	}
	return lines[:last]
}

// expect does a command and compares the whole answer, with CR LF as a line break. The last
// line only has to start as it should.
func (c *client) expect(command string, want ...string) {
	c.t.Helper()
	got := c.do(command)
	same := len(got) == len(want)
	for i := range want {
		if !same {
			break
		}
		got[i] = strings.ReplaceAll(got[i], "\r\n", "\n")
		same = got[i] == want[i] || i == len(want)-1 && strings.HasPrefix(got[i], want[i])
	}
	if !same {
		c.t.Errorf("%s:\n got %s\nwant %s", command, strings.Join(got, "\n     "), strings.Join(want, "\n     "))
	}
}

// lockedBuffer is a log that two servers write to at once.
type lockedBuffer struct {
	mu  sync.Mutex
	buf strings.Builder
}

func (b *lockedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *lockedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// Every login is in the log, with where it came from and the mail program, as Dovecot had it.
func TestLoginLogged(t *testing.T) {
	var logged lockedBuffer
	f := newFixture(t, func(s *server) { s.Log = slog.New(slog.NewTextHandler(&logged, nil)) })
	c := f.dial()
	c.expect(`ID ("name" "Thunderbird" "version" "140.1")`, `* ID ("name" "Misiv server" "vendor" "GSID" "support-url" "https://misiv.dev")`, "OK")
	c.expect("LOGIN ada@example.com secret", "OK [CAPABILITY")
	c = f.dial()
	c.expect("LOGIN ada@example.com secret", "OK [CAPABILITY")
	c.expect(`ID ("name" "K-9 Mail")`, `* ID ("name" "Misiv server" "vendor" "GSID" "support-url" "https://misiv.dev")`, "OK")
	c.expect("LOGOUT", "* BYE Until next time", "OK")
	// ID can come after CAPABILITY, but without it the program is counted at another command:
	// Late is not. Other tests count programs without a name at the same time, so those are
	// left out.
	c = f.dial()
	c.expect("LOGIN ada@example.com secret", "OK [CAPABILITY")
	c.ok("CAPABILITY")
	c.expect(`ID ("name" "After CAPABILITY")`, `* ID ("name" "Misiv server" "vendor" "GSID" "support-url" "https://misiv.dev")`, "OK")
	c = f.dial()
	c.expect("LOGIN ada@example.com secret", "OK [CAPABILITY")
	c.expect("NOOP", "OK")
	c.expect(`ID ("name" "Late")`, `* ID ("name" "Misiv server" "vendor" "GSID" "support-url" "https://misiv.dev")`, "OK")
	var counted []string
	for _, l := range clients.Take() {
		if l.Protocol == clients.IMAP && l.Program != "" {
			counted = append(counted, fmt.Sprintf("%s %s %s %d", l.Program, l.Version, l.Security, l.Logins))
		}
	}
	slices.Sort(counted)
	if want := []string{"After CAPABILITY  tls 1", "K-9 Mail  tls 1", "Thunderbird 140.1 tls 1"}; !slices.Equal(counted, want) {
		t.Errorf("counted %q, expected %q", counted, want)
	}
	for _, want := range []string{
		`msg="logged in" address=ada@example.com ip=127.0.0.1 tls=true name=Thunderbird version=140.1`,
		`msg="logged in" address=ada@example.com ip=127.0.0.1 tls=true` + "\n",
		`msg="a mail program" address=ada@example.com ip=127.0.0.1 name="K-9 Mail"`,
	} {
		if !strings.Contains(logged.String(), want) {
			t.Errorf("not in the log: %s\n%s", want, logged.String())
		}
	}
}

func TestLogin(t *testing.T) {
	f := newFixture(t, nil)
	stats.Take()
	conn, err := net.Dial("tcp", f.starttls)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	c := &client{t: t, conn: conn, r: bufio.NewReader(conn)}
	if greeting := c.read("* OK [CAPABILITY IMAP4rev1 IMAP4rev2 "); !strings.Contains(greeting, "STARTTLS LOGINDISABLED]") || strings.Contains(greeting, "AUTH=") {
		t.Errorf("without encryption: %s", greeting)
	}
	c.expect("LOGIN ada@example.com secret", "NO [PRIVACYREQUIRED]")
	c.expect("SELECT INBOX", "BAD Log in first")
	c.expect("STARTTLS", "OK")
	encrypted := tls.Client(conn, &tls.Config{InsecureSkipVerify: true})
	c.conn, c.r = encrypted, bufio.NewReader(encrypted)
	if list := c.ok("CAPABILITY"); !strings.Contains(list[0], "SASL-IR AUTH=PLAIN") || strings.Contains(list[0], "STARTTLS") {
		t.Errorf("with encryption: %s", list)
	}
	c.expect("STARTTLS", "BAD")
	c.expect("LOGIN ada@example.com wrong", "NO [AUTHENTICATIONFAILED]")
	c.expect(`LOGIN "ada@example.com" "secret"`, "OK [CAPABILITY IMAP4rev1")
	c.expect("LOGIN ada@example.com secret", "BAD You are logged in already")
	c.expect("CHECK", "BAD Open a mailbox first")
	c.expect("NONSENSE", "BAD Unknown command NONSENSE")
	c.expect("LOGOUT", "* BYE Until next time", "OK")

	// The other ways to send a password.
	for _, login := range []string{"AUTHENTICATE PLAIN AGFkYUBleGFtcGxlLmNvbQBzZWNyZXQ=", "LOGIN {15+}\r\nada@example.com {6+}\r\nsecret"} {
		c := f.dial()
		c.expect(login, "OK [CAPABILITY")
		c.expect("ID NIL", `* ID ("name" "Misiv server" "vendor" "GSID" "support-url" "https://misiv.dev")`, "OK")
		c.expect(`ID ("name" "Test" "version" NIL)`, `* ID ("name" "Misiv server" "vendor" "GSID" "support-url" "https://misiv.dev")`, "OK")
	}
	c = f.dial()
	c.send("a AUTHENTICATE PLAIN\r\n")
	c.read("+ ")
	c.send("*\r\n")
	c.read("a BAD")
	c.send("a AUTHENTICATE PLAIN\r\n")
	c.read("+ ")
	c.send("AGFkYUBleGFtcGxlLmNvbQBzZWNyZXQ=\r\n")
	c.read("a OK")

	// What comes in with STARTTLS is not from the encrypted connection.
	conn, err = net.Dial("tcp", f.starttls)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	c = &client{t: t, conn: conn, r: bufio.NewReader(conn)}
	c.read("* OK")
	c.send("a STARTTLS\r\nb NOOP\r\n")
	c.read("* BYE")

	// Guessing passwords ends.
	c = f.dial()
	for range maxFailures - 1 {
		c.expect("LOGIN ada@example.com wrong", "NO")
	}
	c.send("a LOGIN ada@example.com wrong\r\n")
	c.read("* BYE [AUTHENTICATIONFAILED]")
	got := map[string]int64{}
	for _, st := range stats.Take() {
		got[st.Name+"/"+st.Domain] = st.Count
	}
	if got["logins.imap/example.com"] != 4 || got["imap.connections/"] != 6 || got["logins.failed/example.com"] != 2 {
		t.Errorf("counted %v", got)
	}
}

func TestMailboxes(t *testing.T) {
	f := newFixture(t, nil)
	c := f.logIn()
	c.expect(`LIST "" "*"`,
		`* LIST (\HasNoChildren) "/" "INBOX"`,
		`* LIST (\HasNoChildren \Archive) "/" "Archive"`,
		`* LIST (\HasNoChildren \Drafts) "/" "Drafts"`,
		`* LIST (\HasNoChildren \Junk) "/" "Junk"`,
		`* LIST (\HasNoChildren \Sent) "/" "Sent"`,
		`* LIST (\HasNoChildren \Trash) "/" "Trash"`,
		"OK")
	c.expect(`LIST "" ""`, `* LIST (\Noselect) "/" ""`, "OK")
	c.expect("NAMESPACE", `* NAMESPACE (("" "/")) NIL NIL`, "OK")
	c.expect("CREATE Work/2026/Q1", "OK [MAILBOXID (f")
	c.expect("CREATE work/2026", "OK [MAILBOXID (f")
	c.expect("CREATE Work/2026/", "NO [ALREADYEXISTS]")
	c.expect("CREATE inbox", "NO [ALREADYEXISTS]")
	c.expect("CREATE a//b", "NO [CANNOT]")
	c.expect("CREATE &AOk-t&AOk-", "OK")
	c.expect(`LIST "" %`,
		`* LIST (\HasNoChildren) "/" "INBOX"`,
		`* LIST (\HasNoChildren \Archive) "/" "Archive"`,
		`* LIST (\HasNoChildren \Drafts) "/" "Drafts"`,
		`* LIST (\HasNoChildren \Junk) "/" "Junk"`,
		`* LIST (\HasNoChildren \Sent) "/" "Sent"`,
		`* LIST (\HasNoChildren \Trash) "/" "Trash"`,
		`* LIST (\HasChildren) "/" "Work"`,
		`* LIST (\HasChildren) "/" "work"`,
		`* LIST (\HasNoChildren) "/" "&AOk-t&AOk-"`,
		"OK")
	c.expect(`LIST Work/ %/%`, `* LIST (\HasNoChildren) "/" "Work/2026/Q1"`, "OK")
	c.expect(`LIST (SPECIAL-USE) "" (S* T*) RETURN (SUBSCRIBED)`,
		`* LIST (\HasNoChildren \Subscribed \Sent) "/" "Sent"`, `* LIST (\HasNoChildren \Subscribed \Trash) "/" "Trash"`, "OK")

	// Subscriptions, with the mailboxes above a subscribed one.
	c.expect("UNSUBSCRIBE Work", "OK")
	c.expect("UNSUBSCRIBE Work/2026", "OK")
	c.expect(`LSUB "" Work*`, `* LSUB (\HasNoChildren) "/" "Work/2026/Q1"`, "OK")
	c.expect(`LSUB "" Wor%`, `* LSUB (\HasChildren \Noselect) "/" "Work"`, "OK")
	c.expect(`LIST (SUBSCRIBED RECURSIVEMATCH) "" Wor%`, `* LIST (\HasChildren) "/" "Work" ("CHILDINFO" ("SUBSCRIBED"))`, "OK")
	c.expect(`LIST (RECURSIVEMATCH) "" %`, "BAD")
	c.expect("SUBSCRIBE Work", "OK")
	c.expect("SUBSCRIBE Nowhere", "NO [NONEXISTENT]")
	c.expect("UNSUBSCRIBE Nowhere", "OK")

	// Names change with what is in the mailbox.
	c.expect("RENAME Work Werk/Oud", "OK")
	c.expect(`LIST "" Werk*`, `* LIST (\HasChildren) "/" "Werk"`, `* LIST (\HasChildren) "/" "Werk/Oud"`, `* LIST (\HasChildren) "/" "Werk/Oud/2026"`,
		`* LIST (\HasNoChildren) "/" "Werk/Oud/2026/Q1"`, "OK")
	c.expect("RENAME Werk Werk/Oud/2026/x", "NO [CANNOT]")
	c.expect("RENAME Werk Sent", "NO [ALREADYEXISTS]")
	c.expect("DELETE Werk", "NO [HASCHILDREN]")
	c.expect("DELETE Werk/Oud/2026/Q1", "OK")
	c.expect("DELETE Werk/Oud/2026/Q1", "NO [NONEXISTENT]")
	c.expect("DELETE INBOX", "NO [CANNOT]")
	c.expect(`CREATE Bin (USE (\Trash))`, "NO [USEATTR]")
	c.expect("DELETE Trash", "OK")
	c.expect(`CREATE Bin (USE (\Trash))`, "OK")
	c.expect(`CREATE All (USE (\All))`, "NO [USEATTR]")
	c.expect(`LIST "" Bin`, `* LIST (\HasNoChildren \Trash) "/" "Bin"`, "OK")

	f.deliver("Subject: One\n\nText\n")
	f.deliver("Subject: Two\n\nText\n")
	if _, err := f.store.ChangeMailboxFlags(f.ctx, f.ada, f.inbox, store.AllUIDs[:1], store.MailboxFlags{}); err != nil {
		t.Fatal(err)
	}
	c.expect("STATUS inbox (MESSAGES RECENT UNSEEN UIDNEXT SIZE DELETED)", `* STATUS "INBOX" (MESSAGES 2 RECENT 0 UNSEEN 2 UIDNEXT 3 SIZE 44 DELETED 0)`, "OK")
	c.expect("STATUS Nowhere (MESSAGES)", "NO [NONEXISTENT]")
	c.expect("STATUS INBOX ()", "BAD")
	c.expect(`LIST "" IN* RETURN (STATUS (MESSAGES))`, `* LIST (\HasNoChildren) "/" "INBOX"`, `* STATUS "INBOX" (MESSAGES 2)`, "OK")
	// INBOX stays when it is renamed, and is empty.
	c.expect("RENAME INBOX Werk/Inbox", "OK")
	c.expect("STATUS INBOX (MESSAGES)", `* STATUS "INBOX" (MESSAGES 0)`, "OK")
	c.expect("STATUS Werk/Inbox (MESSAGES)", `* STATUS "Werk/Inbox" (MESSAGES 2)`, "OK")

	c.expect("GETQUOTAROOT INBOX", `* QUOTAROOT "INBOX" ""`, `* QUOTA "" ()`, "OK")
	c.expect("GETQUOTA other", "NO [NONEXISTENT]")

	// With UTF-8 a name is what it is.
	c = f.logIn("IMAP4rev2")
	c.expect(`LIST "" "été"`, `* LIST (\HasNoChildren) "/" "été"`, "OK")
	c.expect(`CREATE "Ça va"`, "OK")
	c = f.logIn()
	c.expect(`LIST "" "&AMc-a*"`, `* LIST (\HasNoChildren) "/" "&AMc-a va"`, "OK")
}

func (c *client) open(mailbox string) []string { c.t.Helper(); return c.ok("SELECT " + mailbox) }

func TestSelect(t *testing.T) {
	f := newFixture(t, nil)
	for i := range 3 {
		f.deliver(fmt.Sprintf("Subject: Message %d\n\nText\n", i+1))
	}
	m, err := f.store.OpenMailbox(f.ctx, f.ada, f.inbox)
	if err != nil {
		t.Fatal(err)
	}
	lines := func(flags string, more ...string) []string {
		return append([]string{
			`* FLAGS (\Answered \Flagged \Deleted \Seen \Draft $Forwarded $MDNSent $Junk $NotJunk)`,
			"* OK [PERMANENTFLAGS (" + flags + ")] Flags that stay", "* 3 EXISTS", "* 0 RECENT",
			fmt.Sprintf("* OK [UIDVALIDITY %d] UIDs are valid", m.UIDValidity), "* OK [UIDNEXT 4] The next UID",
			fmt.Sprintf("* OK [HIGHESTMODSEQ %d] The last change", m.HighestModSeq), fmt.Sprintf("* OK [MAILBOXID (f%d)] The same as in JMAP", f.inbox),
		}, more...)
	}
	all := `\Answered \Flagged \Deleted \Seen \Draft $Forwarded $MDNSent $Junk $NotJunk \*`
	c := f.logIn()
	c.expect("SELECT INBOX", lines(all, "OK [READ-WRITE]")...)
	c.expect("EXAMINE inbox", append([]string{"* OK [CLOSED] The other mailbox is closed"}, lines("", "OK [READ-ONLY]")...)...)
	c.expect(`STORE 1 +FLAGS (\Seen)`, "NO The mailbox is open to read only")
	c.expect("EXPUNGE", "NO The mailbox is open to read only")
	c.expect("SELECT Nowhere", "* OK [CLOSED] The other mailbox is closed", "NO [NONEXISTENT]")
	c.expect("FETCH 1 FLAGS", "BAD Open a mailbox first")

	// What others do shows with the next command. EXPUNGE only with one that can have it.
	c.open("INBOX")
	other := f.logIn()
	other.open("INBOX")
	other.expect(`STORE 1,3 +FLAGS (\Deleted)`, `* 1 FETCH (FLAGS (\Deleted))`, `* 3 FETCH (FLAGS (\Deleted))`, "OK")
	other.expect(`STORE 2 FLAGS.SILENT (\Seen $forwarded)`, "OK")
	c.expect("NOOP", `* 1 FETCH (UID 1 FLAGS (\Deleted))`, `* 2 FETCH (UID 2 FLAGS (\Seen $Forwarded))`, `* 3 FETCH (UID 3 FLAGS (\Deleted))`, "OK")
	f.deliver("Subject: Message 4\n\nText\n")
	other.expect("EXPUNGE", "* 3 EXPUNGE", "* 1 EXPUNGE", "* 2 EXISTS", "OK")
	c.expect("FETCH 2 UID", "* 2 FETCH (UID 2)", "* 4 EXISTS", "OK")
	c.expect("FETCH 1:3 UID", "* 2 FETCH (UID 2)", "OK [EXPUNGEISSUED]")
	c.expect("SEARCH ALL", "* SEARCH 1 2 3 4", "OK")
	c.expect("UID FETCH 1:* FLAGS", `* 2 FETCH (UID 2 FLAGS (\Seen $Forwarded))`, "* 4 FETCH (UID 4 FLAGS ())", "* 3 EXPUNGE", "* 1 EXPUNGE", "OK")
	c.expect("SEARCH ALL", "* SEARCH 1 2", "OK")
	c.expect("FETCH 3 UID", "BAD There are fewer messages than that")
	c.expect("CLOSE", "OK")

	// The mailbox goes away.
	c.ok("CREATE Short")
	c.open("Short")
	other.ok("DELETE Short")
	c.send("a NOOP\r\n")
	c.read("* BYE The mailbox that is open was removed")
}

// A client that comes back hears only what changed.
func TestResync(t *testing.T) {
	f := newFixture(t, nil)
	for range 5 {
		f.deliver("Subject: Message\n\nText\n")
	}
	highest := regexp.MustCompile(`HIGHESTMODSEQ (\d+)`)
	validity := regexp.MustCompile(`UIDVALIDITY (\d+)`)
	c := f.logIn("QRESYNC")
	opened := strings.Join(c.open("INBOX"), "\n")
	modseq, valid := highest.FindStringSubmatch(opened)[1], validity.FindStringSubmatch(opened)[1]
	c.expect("CLOSE", "OK")

	other := f.logIn()
	other.open("INBOX")
	other.ok(`STORE 2,4 +FLAGS.SILENT (\Deleted)`)
	other.ok("EXPUNGE")
	other.ok(`STORE 1 +FLAGS.SILENT (\Flagged)`)
	f.deliver("Subject: Message\n\nText\n")

	last := func(lines []string) string { return strings.Join(lines[8:], "\n") }
	got := last(c.ok(fmt.Sprintf("SELECT INBOX (QRESYNC (%s %s))", valid, modseq)))
	now, err := f.store.OpenMailbox(f.ctx, f.ada, f.inbox)
	if err != nil {
		t.Fatal(err)
	}
	want := fmt.Sprintf("* VANISHED (EARLIER) 2,4\n* 1 FETCH (UID 1 FLAGS (\\Flagged) MODSEQ (%d))\n* 4 FETCH (UID 6 FLAGS () MODSEQ (%d))", now.HighestModSeq-1, now.HighestModSeq)
	if got != want {
		t.Errorf("got %s\nwant %s", got, want)
	}
	// Only what it says it knew.
	got = last(c.ok(fmt.Sprintf("SELECT INBOX (QRESYNC (%s %s 2:3 (1 2)))", valid, modseq))[1:])
	if got != "* VANISHED (EARLIER) 2" {
		t.Errorf("got %s", got)
	}
	if got := last(c.ok(fmt.Sprintf("SELECT INBOX (QRESYNC (1 %s))", modseq))[1:]); got != "" {
		t.Errorf("with another UIDVALIDITY: %s", got)
	}
	c.expect("UID FETCH 1:* (FLAGS) (CHANGEDSINCE "+modseq+" VANISHED)", "* VANISHED (EARLIER) 2,4",
		fmt.Sprintf(`* 1 FETCH (UID 1 FLAGS (\Flagged) MODSEQ (%d))`, now.HighestModSeq-1), fmt.Sprintf("* 4 FETCH (UID 6 FLAGS () MODSEQ (%d))", now.HighestModSeq), "OK")
	other.ok(`UID STORE 3,5 +FLAGS.SILENT (\Deleted)`)
	other.ok("UID EXPUNGE 4:5")
	c.expect("NOOP", "* VANISHED 5", fmt.Sprintf(`* 2 FETCH (UID 3 FLAGS (\Deleted) MODSEQ (%d))`, now.HighestModSeq+1), "OK")
	c.expect("EXPUNGE", "* VANISHED 3", fmt.Sprintf("OK [HIGHESTMODSEQ %d]", now.HighestModSeq+3))
	c.expect(fmt.Sprintf(`STORE 1:2 (UNCHANGEDSINCE %d) +FLAGS (\Seen)`, now.HighestModSeq-1),
		fmt.Sprintf(`* 1 FETCH (UID 1 FLAGS (\Flagged \Seen) MODSEQ (%d))`, now.HighestModSeq+4), "OK [MODIFIED 2]")
	c.expect(`UID STORE 1 -FLAGS.SILENT (\Seen)`, fmt.Sprintf("* 1 FETCH (UID 1 MODSEQ (%d))", now.HighestModSeq+5), "OK")
	c.expect("NOOP", "OK")

	c = f.logIn()
	c.expect(fmt.Sprintf("SELECT INBOX (QRESYNC (%s %s))", valid, modseq), "BAD")
	c.open("INBOX")
	c.expect("UID FETCH 1:* (FLAGS) (CHANGEDSINCE 1 VANISHED)", "BAD")
}

func TestCopyAndMove(t *testing.T) {
	f := newFixture(t, nil)
	for range 4 {
		f.deliver("Subject: Message\n\nText\n")
	}
	mailboxes, err := f.store.Mailboxes(f.ctx, f.ada)
	if err != nil {
		t.Fatal(err)
	}
	valid := map[string]uint32{}
	for _, m := range mailboxes {
		valid[m.Name] = m.UIDValidity
	}
	c := f.logIn()
	c.open("INBOX")
	c.ok(`STORE 2 +FLAGS.SILENT (\Deleted)`)
	c.expect("COPY 1:2 Archive", fmt.Sprintf("OK [COPYUID %d 1:2 1:2]", valid["Archive"]))
	c.expect("UID COPY 4 Archive", fmt.Sprintf("OK [COPYUID %d 4 3]", valid["Archive"]))
	c.expect("UID COPY 99 Archive", "OK There was nothing there")
	c.expect("COPY 1 Nowhere", "NO [TRYCREATE]")
	c.expect("MOVE 1,3 Archive", fmt.Sprintf("* OK [COPYUID %d 1,3 4:5] Moved", valid["Archive"]), "* 3 EXPUNGE", "* 1 EXPUNGE", "OK")
	c.expect("FETCH 1:* (UID FLAGS)", `* 1 FETCH (UID 2 FLAGS (\Deleted))`, "* 2 FETCH (UID 4 FLAGS ())", "OK")
	c.expect("STATUS Archive (MESSAGES DELETED)", `* STATUS "Archive" (MESSAGES 5 DELETED 0)`, "OK")
	// CLOSE expunges without saying so.
	c.expect("CLOSE", "OK")
	c.expect("STATUS INBOX (MESSAGES)", `* STATUS "INBOX" (MESSAGES 1)`, "OK")
}

func TestAppend(t *testing.T) {
	f := newFixture(t, nil)
	c := f.logIn()
	text := "Subject: A draft\n\nLine\r\nAnother\n"
	c.send(fmt.Sprintf("a APPEND Drafts (\\Draft \\Seen) \" 5-Mar-2026 08:09:10 +0100\" {%d}\r\n", len(text)))
	c.read("+ Go ahead")
	c.send(text + "\r\n")
	c.read("a OK [APPENDUID ")
	c.open("Drafts")
	c.expect("FETCH 1 (INTERNALDATE FLAGS BODY[])",
		"* 1 FETCH (INTERNALDATE \" 5-Mar-2026 07:09:10 +0000\" FLAGS (\\Seen \\Draft) BODY[] {35}\nSubject: A draft\n\nLine\nAnother\n)", "OK")
	// Into the mailbox that is open, without waiting, and with \Deleted.
	c.expect("APPEND Drafts (\\Deleted $Label1) {4+}\r\nA: b", "* 2 EXISTS", `* FLAGS (\Answered \Flagged \Deleted \Seen \Draft $Forwarded $MDNSent $Junk $NotJunk $label1)`, "OK [APPENDUID")
	c.expect("FETCH 2 FLAGS", `* 2 FETCH (FLAGS (\Deleted $label1))`, "OK")
	c.expect("APPEND Drafts UTF8 (~{4+}\r\nA: b)", "* 3 EXISTS", "OK [APPENDUID")
	c.expect("APPEND Nowhere {4+}\r\nA: b", "NO [TRYCREATE]")
	c.expect("APPEND Drafts ~{8+}\r\nA: b\n\r\nc", "NO [UNKNOWN-CTE]")
}

func TestAppendLimits(t *testing.T) {
	f := newFixture(t, nil)
	c := f.logIn()
	c.expect("APPEND Drafts {2000000}", "NO [TOOBIG]")
	c.expect("APPEND Drafts {0}", "NO The message is empty")
	// It comes in all the same, and the connection goes on.
	c.expect("APPEND Drafts {1500000+}\r\n"+strings.Repeat("x", 1500000), "NO [TOOBIG]")
	// This one becomes too large with the right line ends.
	c.expect("APPEND Drafts {1000000+}\r\n"+strings.Repeat("\n", 1000000), "NO [TOOBIG]")
	if _, err := f.store.AddAccount(f.ctx, store.NewAccount{
		Address: address.Address{Local: "grace", Domain: "example.com"}, PasswordHash: password.Hash("secret"), Quota: 1000,
	}); err != nil {
		t.Fatal(err)
	}
	c = f.dial()
	c.ok("LOGIN grace@example.com secret")
	c.expect("APPEND Drafts {1001}", "NO [OVERQUOTA]")
	c.expect("APPEND Drafts {1000+}\r\n"+strings.Repeat("x", 1000), "OK")
	c.expect("GETQUOTA \"\"", `* QUOTA "" (STORAGE 1 1)`, "OK")
	c.expect("NOOP", "OK")
}

func TestAppendSeveral(t *testing.T) {
	f := newFixture(t, nil)
	c := f.logIn()
	other := f.logIn()
	other.open("Drafts")
	first := "Subject: First\r\nMessage-ID: <1@x>\r\n\r\n"
	c.send(fmt.Sprintf("a APPEND Drafts (\\Seen) {%d}\r\n", len(first)))
	c.read("+ Go ahead")
	second := "Subject: Re: First\r\nReferences: <1@x>\r\n\r\n"
	c.send(first + fmt.Sprintf(" (\\Deleted) \" 5-Mar-2026 08:09:10 +0100\" {%d}\r\n", len(second)))
	c.read("+ Go ahead")
	c.send(second + " UTF8 (~{6+}\r\nA: b\r\n)\r\n")
	line := c.read("a OK [APPENDUID ")
	if !strings.Contains(line, " 1:3] ") {
		t.Errorf("got %q", line)
	}
	other.ok("NOOP")
	other.expect("SEARCH ALL", "* SEARCH 1 2 3", "OK")
	other.expect(`UID FETCH 2 (FLAGS INTERNALDATE)`, `* 2 FETCH (UID 2 FLAGS (\Deleted) INTERNALDATE " 5-Mar-2026 07:09:10 +0000")`, "OK")
	other.expect("THREAD REFS UTF-8 1:2", "* THREAD (1 2)", "OK")

	// All of them or none, whatever is wrong and wherever.
	for _, test := range [][2]string{
		{"{4+}\r\nA: b {0+}\r\n", "NO The message is empty"},
		{"{4+}\r\nA: b {1500000+}\r\n" + strings.Repeat("x", 1500000) + " {4+}\r\nA: b", "NO [TOOBIG]"},
		{"{1000000+}\r\n" + strings.Repeat("\n", 1000000) + " {4+}\r\nA: b", "NO [TOOBIG]"},
		{"{4+}\r\nA: b nonsense", "BAD"},
		{"{4+}\r\nA: b (\\Seen)", "BAD"},
		{"{4+}\r\nA: b ", "BAD"},
		{"{4+}\r\nA: b ~{7+}\r\nA: b\n\r\n {4+}\r\nA: b", "NO [UNKNOWN-CTE]"},
	} {
		c.expect("APPEND Archive "+test[0], test[1])
	}
	c.expect("APPEND Nowhere {4+}\r\nA: b {4+}\r\nA: b", "NO [TRYCREATE]")
	c.open("Archive")
	c.expect("SEARCH ALL", "* SEARCH", "OK")

	// More than stays in memory, with a large one, and the same one twice.
	var b strings.Builder
	for i := range 40 {
		text := fmt.Sprintf("Subject: Message %d\r\n\r\n%s\r\n", i%30, strings.Repeat("x", 200_000+i%30/29*400_000))
		fmt.Fprintf(&b, " {%d+}\r\n%s", len(text), text)
	}
	c.expect("APPEND Archive"+b.String(), "* 40 EXISTS", "OK [APPENDUID")
	c.expect("SEARCH SUBJECT \"Message 9\"", "* SEARCH 10 40", "OK")
	if got := c.ok("FETCH 30 (RFC822.SIZE BODY.PEEK[TEXT]<399999.5>)"); !strings.Contains(got[0], "{5}") || !strings.Contains(got[0], "xxxxx") {
		t.Errorf("got %.200q", got)
	}

	// The quota is for all of them together.
	if _, err := f.store.AddAccount(f.ctx, store.NewAccount{
		Address: address.Address{Local: "grace", Domain: "example.com"}, PasswordHash: password.Hash("secret"), Quota: 1000,
	}); err != nil {
		t.Fatal(err)
	}
	c = f.dial()
	c.ok("LOGIN grace@example.com secret")
	c.expect("APPEND Drafts {600+}\r\n"+strings.Repeat("x", 600)+" {600}", "NO [OVERQUOTA]")
	c.expect("GETQUOTA \"\"", `* QUOTA "" (STORAGE 0 1)`, "OK")
}

const letter = `From: =?utf-8?q?Ren=C3=A9?= <rene@example.org>
To: "Ada L." <ada@example.com>, grace@example.com
Subject: =?utf-8?q?Caf=C3=A9?= plans
Date: Mon, 2 Mar 2026 23:30:00 -0500
Message-ID: <one@example.org>
In-Reply-To: <zero@example.com>
MIME-Version: 1.0
Content-Type: multipart/mixed; boundary=outer
X-Long: a
 b

--outer
Content-Type: multipart/alternative; boundary=inner

--inner
Content-Type: text/plain; charset=utf-8
Content-Transfer-Encoding: quoted-printable

See you at the caf=C3=A9 tomor=
row.
--inner
Content-Type: text/html; charset=utf-8

<p>See <b>you</b></p>
--inner--
--outer
Content-Type: application/pdf; name*=utf-8''men%C3%BC.pdf
Content-Disposition: attachment; filename*=utf-8''men%C3%BC.pdf
Content-Transfer-Encoding: base64
Content-ID: <pdf1>

JVBERi0x
LjQ=
--outer
Content-Type: message/rfc822

From: grace@example.com
Subject: Inner

Inner text
--outer--
`

func TestFetch(t *testing.T) {
	f := newFixture(t, nil)
	added := f.deliver(letter)
	f.deliver("Subject: Plain\n\nText\nof two lines\n")
	c := f.logIn()
	c.open("INBOX")
	size := len(strings.ReplaceAll(letter, "\n", "\r\n"))
	c.expect("FETCH 1 (UID RFC822.SIZE EMAILID THREADID)", fmt.Sprintf("* 1 FETCH (UID 1 RFC822.SIZE %d EMAILID (m%d) THREADID (t%d))", size, added.ID, added.Thread), "OK")
	envelope := `("Mon, 02 Mar 2026 23:30:00 -0500" "=?utf-8?q?Caf=C3=A9_plans?=" (("=?utf-8?q?Ren=C3=A9?=" NIL "rene" "example.org")) ` +
		`(("=?utf-8?q?Ren=C3=A9?=" NIL "rene" "example.org")) (("=?utf-8?q?Ren=C3=A9?=" NIL "rene" "example.org")) ` +
		`(("Ada L." NIL "ada" "example.com")(NIL NIL "grace" "example.com")) NIL NIL "<zero@example.com>" "<one@example.org>")`
	c.expect("FETCH 1 ENVELOPE", "* 1 FETCH (ENVELOPE "+envelope+")", "OK")
	inner := `("message" "rfc822" NIL NIL NIL "7bit" 53 (NIL "Inner" ((NIL NIL "grace" "example.com")) ((NIL NIL "grace" "example.com")) ((NIL NIL "grace" "example.com")) NIL NIL NIL NIL NIL) `
	c.expect("FETCH 1 BODY", `* 1 FETCH (BODY ((("text" "plain" ("charset" "utf-8") NIL NIL "quoted-printable" 37 1)("text" "html" ("charset" "utf-8") NIL NIL "7bit" 21 0) "alternative")`+
		`("application" "pdf" ("name*" "utf-8''men%C3%BC.pdf") "<pdf1>" NIL "base64" 14)`+inner+`("text" "plain" NIL NIL NIL "7bit" 10 0) 3) "mixed"))`, "OK")
	c.expect("FETCH 1 BODYSTRUCTURE", `* 1 FETCH (BODYSTRUCTURE ((("text" "plain" ("charset" "utf-8") NIL NIL "quoted-printable" 37 1 NIL NIL NIL NIL)`+
		`("text" "html" ("charset" "utf-8") NIL NIL "7bit" 21 0 NIL NIL NIL NIL) "alternative" ("boundary" "inner") NIL NIL NIL)`+
		`("application" "pdf" ("name*" "utf-8''men%C3%BC.pdf") "<pdf1>" NIL "base64" 14 NIL ("attachment" ("filename*" "utf-8''men%C3%BC.pdf")) NIL NIL)`+
		inner+`("text" "plain" NIL NIL NIL "7bit" 10 0 NIL NIL NIL NIL) 3 NIL NIL NIL NIL) "mixed" ("boundary" "outer") NIL NIL NIL))`, "OK")

	// Pieces, which do not say that the message was seen.
	literal := func(s string) string { return fmt.Sprintf("{%d}\n%s", len(strings.ReplaceAll(s, "\n", "\r\n")), s) }
	for section, want := range map[string]string{
		"HEADER":                         letter[:strings.Index(letter, "--outer\nContent-Type: multipart/alt")],
		"TEXT":                           letter[strings.Index(letter, "--outer\nContent-Type: multipart/alt"):],
		"HEADER.FIELDS (subject X-Long)": "Subject: =?utf-8?q?Caf=C3=A9?= plans\nX-Long: a\n b\n\n",
		"HEADER.FIELDS.NOT (From To Subject Date Message-ID In-Reply-To X-Long MIME-Version)": "Content-Type: multipart/mixed; boundary=outer\n\n",
		"1.1":                       "See you at the caf=C3=A9 tomor=\nrow.",
		"1.1.MIME":                  "Content-Type: text/plain; charset=utf-8\nContent-Transfer-Encoding: quoted-printable\n\n",
		"1.2":                       "<p>See <b>you</b></p>",
		"2":                         "JVBERi0x\nLjQ=",
		"3":                         "From: grace@example.com\nSubject: Inner\n\nInner text",
		"3.HEADER":                  "From: grace@example.com\nSubject: Inner\n\n",
		"3.TEXT":                    "Inner text",
		"3.1":                       "Inner text",
		"3.1.MIME":                  "From: grace@example.com\nSubject: Inner\n\n",
		"3.HEADER.FIELDS (SUBJECT)": "Subject: Inner\n\n",
		"":                          letter,
	} {
		c.expect("FETCH 1 BODY.PEEK["+section+"]", "* 1 FETCH (BODY["+section+"] "+literal(want)+")", "OK")
	}
	for _, section := range []string{"4", "1.3", "2.1", "1.1.1", "2.HEADER", "3.2"} {
		c.expect("FETCH 1 BODY.PEEK["+section+"]", "* 1 FETCH (BODY["+section+"] NIL)", "OK")
	}
	for _, wrong := range []string{"BODY[0]", "BODY[MIME]", "BODY[1.]", "BODY[1.FOO]", "BODY[HEADER.FIELDS ()]", "BODY[]<1>", "BODY[]<1.0>", "BINARY[TEXT]", "FOO", "()", "BODY.PEEK"} {
		c.expect("FETCH 1 "+wrong, "BAD")
	}
	c.expect("FETCH 1 (BODY.PEEK[3.1]<6.100> BODY.PEEK[3.1]<0.5> BODY.PEEK[3.1]<99.5>)",
		"* 1 FETCH (BODY[3.1]<6> {4}\ntext BODY[3.1]<0> {5}\nInner BODY[3.1]<99> {0}\n)", "OK")
	c.expect("FETCH 1 (BINARY.SIZE[2] BINARY.SIZE[1.1])", "* 1 FETCH (BINARY.SIZE[2] 8 BINARY.SIZE[1.1] 30)", "OK")
	c.expect("FETCH 1 BINARY.PEEK[1.1]", "* 1 FETCH (BINARY[1.1] ~{30}\nSee you at the café tomorrow.)", "OK")
	c.expect("FETCH 1 BINARY.PEEK[2]<5.100>", "* 1 FETCH (BINARY[2]<5> ~{3}\n1.4)", "OK")
	c.expect("FETCH 1 (PREVIEW)", "* 1 FETCH (PREVIEW {30}\nSee you at the café tomorrow.)", "OK")
	c.expect("FETCH 2 PREVIEW (LAZY)", `* 2 FETCH (PREVIEW "Text of two lines")`, "OK")
	c.expect("FETCH 1:2 FLAGS", "* 1 FETCH (FLAGS ())", "* 2 FETCH (FLAGS ())", "OK")

	// And those that do.
	c.expect("FETCH 1:2 BODY[HEADER.FIELDS (X-None)]", "* 1 FETCH (BODY[HEADER.FIELDS (X-None)] {2}\n\n FLAGS (\\Seen))",
		"* 2 FETCH (BODY[HEADER.FIELDS (X-None)] {2}\n\n FLAGS (\\Seen))", "OK")
	c.expect("FETCH 2 (FLAGS RFC822.TEXT)", "* 2 FETCH (FLAGS (\\Seen) RFC822.TEXT {20}\nText\nof two lines\n)", "OK")
	c.expect("STORE 2 FLAGS.SILENT ()", "OK")
	c.expect("FETCH 2 RFC822.HEADER", "* 2 FETCH (RFC822.HEADER {18}\nSubject: Plain\n\n)", "OK")
	c.expect("FETCH 2 FAST", `* 2 FETCH (FLAGS () INTERNALDATE " 1-Feb-2026 10:00:00 +0000" RFC822.SIZE 38)`, "OK")
	c.expect("EXAMINE INBOX", append([]string{"* OK [CLOSED] The other mailbox is closed"}, append(c.ok("EXAMINE INBOX")[1:], "OK")...)...)
	c.expect("FETCH 2 BODY[TEXT]<0.4>", "* 2 FETCH (BODY[TEXT]<0> {4}\nText)", "OK")
	c.expect("FETCH 2 FLAGS", "* 2 FETCH (FLAGS ())", "OK")

	c = f.logIn("UTF8=ACCEPT")
	c.open("INBOX")
	if got := c.ok("FETCH 1 (ENVELOPE BODYSTRUCTURE)"); !strings.Contains(got[0], `"Café plans" (("René" NIL`) || !strings.Contains(got[0], `("filename" "menü.pdf")`) {
		t.Errorf("with UTF-8: %q", got)
	}

	// A large message goes in pieces.
	large := "Subject: Large\n\n" + strings.Repeat(strings.Repeat("x", 70)+"\n", 5000)
	f.deliver(large)
	c.expect("NOOP", "* 3 EXISTS", "OK")
	want := strings.ReplaceAll(large, "\n", "\r\n")
	if got := c.ok("FETCH 3 (BODY.PEEK[] UID)"); got[len(got)-1] != fmt.Sprintf("* 3 FETCH (BODY[] {%d}\r\n%s UID 3)", len(want), want) {
		t.Errorf("a large message: %.200q", got)
	}
}

func TestOddMessages(t *testing.T) {
	f := newFixture(t, nil)
	f.deliver("From: <ada (work)@ (her) example.com>\nTo: Friends: grace@example.com, Joe <joe@example.com>;, Nobody:;\nCc: undisclosed-recipients:;\nBcc:\n\nzero \x00 and \x00\n")
	f.deliver("To: ada@example.com\n\nText\n")
	c := f.logIn()
	c.open("INBOX")
	ada := `((NIL NIL "ada" "example.com"))`
	c.expect("FETCH 1 ENVELOPE", `* 1 FETCH (ENVELOPE (NIL NIL `+ada+" "+ada+" "+ada+
		` ((NIL NIL "Friends" NIL)(NIL NIL "grace" "example.com")("Joe" NIL "joe" "example.com")(NIL NIL NIL NIL)(NIL NIL "Nobody" NIL)(NIL NIL NIL NIL))`+
		` ((NIL NIL "undisclosed-recipients" NIL)(NIL NIL NIL NIL)) NIL NIL NIL))`, "OK")
	for search, want := range map[string]string{
		"FROM ada@example.com": " 1", "TO friends": " 1", "TO nobody": " 1", "TO joe@": " 1", "CC undisclosed": " 1", "HEADER To friends": " 1",
		`HEADER Cc ""`: " 1", `HEADER Bcc ""`: " 1", `HEADER To ""`: " 1 2",
	} {
		c.expect("SEARCH "+search, "* SEARCH"+want, "OK")
	}
	// A text has no byte that is 0, and a piece that is binary can have it.
	c.expect("FETCH 1 BODY.PEEK[TEXT]", "* 1 FETCH (BODY[TEXT] {14}\nzero \x80 and \x80\n)", "OK")
	c.expect("FETCH 1 BINARY.PEEK[1]", "* 1 FETCH (BINARY[1] ~{14}\nzero \x00 and \x00\n)", "OK")

	// The client hears of a keyword before a message has it, once.
	known := "* FLAGS (" + knownFlags + " "
	c.expect("STORE 1 +FLAGS ($junk Blue)", known+"blue)", "* 1 FETCH (FLAGS ($Junk blue))", "OK")
	c.expect("FETCH 1 FLAGS", "* 1 FETCH (FLAGS ($Junk blue))", "OK")
	c.expect("STORE 2 +FLAGS.SILENT (red)", "OK")
	c.expect("FETCH 1:2 UID", "* 1 FETCH (UID 1)", "* 2 FETCH (UID 2)", "OK")
	c.expect("FETCH 1:2 FLAGS", known+"blue red)", "* 1 FETCH (FLAGS ($Junk blue))", "* 2 FETCH (FLAGS (red))", "OK")
	other := f.logIn()
	other.open("INBOX")
	other.expect("FETCH 2 BODY[TEXT]", known+"red)", "* 2 FETCH (BODY[TEXT] {6}\nText\n FLAGS (\\Seen red))", "OK")
	c.expect("NOOP", "* 2 FETCH (UID 2 FLAGS (\\Seen red))", "OK")

	// Asking for a MODSEQ once is asking for it always.
	m, err := f.store.OpenMailbox(f.ctx, f.ada, f.inbox)
	if err != nil {
		t.Fatal(err)
	}
	c.expect("FETCH 2 MODSEQ", fmt.Sprintf("* OK [HIGHESTMODSEQ %d] The last change", m.HighestModSeq), fmt.Sprintf("* 2 FETCH (MODSEQ (%d))", m.HighestModSeq), "OK")
	c.expect("STORE 2 -FLAGS.SILENT (red)", fmt.Sprintf("* 2 FETCH (MODSEQ (%d))", m.HighestModSeq+1), "OK")

	// What is no name is no mistake in the command.
	c.expect("STATUS &x (MESSAGES)", "NO [CANNOT]")
	c.expect(`LIST "" &x*`, "OK")
}

func TestSearch(t *testing.T) {
	f := newFixture(t, nil)
	f.deliver(letter)
	f.deliver("From: grace@example.com\nSubject: Reading 100% of_it\nX-Mark: blue\nX-Code: " + strings.Repeat("0aF", 30) + " green\nReceived: by green\n\nSome\n words here\n")
	f.deliver("Subject: third\nDate: Sun, 1 Feb 2026 00:10:00 +0200\n\n=?utf-8?q?Caf=C3=A9?=\n")
	third := f.deliver("Subject: fourth\nContent-Type: text/html\n\n<style>hidden</style><p>Caf&eacute; <b>bl</b>eu</p>\n")
	c := f.logIn()
	c.open("INBOX")
	c.ok(`STORE 2 +FLAGS.SILENT (\Seen $Label1)`)
	c.ok(`STORE 3 +FLAGS.SILENT (\Deleted \Flagged)`)
	for search, want := range map[string]string{
		"ALL":                                 " 1 2 3 4",
		"2:3":                                 " 2 3",
		"*":                                   " 4",
		"3:99":                                " 3 4",
		"UID 2,4":                             " 2 4",
		"NOT 2:3":                             " 1 4",
		"OR 1 3 UID 1:2":                      " 1",
		"UNSEEN":                              " 1 3 4",
		"SEEN":                                " 2",
		"NEW":                                 "",
		"OLD":                                 " 1 2 3 4",
		"DELETED":                             " 3",
		"UNDELETED UNSEEN":                    " 1 4",
		"NOT DELETED":                         " 1 2 4",
		"FLAGGED":                             " 3",
		"KEYWORD $label1":                     " 2",
		"UNKEYWORD $Label1":                   " 1 3 4",
		"KEYWORD $Label":                      "",
		"SUBJECT cafe":                        " 1",
		`SUBJECT "CAFÉ PLANS"`:                " 1",
		"SUBJECT third":                       " 3",
		`SUBJECT "100%"`:                      " 2",
		`SUBJECT "g%o"`:                       "",
		"SUBJECT of_":                         " 2",
		`SUBJECT ""`:                          " 1 2 3 4",
		"FROM rene":                           " 1",
		"FROM grace":                          " 2",
		"TO grace":                            " 1",
		"CC grace":                            "",
		"HEADER Message-ID <one@example.org>": " 1",
		"HEADER message-id one@":              " 1",
		"HEADER X-Mark BLUE":                  " 2",
		`HEADER X-Mark ""`:                    " 2",
		`HEADER Date ""`:                      " 1 3",
		"HEADER X-None x":                     "",
		"BODY tomorrow":                       " 1",
		`BODY "some words"`:                   " 2",
		"BODY subject":                        "",
		"BODY inner":                          " 1",
		"BODY menu.pdf":                       " 1",
		"BODY hidden":                         "",
		`BODY "café bleu"`:                    " 4",
		"TEXT subject:":                       " 1 2 3 4",
		"TEXT blue":                           " 2",
		"TEXT x-code":                         " 2",
		"TEXT green":                          "", // in codes, and in what servers write for each other
		"HEADER X-Code green":                 " 2",
		"HEADER Received green":               " 2",
		"TEXT grace@":                         " 1 2",
		"OR TEXT blue SUBJECT fourth":         " 2 4",
		"NOT BODY tomorrow UNDELETED":         " 2 4",
		"(OR (SEEN) (DELETED FLAGGED)) 1:3":   " 2 3",
		"SENTON 2-Mar-2026":                   " 1",
		"SENTON 3-Mar-2026":                   "",
		"SENTSINCE 1-Feb-2026":                " 1 3",
		"SENTBEFORE 1-Feb-2026":               "",
		"SENTBEFORE 2-Feb-2026":               " 3",
		"NOT SENTBEFORE 2-Feb-2026":           " 1 2 4",
		"ON 1-Feb-2026":                       " 1 2 3 4",
		"SINCE 2-Feb-2026":                    "",
		`BEFORE "2-Feb-2026" UID 1`:           " 1",
		"LARGER 500":                          " 1",
		"SMALLER 85":                          " 3",
		"OLDER 60":                            " 1 2 3 4",
		"YOUNGER 60":                          "",
		"CHARSET utf-8 SUBJECT {6+}\r\nCafé ": " 1",
		fmt.Sprintf("EMAILID m%d", third.ID):  " 4",
		"EMAILID x":                           "",
		fmt.Sprintf("THREADID t%d", third.Thread): " 4",
	} {
		c.expect("SEARCH "+search, "* SEARCH"+want, "OK")
	}
	c.expect("SEARCH CHARSET latin1 ALL", "NO [BADCHARSET")
	for _, wrong := range []string{"", "FOO", "NOT", "OR 1", "(1", "SINCE yesterday", "BODY", "RETURN (FOO) ALL", strings.Repeat("NOT ", 60) + "1"} {
		c.expect("SEARCH "+wrong, "BAD")
	}
	c.expect("SEARCH RETURN () 2:3", `* ESEARCH (TAG "A`+fmt.Sprint(c.tags+1)+`") ALL 2:3`, "OK")
	c.expect("UID SEARCH RETURN (MIN MAX COUNT) UNSEEN", `* ESEARCH (TAG "A`+fmt.Sprint(c.tags+1)+`") UID MIN 1 MAX 4 COUNT 3`, "OK")
	c.expect("SEARCH RETURN (MIN COUNT ALL) KEYWORD none", `* ESEARCH (TAG "A`+fmt.Sprint(c.tags+1)+`") COUNT 0`, "OK")
	c.expect("SEARCH RETURN (SAVE) UNSEEN", "OK")
	c.expect("FETCH $ UID", "* 1 FETCH (UID 1)", "* 3 FETCH (UID 3)", "* 4 FETCH (UID 4)", "OK")
	c.expect("SEARCH NOT $", "* SEARCH 2", "OK")
	c.expect("SEARCH RETURN (SAVE MIN) UNSEEN", `* ESEARCH (TAG "A`+fmt.Sprint(c.tags+1)+`") MIN 1`, "OK")
	c.expect("UID SEARCH UID $", "* SEARCH 1", "OK")
	m, err := f.store.OpenMailbox(f.ctx, f.ada, f.inbox)
	if err != nil {
		t.Fatal(err)
	}
	c.expect(fmt.Sprintf("SEARCH MODSEQ %d", m.HighestModSeq), fmt.Sprintf("* OK [HIGHESTMODSEQ %d] The last change", m.HighestModSeq), fmt.Sprintf("* SEARCH 3 (MODSEQ %d)", m.HighestModSeq), "OK")
	c.expect(fmt.Sprintf(`SEARCH MODSEQ "/flags/\\draft" all %d`, m.HighestModSeq-1), fmt.Sprintf("* SEARCH 2 3 (MODSEQ %d)", m.HighestModSeq), "OK")
	c.expect(fmt.Sprintf("SEARCH RETURN (MIN) MODSEQ %d", m.HighestModSeq-1), fmt.Sprintf(`* ESEARCH (TAG "A%d") MIN 2 MODSEQ %d`, c.tags+1, m.HighestModSeq-1), "OK")

	c.open("Archive")
	c.expect("SEARCH ALL", "* SEARCH", "OK")
	c.expect("SEARCH 1:* UID 1:*", "* SEARCH", "OK")
	c = f.logIn("IMAP4rev2")
	c.open("INBOX")
	c.expect("SEARCH 1:2", `* ESEARCH (TAG "A`+fmt.Sprint(c.tags+1)+`") ALL 1:2`, "OK")
}

func TestIdle(t *testing.T) {
	f := newFixture(t, func(s *server) { s.checkEvery = 100 * time.Millisecond })
	f.deliver("Subject: One\n\n")
	c, other := f.logIn(), f.logIn()
	c.open("INBOX")
	other.open("INBOX")
	c.send("a IDLE\r\n")
	c.read("+ ")
	f.deliver("Subject: Two\n\n")
	c.read("* 2 EXISTS")
	other.ok(`STORE 1 +FLAGS.SILENT (\Deleted)`)
	c.read(`* 1 FETCH (UID 1 FLAGS (\Deleted))`)
	other.ok("EXPUNGE")
	c.read("* 1 EXPUNGE")
	c.send("DONE\r\n")
	c.read("a OK")
	// Without a mailbox, and with the DONE right behind it.
	c.ok("CLOSE")
	c.send("b IDLE\r\nDONE\r\nc NOOP\r\n")
	c.read("+ ")
	c.read("b OK")
	c.read("c OK")
	c.send("d IDLE\r\n")
	c.read("+ ")
	c.send("NOOP\r\n")
	c.read("d BAD IDLE ends with DONE")

	// Somebody who may not log in any more does not go on.
	c.open("INBOX")
	c.send("e IDLE\r\n")
	c.read("+ ")
	if _, err := f.db.Exec("UPDATE accounts SET password_hash = ? WHERE id = ?", password.Hash("another"), f.ada); err != nil {
		t.Fatal(err)
	}
	c.read("* BYE [UNAVAILABLE] The password or the account was changed")
	// A server that stops says so.
	c = f.dial()
	c.ok("LOGIN ada@example.com another")
	c.send("f IDLE\r\n")
	c.read("+ ")
	f.stop()
	c.read("* BYE [UNAVAILABLE] The server is stopping")
}

func TestLimits(t *testing.T) {
	f := newFixture(t, func(s *server) { s.loginTimeout = 200 * time.Millisecond })
	c := f.dial()
	c.read("* BYE [UNAVAILABLE] Nothing came in for too long")
	c = f.dial()
	c.send("a LOGIN ada@example.com " + strings.Repeat("x", 80<<10))
	c.read("* BYE The command is too long")
	c = f.logIn()
	for range maxErrors - 1 {
		c.expect("FOO", "BAD")
	}
	c.send("a FOO\r\n")
	c.read("a BAD")
	c.read("* BYE Too many commands are wrong")
	c = f.logIn()
	c.expect("CREATE {70000+}\r\n"+strings.Repeat("x", 70000), "NO [TOOBIG]")
}

// An account that cannot get at its mail now is not let in.
func TestNoReading(t *testing.T) {
	f := newFixture(t, nil)
	yes := true
	if err := f.store.UpdateAccount(f.ctx, f.ada, store.AccountUpdate{NoReading: &yes}); err != nil {
		t.Fatal(err)
	}
	c := f.dial()
	c.expect("LOGIN ada@example.com secret", "NO [CONTACTADMIN] This account cannot read its mail now")
}
