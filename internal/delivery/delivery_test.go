// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

package delivery

import (
	"context"
	"database/sql"
	"fmt"
	"io"
	"log/slog"
	"net"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gsid-nl/misiv-server/internal/address"
	"github.com/gsid-nl/misiv-server/internal/blob"
	"github.com/gsid-nl/misiv-server/internal/changes"
	"github.com/gsid-nl/misiv-server/internal/mx"
	"github.com/gsid-nl/misiv-server/internal/outbox"
	"github.com/gsid-nl/misiv-server/internal/queue"
	"github.com/gsid-nl/misiv-server/internal/queueworker"
	"github.com/gsid-nl/misiv-server/internal/smtpout"
	"github.com/gsid-nl/misiv-server/internal/smtpserver"
	"github.com/gsid-nl/misiv-server/internal/stats"
	"github.com/gsid-nl/misiv-server/internal/store"
	"github.com/gsid-nl/misiv-server/internal/testblobs"
	"github.com/gsid-nl/misiv-server/internal/testdb"
)

// memory is a queue without LessorMQ.
type memory struct {
	mu   sync.Mutex
	due  map[place]time.Time
	out  map[place]bool
	wake chan struct{}
}

// place is where a delivery is: it can be in the queue twice.
type place struct {
	delivery uint64
	early    bool
}

func of(job queue.Job) place { return place{job.Delivery, job.Early} }

func newMemory() *memory {
	return &memory{due: map[place]time.Time{}, out: map[place]bool{}, wake: make(chan struct{}, 1)}
}

func (m *memory) signal() {
	select {
	case m.wake <- struct{}{}:
	default:
	}
}

func (m *memory) Add(_ context.Context, due []store.Due) error { return m.add(due, false) }

func (m *memory) AddEarly(_ context.Context, due []store.Due) error { return m.add(due, true) }

func (m *memory) add(due []store.Due, early bool) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, d := range due {
		p := place{d.Delivery, early}
		if _, there := m.due[p]; !there && !m.out[p] {
			m.due[p] = d.At
		}
	}
	m.signal()
	return nil
}

func (m *memory) Take(_ context.Context, limit int) ([]queue.Job, error) {
	for range 2 {
		m.mu.Lock()
		var jobs []queue.Job
		for p, at := range m.due {
			if len(jobs) < limit && !time.Now().Before(at) {
				delete(m.due, p)
				m.out[p] = true
				jobs = append(jobs, queue.Job{Delivery: p.delivery, Early: p.early})
			}
		}
		m.mu.Unlock()
		if len(jobs) > 0 {
			return jobs, nil
		}
		select {
		case <-m.wake:
		case <-time.After(20 * time.Millisecond):
		}
	}
	return nil, nil
}

// taken is for what can only be done with a job that came out of the queue.
func (m *memory) taken(job queue.Job) {
	if !m.out[of(job)] {
		panic(fmt.Sprintf("delivery %d did not come from the queue", job.Delivery))
	}
}

func (m *memory) Done(_ context.Context, jobs []queue.Job) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, job := range jobs {
		m.taken(job)
		delete(m.out, of(job))
	}
	return nil
}

func (m *memory) Again(_ context.Context, job queue.Job, after time.Duration) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.taken(job)
	delete(m.out, of(job))
	m.due[of(job)] = time.Now().Add(after)
	return nil
}

func (m *memory) Keep(context.Context, []queue.Job) error { return nil }

func (m *memory) size() (waiting, out int) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.due), len(m.out)
}

// remote is the mail server of every other domain. The part before the @ says what it does:
// unknown and later are refused.
type remote struct {
	address string
	// connections is how many there were, open how many there are and most how many there
	// were at one time.
	connections, open, most atomic.Int32
	// each is how many messages a connection takes before the server closes it; 0 is any.
	each int
	// hold keeps every message waiting for its answer.
	hold chan struct{}
	// refuse is the reason why there is no connection.
	refuse *mx.Error

	mu       sync.Mutex
	messages []received
}

type received struct {
	from    string
	to      []string
	content string
}

type session struct {
	r    *remote
	conn *smtpserver.Conn
	received
	count int
}

func (s *session) Reset() { s.received = received{} }

func (s *session) Mail(from string, _ smtpserver.MailOptions) error {
	s.from = from
	return nil
}

func (s *session) Rcpt(to string, _ smtpserver.RcptOptions) error {
	switch local, _, _ := strings.Cut(to, "@"); local {
	case "unknown":
		return smtpserver.Reply(550, 5, 1, 1, "No such user here")
	case "later":
		return smtpserver.Reply(450, 4, 7, 1, "Try again later")
	}
	s.to = append(s.to, to)
	return nil
}

func (s *session) Data(content *smtpserver.Content) (string, error) {
	var b strings.Builder
	if err := content.CopyTo(&b); err != nil {
		return "", err
	}
	if s.r.hold != nil {
		<-s.r.hold
	}
	s.content = b.String()
	s.r.mu.Lock()
	s.r.messages = append(s.r.messages, s.received)
	s.r.mu.Unlock()
	if s.count++; s.count == s.r.each {
		s.conn.HangUp()
	}
	return "1", nil
}

// counted is a connection that tells when it closes.
type counted struct {
	net.Conn
	closed func()
}

func (c counted) Close() error {
	c.closed()
	return c.Conn.Close()
}

type counting struct {
	net.Listener
	r *remote
}

func (l counting) Accept() (net.Conn, error) {
	conn, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	l.r.connections.Add(1)
	for open := l.r.open.Add(1); ; {
		if most := l.r.most.Load(); open <= most || l.r.most.CompareAndSwap(most, open) {
			break
		}
	}
	return counted{conn, sync.OnceFunc(func() { l.r.open.Add(-1) })}, nil
}

func newRemote(t *testing.T) *remote {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	r := &remote{address: listener.Addr().String()}
	ctx, stop := context.WithCancel(context.Background())
	t.Cleanup(stop)
	go smtpserver.Serve(ctx, counting{listener, r}, smtpserver.Options{
		Hostname: "mx.example.org", MaxMessageBytes: 1 << 30, MaxRecipients: 1000, Log: slog.New(slog.DiscardHandler),
		MaxConnections: 1000, MaxConnectionsPerIP: 1000,
	}, func(c *smtpserver.Conn) smtpserver.Session { return &session{r: r, conn: c} })
	return r
}

func (r *remote) Connect(ctx context.Context, domain string) (*mx.Connection, error) {
	if r.refuse != nil {
		r.connections.Add(1)
		return nil, r.refuse
	}
	return r.ConnectAnyway(ctx, domain)
}

func (r *remote) ConnectAnyway(ctx context.Context, domain string) (*mx.Connection, error) {
	conn, err := net.Dial("tcp", r.address)
	if err != nil {
		return nil, err
	}
	client, err := smtpout.New(ctx, conn, "mx.example.com")
	if err != nil {
		return nil, err
	}
	return &mx.Connection{Client: client, Host: "mx." + domain}, nil
}

func (r *remote) received() []received {
	r.mu.Lock()
	defer r.mu.Unlock()
	return slices.Clone(r.messages)
}

type fixture struct {
	*store.Store
	t       *testing.T
	db      *sql.DB
	queue   *memory
	remote  *remote
	spooler *blob.Spooler
	ada     uint64
	options Options
	stop    func()
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	stats.Take()
	// Most tests do not wait for the results of others.
	wait := recordWait
	recordWait = 5 * time.Millisecond
	t.Cleanup(func() { recordWait = wait })
	dir := t.TempDir()
	database := testdb.New(t)
	disk := testblobs.New(t, database, filepath.Join(dir, "blobs"))
	var err error
	f := &fixture{t: t, db: database, queue: newMemory(), remote: newRemote(t)}
	f.Store = store.New(f.db, disk, changes.NewHub())
	if f.spooler, err = blob.NewSpooler(filepath.Join(dir, "spool")); err != nil {
		t.Fatal(err)
	}
	if err := f.AddDomain(t.Context(), "example.com"); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"ada", "grace"} {
		id, err := f.AddAccount(t.Context(), store.NewAccount{Address: address.Address{Local: name, Domain: "example.com"}})
		if err != nil {
			t.Fatal(err)
		}
		if name == "ada" {
			f.ada = id
		}
	}
	f.options = Options{
		Hostname: "mx.example.com", Store: f.Store, Queue: f.queue, Connector: f.remote, Spooler: f.spooler, Log: slog.New(slog.DiscardHandler),
		AtOnce: 100, PerDestination: 2,
	}
	f.options.Outbox = outbox.New(outbox.Options{Hostname: "mx.example.com", Store: f.Store, Queue: f.queue, Spooler: f.spooler, Log: f.options.Log})
	t.Cleanup(f.options.Outbox.Close)
	through, err := queueworker.NewThrough(filepath.Join(dir, "queue"), f.Store, f.options.Outbox, f.options.Log)
	if err != nil {
		t.Fatal(err)
	}
	// It can still be making its next log file when the test ends.
	t.Cleanup(func() { through.Dir.Close() })
	return f
}

func (f *fixture) start() {
	ctx, cancel := context.WithCancel(f.t.Context())
	done := make(chan error)
	go func() { done <- Run(ctx, f.options) }()
	f.stop = sync.OnceFunc(func() {
		cancel()
		select {
		case err := <-done:
			if err != nil {
				f.t.Error(err)
			}
		case <-time.After(20 * time.Second):
			f.t.Error("it does not stop")
		}
	})
	f.t.Cleanup(f.stop)
}

const body = "Subject: hello\r\nMessage-ID: <1@example.com>\r\n\r\nHi\r\n"

func (f *fixture) send(to ...string) {
	f.t.Helper()
	due := f.store(store.NotifyFailure, to...)
	f.queue.Add(f.t.Context(), due)
}

func (f *fixture) content(text string) *blob.Spool {
	content := f.spooler.New(1 << 30)
	f.t.Cleanup(func() { content.Close() })
	io.WriteString(content, text)
	return content
}

func (f *fixture) store(notify store.Notify, to ...string) []store.Due {
	f.t.Helper()
	o := store.NewOutgoing{Account: f.ada, Content: f.content(body), Header: "DKIM-Signature: x\r\n", Sender: "ada@example.com"}
	for _, text := range to {
		a, err := address.ParseRemote(text)
		if err != nil {
			f.t.Fatal(err)
		}
		o.Recipients = append(o.Recipients, store.NewRecipient{Address: a, Notify: notify})
	}
	_, due, err := f.AddOutgoing(f.t.Context(), o)
	if err != nil {
		f.t.Fatal(err)
	}
	return due
}

func (f *fixture) eventually(what string, is func() bool) {
	f.t.Helper()
	for end := time.Now().Add(10 * time.Second); !is(); time.Sleep(5 * time.Millisecond) {
		if time.Now().After(end) {
			f.t.Fatal("not in 10 seconds: " + what)
		}
	}
}

// states gives the recipients with the state and the answer they have, in order.
func (f *fixture) states() []string {
	f.t.Helper()
	rows, err := f.db.Query("SELECT CONCAT(address, ' ', state, ' ', reply) FROM recipients ORDER BY id")
	if err != nil {
		f.t.Fatal(err)
	}
	defer rows.Close()
	var list []string
	for rows.Next() {
		var s string
		if err := rows.Scan(&s); err != nil {
			f.t.Fatal(err)
		}
		list = append(list, s)
	}
	return list
}

func (f *fixture) finished() bool {
	var left int
	if err := f.db.QueryRow("SELECT COUNT(*) FROM deliveries WHERE next_attempt_at IS NOT NULL").Scan(&left); err != nil {
		f.t.Fatal(err)
	}
	_, out := f.queue.size()
	return left == 0 && out == 0
}

// inbox gives the messages in the inbox of an address.
func (f *fixture) inbox(addr string) []string {
	f.t.Helper()
	a, _ := address.Parse(addr)
	account, err := f.FindAccount(f.t.Context(), a)
	if err != nil {
		f.t.Fatal(err)
	}
	mailbox, err := f.MailboxByRole(f.t.Context(), account, store.RoleInbox)
	if err != nil {
		f.t.Fatal(err)
	}
	messages, err := f.MailboxMessages(f.t.Context(), account, mailbox, store.AllUIDs, false, store.WithMessage, 100)
	if err != nil {
		f.t.Fatal(err)
	}
	var list []string
	for _, m := range messages {
		file, err := f.OpenMessage(f.t.Context(), account, m.ID)
		if err != nil {
			f.t.Fatal(err)
		}
		b, _ := io.ReadAll(file)
		file.Close()
		list = append(list, string(b))
	}
	return list
}

func TestDeliver(t *testing.T) {
	f := newFixture(t)
	f.start()
	f.send("bob@example.org", "unknown@example.org", "grace+x@example.com", "nobody@example.com")
	f.eventually("everything is done", f.finished)

	want := []string{"bob@example.org 1 250 2.0.0 ", "unknown@example.org 2 550 5.1.1 No such user here", "grace+x@example.com 1 250 2.0.0 Delivered", "nobody@example.com 2 550 5.1.1 This address does not exist"}
	got := f.states()
	for i, w := range want {
		if i >= len(got) || !strings.HasPrefix(got[i], w) {
			t.Errorf("got %q, expected %q", got, want)
			break
		}
	}
	const whole = "DKIM-Signature: x\r\n" + body
	if list := f.remote.received(); len(list) != 1 || list[0].content != whole || list[0].from != "ada@example.com" || !slices.Equal(list[0].to, []string{"bob@example.org"}) {
		t.Errorf("the other server got %q", list)
	}
	if list := f.inbox("grace@example.com"); len(list) != 1 || list[0] != "Return-Path: <ada@example.com>\r\n"+whole {
		t.Errorf("grace got %q", list)
	}
	reports := f.inbox("ada@example.com")
	if len(reports) != 2 {
		t.Fatalf("ada got %d reports", len(reports))
	}
	for _, report := range reports {
		if !strings.HasPrefix(report, "Return-Path: <>\r\nFrom: Mail server <mailer-daemon@mx.example.com>\r\nTo: <ada@example.com>\r\nSubject: Your message was not delivered\r\n") {
			t.Errorf("got %s", report)
		}
	}
	if all := strings.Join(reports, ""); !strings.Contains(all, "Diagnostic-Code: smtp; 550 5.1.1 No such user here\r\n") || !strings.Contains(all, "Final-Recipient: rfc822; nobody@example.com\r\nAction: failed\r\nStatus: 5.1.1\r\n") ||
		strings.Contains(all, "rfc822; bob") || strings.Count(all, "Content-Type: message/rfc822\r\nContent-Transfer-Encoding: 8bit\r\n\r\n"+whole) != 2 || !strings.Contains(all, "In-Reply-To: <1@example.com>") {
		t.Errorf("got %s", all)
	}
	numbers := statsCounted()
	if numbers["delivery.encrypted"]+numbers["delivery.plain"] != 1 {
		t.Errorf("encrypted or not: %v", numbers)
	}
	expect(t, numbers, map[string]int64{
		"delivery.remote/example.com": 1, "delivery.bounced/example.com": 2, "delivery.local/example.com": 3, "delivery.reports/example.com": 2,
		"delivery.deferred": 0, "delivery.expired": 0,
	})
}

// statsCounted gives what was counted since the last time, as name/domain.
func statsCounted() map[string]int64 {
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

func expect(t *testing.T, got, want map[string]int64) {
	t.Helper()
	for k, n := range want {
		if got[k] != n {
			t.Errorf("%s: %d counted, expected %d", k, got[k], n)
		}
	}
}

func (f *fixture) exec(query string, args ...any) {
	f.t.Helper()
	if _, err := f.db.Exec(query, args...); err != nil {
		f.t.Fatal(err)
	}
}

// hurry makes everything due now.
func (f *fixture) hurry() {
	f.exec("UPDATE deliveries SET next_attempt_at = ? WHERE next_attempt_at IS NOT NULL", time.Now().UTC().Add(-time.Second))
	f.queue.mu.Lock()
	defer f.queue.mu.Unlock()
	for id := range f.queue.due {
		f.queue.due[id] = time.Time{}
	}
	f.queue.signal()
}

// A message larger than a spool keeps in memory arrives whole: the copy for the account is read
// twice at the same time, once for its hash.
func TestDeliverLarge(t *testing.T) {
	f := newFixture(t)
	f.start()
	var large strings.Builder
	large.WriteString("Subject: large\r\n\r\n")
	for i := 0; large.Len() < 3<<20; i++ {
		fmt.Fprintf(&large, "line %d of a large message, with some text to fill it up\r\n", i)
	}
	o := store.NewOutgoing{Account: f.ada, Content: f.content(large.String()), Header: "DKIM-Signature: x\r\n", Sender: "ada@example.com",
		Recipients: []store.NewRecipient{{Address: address.Address{Local: "grace", Domain: "example.com"}}}}
	_, due, err := f.AddOutgoing(f.t.Context(), o)
	if err != nil {
		t.Fatal(err)
	}
	f.queue.Add(f.t.Context(), due)
	f.eventually("everything is done", f.finished)
	want := "Return-Path: <ada@example.com>\r\nDKIM-Signature: x\r\n" + large.String()
	if list := f.inbox("grace@example.com"); len(list) != 1 || list[0] != want {
		t.Errorf("grace got %d messages, the first of %d bytes, not %d", len(list), len(list[0]), len(want))
	}
}

func TestTryAgain(t *testing.T) {
	f := newFixture(t)
	f.start()
	f.send("bob@example.org", "later@example.org")
	attempts := func(n int) func() bool {
		return func() bool {
			var got int
			f.db.QueryRow("SELECT attempts FROM deliveries ORDER BY id LIMIT 1").Scan(&got)
			_, out := f.queue.size()
			return got == n && out == 0
		}
	}
	f.eventually("the first attempt", attempts(1))
	var created, next time.Time
	err := f.db.QueryRow("SELECT o.created_at, d.next_attempt_at FROM deliveries d JOIN outgoing o ON o.id = d.outgoing_id").Scan(&created, &next)
	if wait := next.Sub(created).Seconds(); err != nil || wait < 100 || wait > 140 {
		t.Errorf("again after %v seconds, %v", wait, err)
	}
	f.hurry()
	f.eventually("the second attempt", attempts(2))
	if got := f.states(); !strings.HasPrefix(got[0], "bob@example.org 1 ") || !strings.HasPrefix(got[1], "later@example.org 0 450 4.7.1 Try again later") {
		t.Errorf("got %q", got)
	}
	if n := len(f.remote.received()); n != 1 {
		t.Errorf("bob got it %d times", n)
	}
	if list := f.inbox("ada@example.com"); len(list) != 0 {
		t.Errorf("a report too early: %s", list[0])
	}

	// After five days it is over.
	f.exec("UPDATE outgoing SET send_at = ?", time.Now().UTC().Add(-giveUpAfter))
	f.hurry()
	f.eventually("the end", f.finished)
	if list := f.inbox("ada@example.com"); len(list) != 1 || !strings.Contains(list[0], "Status: 5.4.7") || !strings.Contains(list[0], "450 4.7.1 Try again later") {
		t.Errorf("got %q", list)
	}
	expect(t, statsCounted(), map[string]int64{
		"delivery.remote": 1, "delivery.deferred/example.com": 2, "delivery.bounced/example.com": 1, "delivery.expired/example.com": 1, "delivery.reports": 1,
	})
}

func TestReports(t *testing.T) {
	f := newFixture(t)
	f.start()
	f.queue.Add(t.Context(), f.store(store.NotifySuccess, "bob@example.org", "grace@example.com", "unknown@example.org"))
	f.queue.Add(t.Context(), f.store(0, "unknown@example.org"))
	f.eventually("everything is done", f.finished)
	list := strings.Join(f.inbox("ada@example.com"), "\n")
	if strings.Count(list, "Subject: Your message was delivered\r\n") != 2 || strings.Count(list, "Action: ") != 2 || !strings.Contains(list, "Action: relayed") ||
		!strings.Contains(list, "Action: delivered") || strings.Contains(list, "Hi\r\n") {
		t.Errorf("got %s", list)
	}

	f.queue.Add(t.Context(), f.store(store.NotifyDelay, "later@example.org"))
	for range delayedAt {
		f.eventually("the attempt", func() bool { waiting, out := f.queue.size(); return waiting == 1 && out == 0 })
		f.hurry()
		time.Sleep(30 * time.Millisecond)
	}
	f.eventually("the report", func() bool { return len(f.inbox("ada@example.com")) == 3 })
	if list := f.inbox("ada@example.com"); !strings.Contains(list[2], "Subject: Your message is not delivered yet\r\n") || !strings.Contains(list[2], "Will-Retry-Until: ") {
		t.Errorf("got %s", list[2])
	}
}

// Many messages for one destination share a few connections.
func TestConnections(t *testing.T) {
	f := newFixture(t)
	for range 60 {
		f.send("bob@example.org")
	}
	f.options.AtOnce = 400
	f.start()
	f.eventually("everything is done", f.finished)
	if n := len(f.remote.received()); n != 60 {
		t.Errorf("%d messages arrived", n)
	}
	if n, most := f.remote.connections.Load(), f.remote.most.Load(); n > 4 || most > 2 {
		t.Errorf("%d connections, %d at one time", n, most)
	}
}

// A server may close a connection after a message. The next one must not wait for that.
func TestClosedConnection(t *testing.T) {
	f := newFixture(t)
	f.remote.each, f.options.PerDestination = 1, 1
	f.start()
	for i := range 5 {
		f.send("bob@example.org")
		f.eventually("the message", func() bool { return len(f.remote.received()) == i+1 })
		time.Sleep(60 * time.Millisecond)
	}
	f.eventually("everything is done", f.finished)
	if got := f.states(); slices.ContainsFunc(got, func(s string) bool { return !strings.Contains(s, " 1 250 ") }) {
		t.Errorf("got %q", got)
	}
}

func TestDown(t *testing.T) {
	f := newFixture(t)
	f.remote.refuse = &mx.Error{Reply: smtpout.Reply{Code: 450, Enhanced: "4.4.1", Text: "nobody answers"}}
	for range 20 {
		f.send("bob@example.org")
	}
	f.start()
	f.eventually("all were tried", func() bool {
		var left int
		f.db.QueryRow("SELECT COUNT(*) FROM deliveries WHERE attempts = 0").Scan(&left)
		waiting, _ := f.queue.size()
		return left == 0 && waiting == 20
	})
	if n := f.remote.connections.Load(); n > 2 {
		t.Errorf("tried to connect %d times", n)
	}
	if got := f.states(); slices.ContainsFunc(got, func(s string) bool { return s != "bob@example.org 0 450 4.4.1 nobody answers" }) {
		t.Errorf("got %q", got)
	}
	f.stop()

	f = newFixture(t)
	f.remote.refuse = &mx.Error{Reply: smtpout.Reply{Code: 550, Enhanced: "5.1.2", Text: "The domain does not exist"}}
	f.send("bob@example.org")
	f.start()
	f.eventually("everything is done", f.finished)
	if list := f.inbox("ada@example.com"); len(list) != 1 || !strings.Contains(list[0], "The domain does not exist") {
		t.Errorf("got %q", list)
	}
}

// A destination with very much mail leaves room for the others.
// A report that the encryption fails arrives without it, and other mail does not go along.
func TestAnyEncryption(t *testing.T) {
	f := newFixture(t)
	f.options.PerDestination = 1
	report := func() {
		t.Helper()
		_, due, err := f.AddOutgoing(t.Context(), store.NewOutgoing{
			Content: f.content(body), Recipients: []store.NewRecipient{{Address: address.Address{Local: "reports", Domain: "example.org"}}}, Flags: store.AnyEncryption,
		})
		if err != nil {
			t.Fatal(err)
		}
		f.queue.Add(t.Context(), due)
	}
	arrived := func(count int, connections int32) {
		t.Helper()
		f.eventually(fmt.Sprintf("%d messages", count), func() bool { return len(f.remote.received()) == count })
		if got := f.remote.connections.Load(); got != connections {
			t.Errorf("after %d messages there were %d connections, expected %d", count, got, connections)
		}
	}
	f.start()
	report()
	arrived(1, 1)
	f.send("bob@example.org")
	arrived(2, 2)
	report()
	arrived(3, 2)

	f.stop()
	f.remote.refuse = &mx.Error{Reply: smtpout.Reply{Code: 450, Enhanced: "4.7.5", Text: "The certificate is wrong"}}
	f.start()
	f.send("bob@example.org")
	f.eventually("the message waits", func() bool { return strings.Contains(f.states()[3], "The certificate is wrong") })
	report()
	arrived(4, 4) // the one that was refused counts too
	if got := f.states()[3]; !strings.HasPrefix(got, "bob@example.org 0 450 4.7.5") {
		t.Errorf("got %q", got)
	}
}

func TestManyForOne(t *testing.T) {
	f := newFixture(t)
	f.remote.hold = make(chan struct{})
	f.options.AtOnce = 20
	for range 40 {
		f.send("bob@slow.example")
	}
	f.start()
	f.eventually("it has enough", func() bool { waiting, out := f.queue.size(); return out > 0 && waiting > 25 })
	f.send("grace@example.com")
	f.eventually("the other one", func() bool { return len(f.inbox("grace@example.com")) == 1 })
	close(f.remote.hold)
}

// What a stopping server has in hand goes back to the queue, and the message it is sending
// is finished.
func TestStop(t *testing.T) {
	f := newFixture(t)
	f.remote.hold, f.options.PerDestination = make(chan struct{}), 1
	for range 5 {
		f.send("bob@example.org")
	}
	f.start()
	f.eventually("the first message", func() bool { return f.remote.connections.Load() == 1 })
	time.AfterFunc(300*time.Millisecond, func() { close(f.remote.hold) })
	f.stop()
	if waiting, out := f.queue.size(); waiting != 4 || out != 0 || len(f.remote.received()) != 1 {
		t.Errorf("%d back, %d lost, %d sent", waiting, out, len(f.remote.received()))
	}
}

// The database knows what the queue lost.
func TestLost(t *testing.T) {
	f := newFixture(t)
	f.store(store.NotifyFailure, "bob@example.org")
	f.exec("UPDATE deliveries SET check_at = next_attempt_at")
	f.start()
	f.eventually("everything is done", f.finished)
	if len(f.remote.received()) != 1 {
		t.Error("it did not arrive")
	}
}

func TestWrap(t *testing.T) {
	got := wrap(strings.Repeat("word ", 30)+strings.Repeat("x", 90), "  ")
	for line := range strings.SplitSeq(got, "\r\n") {
		if !strings.HasPrefix(line, "  ") || len(line) > 76 && !strings.Contains(line, "xxx") {
			t.Errorf("got %q", line)
		}
	}
	if strings.Join(strings.Fields(got), " ") != strings.TrimSpace(strings.Repeat("word ", 30)+strings.Repeat("x", 90)) {
		t.Errorf("got %q", got)
	}
}

// buggy is a Connector that crashes, as long as it is broken.
type buggy struct {
	Connector
	broken atomic.Bool
}

func (b *buggy) Connect(ctx context.Context, domain string) (*mx.Connection, error) {
	if b.broken.Load() && domain == "example.org" {
		panic("a bug")
	}
	return b.Connector.Connect(ctx, domain)
}

// buggyBlobs is a blob store that crashes on one blob.
type buggyBlobs struct {
	blob.Store
	broken atomic.Pointer[blob.ID]
}

func (b *buggyBlobs) Open(ctx context.Context, id blob.ID) (blob.File, error) {
	if broken := b.broken.Load(); broken != nil && *broken == id {
		panic("a bug")
	}
	return b.Store.Open(ctx, id)
}

// A crash in one delivery is a temporary failure of that one, and the others go on.
func TestCrash(t *testing.T) {
	f := newFixture(t)
	var log safeBuffer
	f.options.Log = slog.New(slog.NewTextHandler(&log, nil))
	connector := &buggy{Connector: f.remote}
	connector.broken.Store(true)
	f.options.Connector = connector
	disk := testblobs.New(t, f.db, t.TempDir())
	blobs := &buggyBlobs{Store: disk}
	f.Store = store.New(f.db, blobs, changes.NewHub())
	f.options.Store = f.Store
	content := f.content("Subject: a message that is too much for it\r\n\r\n")
	_, due, err := f.AddOutgoing(t.Context(), store.NewOutgoing{
		Account: f.ada, Content: content, Sender: "ada@example.com", Recipients: []store.NewRecipient{{Address: address.Address{Local: "ada", Domain: "example.com"}}},
	})
	if err != nil {
		t.Fatal(err)
	}
	// Sent long ago, so it is on the disk.
	if _, err := f.db.Exec("UPDATE outgoing SET created_at = ?", time.Now().Add(-24*time.Hour)); err != nil {
		t.Fatal(err)
	}
	if n, err := f.MovePendingBlobs(t.Context(), 1<<62); err != nil || n != 1 {
		t.Fatal(n, err)
	}
	ref, err := content.Ref()
	if err != nil {
		t.Fatal(err)
	}
	blobs.broken.Store(&ref.ID)
	f.queue.Add(t.Context(), due)
	f.start()
	f.send("bob@example.org", "bob@example.net", "grace@example.com")
	f.eventually("every attempt", func() bool {
		var tried int
		f.db.QueryRow("SELECT COUNT(*) FROM deliveries WHERE attempts = 1").Scan(&tried)
		_, out := f.queue.size()
		return tried == 4 && out == 0
	})
	want := []string{"ada@example.com 0 451 4.3.0 ", "bob@example.org 0 451 4.3.0 ", "bob@example.net 1 250 ", "grace@example.com 1 250 "}
	got := f.states()
	for i, w := range want {
		if i >= len(got) || !strings.HasPrefix(got[i], w) {
			t.Errorf("got %q, expected %q", got, want)
			break
		}
	}
	if text := log.String(); strings.Count(text, "crash: ") != 2 || !strings.Contains(text, "a bug") {
		t.Errorf("the log: %s", text)
	}

	// The next version of the server has no bug any more.
	f.stop()
	connector.broken.Store(false)
	blobs.broken.Store(nil)
	f.start()
	f.hurry()
	f.eventually("everything is done", f.finished)
	for _, state := range f.states() {
		if !strings.Contains(state, " 1 250 ") {
			t.Errorf("after that: %q", state)
		}
	}
}

// safeBuffer is for a log that several goroutines write.
type safeBuffer struct {
	mu sync.Mutex
	b  strings.Builder
}

func (s *safeBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *safeBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

// What ends close together is written down in one transaction, and a server that stops does not
// wait for more.
func TestRecordTogether(t *testing.T) {
	f := newFixture(t)
	recordWait = 300 * time.Millisecond
	f.start()
	for range 3 {
		f.send("bob@example.org")
		time.Sleep(50 * time.Millisecond)
	}
	f.eventually("everything is done", f.finished)
	if n := f.count("SELECT COUNT(DISTINCT finished_at) FROM outgoing"); n != 1 {
		t.Errorf("written down in %d transactions", n)
	}

	recordWait = time.Minute
	f.send("bob@example.org")
	f.eventually("the message at the other server", func() bool { return len(f.remote.received()) == 4 })
	stopped := time.Now()
	f.stop()
	if time.Since(stopped) > 5*time.Second || !f.finished() {
		t.Errorf("stopped after %s, finished %t", time.Since(stopped), f.finished())
	}
}

func (f *fixture) count(query string) (n int) {
	f.t.Helper()
	if err := f.db.QueryRow(query).Scan(&n); err != nil {
		f.t.Fatal(err)
	}
	return n
}
