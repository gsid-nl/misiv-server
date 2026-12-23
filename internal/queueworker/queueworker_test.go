// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

package queueworker

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/gsid-nl/misiv-server/internal/address"
	"github.com/gsid-nl/misiv-server/internal/blob"
	"github.com/gsid-nl/misiv-server/internal/changes"
	"github.com/gsid-nl/misiv-server/internal/queuedir"
	"github.com/gsid-nl/misiv-server/internal/store"
	"github.com/gsid-nl/misiv-server/internal/testblobs"
	"github.com/gsid-nl/misiv-server/internal/testdb"
)

type fixture struct {
	t       *testing.T
	store   *store.Store
	dir     *queuedir.Dir
	spooler *blob.Spooler
	ada     uint64
}

// newFixture has the blob store of the tests: files, or segments with MISIV_TEST_MAIL_STORE.
func newFixture(t *testing.T) *fixture {
	t.Helper()
	return newFixtureWith(t, nil)
}

// newFixtureWith gives the store the blob store that blobs makes of a Disk.
func newFixtureWith(t *testing.T, blobs func(*blob.Disk) blob.Store) *fixture {
	t.Helper()
	dir := t.TempDir()
	database := testdb.New(t)
	var chosen blob.Store
	if blobs == nil {
		chosen = testblobs.New(t, database, filepath.Join(dir, "blobs"))
	} else {
		disk, err := blob.NewDisk(filepath.Join(dir, "blobs"))
		if err != nil {
			t.Fatal(err)
		}
		chosen = blobs(disk)
	}
	f := &fixture{t: t, store: store.New(database, chosen, changes.NewHub())}
	var err error
	if f.spooler, err = blob.NewSpooler(filepath.Join(dir, "spool")); err != nil {
		t.Fatal(err)
	}
	if f.dir, err = queuedir.Open(filepath.Join(dir, "queue")); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { f.dir.Close() })
	if err := f.store.AddDomain(t.Context(), "example.com"); err != nil {
		t.Fatal(err)
	}
	if f.ada, err = f.store.AddAccount(t.Context(), store.NewAccount{Address: address.Address{Local: "ada", Domain: "example.com"}}); err != nil {
		t.Fatal(err)
	}
	return f
}

func (f *fixture) spool(text string) *blob.Spool {
	f.t.Helper()
	s := f.spooler.New(1 << 30)
	f.t.Cleanup(func() { s.Close() })
	if _, err := io.WriteString(s, text); err != nil {
		f.t.Fatal(err)
	}
	return s
}

// in puts a message for ada in the folder.
func (f *fixture) in(text string) string {
	f.t.Helper()
	name, err := f.dir.Put(queuedir.Envelope{Kind: queuedir.In, Route: &store.Route{Accounts: []uint64{f.ada}}, Role: store.RoleInbox, Received: time.Now()}, f.spool(text))
	if err != nil {
		f.t.Fatal(err)
	}
	return name
}

// inbox gives the subjects in the inbox of ada.
func (f *fixture) inbox() []string {
	f.t.Helper()
	ctx := f.t.Context()
	mailbox, err := f.store.MailboxByRole(ctx, f.ada, store.RoleInbox)
	if err != nil {
		f.t.Fatal(err)
	}
	list, err := f.store.MailboxMessages(ctx, f.ada, mailbox, store.AllUIDs, false, store.WithMessage, 100)
	if err != nil {
		f.t.Fatal(err)
	}
	var subjects []string
	for _, m := range list {
		file, err := f.store.OpenMessage(ctx, f.ada, m.ID)
		if err != nil {
			f.t.Fatal(err)
		}
		content, err := io.ReadAll(file)
		file.Close()
		if err != nil {
			f.t.Fatal(err)
		}
		subject, _, _ := strings.Cut(strings.TrimPrefix(string(content), "Subject: "), "\r\n")
		subjects = append(subjects, subject)
	}
	return subjects
}

// empty waits until the folder and its log are empty.
func (f *fixture) empty() {
	f.t.Helper()
	for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(10 * time.Millisecond) {
		entries, err := os.ReadDir(f.dir.Path(""))
		if err != nil {
			f.t.Fatal(err)
		}
		entries = slices.DeleteFunc(entries, func(e os.DirEntry) bool { return e.IsDir() })
		inLog, err := f.dir.LogWaiting()
		if err != nil {
			f.t.Fatal(err)
		}
		if len(entries) == 0 && inLog == 0 {
			return
		}
		if time.Now().After(deadline) {
			f.t.Fatalf("still in the folder: %v, and %d in the log", entries, inLog)
		}
	}
}

func TestRun(t *testing.T) {
	f := newFixture(t)
	// Files, which this test changes.
	f.dir.WriteLog(false)
	f.in("Subject: there before\r\n\r\nhello\r\n")
	// The server stopped right after this one was synced; it is whole.
	left := f.in("Subject: left\r\n\r\nhello\r\n")
	if err := os.Rename(f.dir.Path(left), f.dir.Path(left+".new")); err != nil {
		t.Fatal(err)
	}
	// And this one never was.
	broken := f.in("Subject: broken\r\n\r\nhello\r\n")
	if err := os.WriteFile(f.dir.Path(broken), []byte("Subject: broken\r\n\r\nhel"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(f.dir.Path(broken), f.dir.Path(broken+".new")); err != nil {
		t.Fatal(err)
	}
	old := time.Now().Add(-time.Hour)
	for _, name := range []string{left, broken} {
		if err := os.Chtimes(f.dir.Path(name+".new"), old, old); err != nil {
			t.Fatal(err)
		}
	}
	// One to send that was taken in before the server stopped.
	id, err := f.store.OutgoingID(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	out := store.NewOutgoing{ID: id, Account: f.ada, Recipients: []store.NewRecipient{{Address: address.Address{Local: "bob", Domain: "example.org"}}}}
	out.Content = f.spool("Subject: out\r\n\r\nbye\r\n")
	if _, err := f.dir.Put(queuedir.Envelope{Kind: queuedir.Out, Out: &out}, out.Content); err != nil {
		t.Fatal(err)
	}
	if _, _, err := f.store.AddOutgoing(t.Context(), out); err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(t.Context())
	stopped := make(chan error, 1)
	w := New(Options{Dir: f.dir, Store: f.store, Log: slog.New(slog.NewTextHandler(t.Output(), nil))})
	go func() { stopped <- w.Run(ctx) }()
	f.empty()
	f.in("Subject: new\r\n\r\nhello\r\n")
	f.empty()
	cancel()
	if err := <-stopped; err != nil {
		t.Fatal(err)
	}
	got := map[string]bool{}
	for _, subject := range f.inbox() {
		got[subject] = true
	}
	if len(got) != 3 || !got["there before"] || !got["left"] || !got["new"] {
		t.Errorf("the inbox has %v", got)
	}
}

// remote is a blob store that cannot take a file as it is, as WarrenFS.
type remote struct{ blob.Store }

// A blob store that cannot adopt a queue file gets its bytes with the message.
func TestRunWithoutAdopt(t *testing.T) {
	var blobs blob.Store
	f := newFixtureWith(t, func(d *blob.Disk) blob.Store {
		blobs = remote{d}
		return blobs
	})
	ctx, cancel := context.WithCancel(t.Context())
	stopped := make(chan error, 1)
	w := New(Options{Dir: f.dir, Store: f.store, Log: slog.New(slog.NewTextHandler(t.Output(), nil))})
	go func() { stopped <- w.Run(ctx) }()
	text := "Subject: uploaded\r\n\r\nhello\r\n"
	f.in(text)
	id, err := f.store.OutgoingID(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	out := store.NewOutgoing{ID: id, Account: f.ada, Recipients: []store.NewRecipient{{Address: address.Address{Local: "bob", Domain: "example.org"}}}}
	out.Content = f.spool("Subject: out\r\n\r\nbye\r\n")
	if _, err := f.dir.Put(queuedir.Envelope{Kind: queuedir.Out, Out: &out}, out.Content); err != nil {
		t.Fatal(err)
	}
	f.empty()
	cancel()
	if err := <-stopped; err != nil {
		t.Fatal(err)
	}
	if got := f.inbox(); !slices.Equal(got, []string{"uploaded"}) {
		t.Errorf("the inbox has %v", got)
	}
	for _, body := range []string{text, "Subject: out\r\n\r\nbye\r\n"} {
		b, err := blobs.Open(t.Context(), blob.ID(sha256.Sum256([]byte(body))))
		if err != nil {
			t.Fatalf("%q: %v", body, err)
		}
		if got, err := io.ReadAll(b); err != nil || string(got) != body {
			t.Errorf("the blob has %q, %v", got, err)
		}
		b.Close()
	}
}

// waitFor waits until a test is true.
func waitFor(t *testing.T, what string, test func() bool) {
	t.Helper()
	for deadline := time.Now().Add(5 * time.Second); !test(); time.Sleep(10 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("no %s", what)
		}
	}
}

func TestFailed(t *testing.T) {
	again = time.Millisecond
	t.Cleanup(func() { again = 10 * time.Second })
	f := newFixture(t)
	// Files, which this test changes.
	f.dir.WriteLog(false)
	ctx := t.Context()
	bob, err := f.store.AddAccount(ctx, store.NewAccount{Address: address.Address{Local: "bob", Domain: "example.com"}})
	if err != nil {
		t.Fatal(err)
	}
	if err := f.store.RemoveAccount(ctx, bob); err != nil {
		t.Fatal(err)
	}
	put := func(subject string, accounts ...uint64) string {
		t.Helper()
		name, err := f.dir.Put(queuedir.Envelope{Kind: queuedir.In, Route: &store.Route{Accounts: accounts}, Role: store.RoleInbox, Received: time.Now()},
			f.spool("Subject: "+subject+"\r\n\r\nhello\r\n"))
		if err != nil {
			t.Fatal(err)
		}
		return name
	}
	// An account that was removed after the message came in: the others get it.
	put("both", f.ada, bob)
	only := put("only bob", bob)
	// An envelope that cannot be read.
	broken := put("broken", f.ada)
	if err := unix.Setxattr(f.dir.Path(broken), "user.misiv.envelope", []byte("{not json"), 0); err != nil {
		t.Fatal(err)
	}

	run, cancel := context.WithCancel(ctx)
	stopped := make(chan error, 1)
	w := New(Options{Dir: f.dir, Store: f.store, Log: slog.New(slog.NewTextHandler(t.Output(), nil))})
	go func() { stopped <- w.Run(run) }()
	defer func() {
		cancel()
		if err := <-stopped; err != nil {
			t.Error(err)
		}
	}()
	failed := func() []queuedir.FailedMessage {
		list, err := f.dir.Failed()
		if err != nil {
			t.Fatal(err)
		}
		return list
	}
	waitFor(t, "two failed messages", func() bool { return len(failed()) == 2 })
	// The two that fail try again within milliseconds, and can be done before the other is in.
	waitFor(t, "the message for both in the inbox", func() bool { return len(f.inbox()) > 0 })
	if got := f.inbox(); len(got) != 1 || got[0] != "both" {
		t.Errorf("the inbox has %v", got)
	}
	reasons := map[string]string{}
	for _, m := range failed() {
		reasons[m.Name] = m.Reason
		if m.Made.IsZero() || m.At.IsZero() || m.Size == 0 {
			t.Errorf("failed %+v", m)
		}
	}
	if !strings.Contains(reasons[only], "removed") || !strings.Contains(reasons[broken], "cannot be read") {
		t.Errorf("reasons %v", reasons)
	}
	if _, err := os.Stat(f.dir.Path(only)); !os.IsNotExist(err) {
		t.Errorf("still in the queue folder: %v", err)
	}

	// Tried again, it fails again (the worker can be that quick); then it is removed.
	before, err := f.dir.FailedOne(only)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.dir.Retry(only); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "the message failed again", func() bool {
		m, err := f.dir.FailedOne(only)
		return err == nil && m.At.After(before.At)
	})
	for _, name := range []string{only, broken} {
		if err := f.dir.RemoveFailed(name); err != nil {
			t.Fatal(err)
		}
	}
	if list := failed(); len(list) != 0 {
		t.Errorf("failed %+v", list)
	}
	if err := f.dir.RemoveFailed("../queue"); err != queuedir.ErrNoName {
		t.Errorf("a name outside: %v", err)
	}
}

// The server stopped after a message was taken in, before its file was removed.
func TestTakenTwice(t *testing.T) {
	f := newFixture(t)
	name := f.in("Subject: once\r\n\r\nhello\r\n")
	w := New(Options{Dir: f.dir, Store: f.store, Log: slog.New(slog.NewTextHandler(t.Output(), nil))})
	for range 2 {
		if _, err := w.take(t.Context(), name, false); err != nil {
			t.Fatal(err)
		}
	}
	if got := f.inbox(); len(got) != 1 {
		t.Errorf("the inbox has %v", got)
	}
}

// Messages in the log come in, and leave the log once they are safe in the database and the blob
// store; one that cannot come in goes to the folder failed as a file.
func TestRunLog(t *testing.T) {
	again = time.Millisecond
	t.Cleanup(func() { again = 10 * time.Second })
	f := newFixture(t)
	ctx := t.Context()
	bob, err := f.store.AddAccount(ctx, store.NewAccount{Address: address.Address{Local: "bob", Domain: "example.com"}})
	if err != nil {
		t.Fatal(err)
	}
	if err := f.store.RemoveAccount(ctx, bob); err != nil {
		t.Fatal(err)
	}
	before := f.in("Subject: before\r\n\r\nhello\r\n")
	if !queuedir.InLog(before) {
		t.Fatalf("not in the log: %s", before)
	}
	run, cancel := context.WithCancel(ctx)
	stopped := make(chan error, 1)
	w := New(Options{Dir: f.dir, Store: f.store, Log: slog.New(slog.NewTextHandler(t.Output(), nil))})
	go func() { stopped <- w.Run(run) }()
	for i := range 20 {
		f.in(fmt.Sprintf("Subject: %d\r\n\r\nhello\r\n", i))
	}
	if _, err := f.dir.Put(queuedir.Envelope{Kind: queuedir.In, Route: &store.Route{Accounts: []uint64{bob}}, Role: store.RoleInbox, Received: time.Now()},
		f.spool("Subject: for bob\r\n\r\nhello\r\n")); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "the failed message", func() bool { list, _ := f.dir.Failed(); return len(list) == 1 })
	f.empty()
	cancel()
	if err := <-stopped; err != nil {
		t.Fatal(err)
	}
	if got := f.inbox(); len(got) != 21 {
		t.Errorf("the inbox has %d: %v", len(got), got)
	}
}

// A message to send goes through the log, and its bytes into the blob store.
func TestSendThroughLog(t *testing.T) {
	f := newFixture(t)
	ctx, cancel := context.WithCancel(t.Context())
	stopped := make(chan error, 1)
	w := New(Options{Dir: f.dir, Store: f.store, Log: slog.New(slog.NewTextHandler(t.Output(), nil))})
	go func() { stopped <- w.Run(ctx) }()
	id, err := f.store.OutgoingID(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	text := "Subject: out\r\n\r\nthrough the log\r\n"
	out := store.NewOutgoing{ID: id, Account: f.ada, Recipients: []store.NewRecipient{{Address: address.Address{Local: "bob", Domain: "example.org"}}}}
	out.Content = f.spool(text)
	name, err := f.dir.Put(queuedir.Envelope{Kind: queuedir.Out, Out: &out}, out.Content)
	if err != nil {
		t.Fatal(err)
	}
	if !queuedir.InLog(name) {
		t.Fatalf("not in the log: %s", name)
	}
	f.empty()
	cancel()
	if err := <-stopped; err != nil {
		t.Fatal(err)
	}
	// The blob first: adding the message again writes its bytes.
	b, err := f.store.OpenKnownBlob(t.Context(), blob.ID(sha256.Sum256([]byte(text))))
	if err != nil {
		t.Fatal(err)
	}
	got, err := io.ReadAll(b)
	b.Close()
	if err != nil || string(got) != text {
		t.Errorf("the blob has %q, %v", got, err)
	}
	if _, _, err := f.store.AddOutgoingQueued(t.Context(), out, false); !errors.Is(err, store.ErrExists) {
		t.Errorf("not taken in: %v", err)
	}
}
