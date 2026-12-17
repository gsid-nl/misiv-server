// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

package queueworker

import (
	"context"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gsid-nl/misiv-server/internal/address"
	"github.com/gsid-nl/misiv-server/internal/blob"
	"github.com/gsid-nl/misiv-server/internal/changes"
	"github.com/gsid-nl/misiv-server/internal/queuedir"
	"github.com/gsid-nl/misiv-server/internal/store"
	"github.com/gsid-nl/misiv-server/internal/testdb"
)

type fixture struct {
	t       *testing.T
	store   *store.Store
	dir     *queuedir.Dir
	spooler *blob.Spooler
	ada     uint64
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	dir := t.TempDir()
	disk, err := blob.NewDisk(filepath.Join(dir, "blobs"))
	if err != nil {
		t.Fatal(err)
	}
	f := &fixture{t: t, store: store.New(testdb.New(t), disk, changes.NewHub())}
	if f.spooler, err = blob.NewSpooler(filepath.Join(dir, "spool")); err != nil {
		t.Fatal(err)
	}
	if f.dir, err = queuedir.Open(filepath.Join(dir, "queue")); err != nil {
		t.Fatal(err)
	}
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

// empty waits until the folder is empty.
func (f *fixture) empty() {
	f.t.Helper()
	for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(10 * time.Millisecond) {
		entries, err := os.ReadDir(f.dir.Path(""))
		if err != nil {
			f.t.Fatal(err)
		}
		if len(entries) == 0 {
			return
		}
		if time.Now().After(deadline) {
			f.t.Fatalf("still in the folder: %v", entries)
		}
	}
}

func TestRun(t *testing.T) {
	f := newFixture(t)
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
