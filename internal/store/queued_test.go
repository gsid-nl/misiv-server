// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

package store

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"testing"

	"github.com/gsid-nl/misiv-server/internal/changes"
)

// Two servers never give the same number, and each gives them in order.
func TestOutgoingID(t *testing.T) {
	f := newFixture(t)
	other := New(f.db, f.blobs, changes.NewHub())
	seen := map[uint64]bool{}
	var last [2]uint64
	for range 2*idBlock + 1 {
		for i, s := range []*Store{f.Store, other} {
			id, err := s.OutgoingID(f.ctx)
			if err != nil {
				t.Fatal(err)
			}
			if seen[id] || id <= last[i] {
				t.Fatalf("number %d after %d", id, last[i])
			}
			seen[id], last[i] = true, id
		}
	}

	// A message gets the number it has, and only once.
	id, err := f.OutgoingID(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	o := NewOutgoing{ID: id, Content: f.spool("Subject: x\r\n\r\nhello\r\n"), Recipients: to("a@example.org")}
	if got, due, err := f.AddOutgoing(f.ctx, o); err != nil || got != id || len(due) != 1 {
		t.Fatalf("got %d and %v, %v", got, due, err)
	}
	if _, _, err := f.AddOutgoingQueued(f.ctx, o, false); !errors.Is(err, ErrExists) {
		t.Errorf("a second time: %v", err)
	}
	// Without one it gets the next.
	if got, _ := f.send(NewOutgoing{Content: f.spool("other"), Recipients: to("a@example.org")}); got != id+1 {
		t.Errorf("number %d after %d", got, id)
	}
}

// adopt puts text in a file, as the queue folder does, and makes it a blob. A blob store that
// defers gets the bytes with the message instead.
func (f *fixture) adopt(text string) {
	f.t.Helper()
	if !f.adopts() {
		return
	}
	ref, err := f.spool(text).Ref()
	if err != nil {
		f.t.Fatal(err)
	}
	path := filepath.Join(f.t.TempDir(), "in-1")
	if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
		f.t.Fatal(err)
	}
	if err := f.Adopt(path, ref.ID); err != nil {
		f.t.Fatal(err)
	}
	f.readable(text)
}

// readable checks that the blob of text has it, after SyncAdopted.
func (f *fixture) readable(text string) {
	f.t.Helper()
	ref, err := f.spool(text).Ref()
	if err != nil {
		f.t.Fatal(err)
	}
	if err := f.SyncAdopted(); err != nil {
		f.t.Fatal(err)
	}
	file, err := f.blobs.Open(f.ctx, ref.ID)
	if err != nil {
		f.t.Fatal(err)
	}
	defer file.Close()
	if got, err := io.ReadAll(file); err != nil || string(got) != text {
		f.t.Fatalf("the blob has %q, %v", got, err)
	}
}

// A message from the queue folder is a blob already, and was judged before.
func TestQueued(t *testing.T) {
	f := newFixture(t)
	if !f.adopts() && !f.Defers() {
		t.Skip("the blob store does not take files as they are, and does not defer")
	}
	text := "Subject: queued\r\n\r\nhello\r\n"
	f.adopt(text)
	junk := map[uint64]float64{f.account: 0.9}
	arrival, err := f.DeliverQueued(f.ctx, "in-1", f.adopts(), Route{Accounts: []uint64{f.account}}, RoleInbox, f.spool(text), f.clock, nil, junk)
	if err != nil || arrival.Junk[f.account] != 0.9 {
		t.Fatalf("got %+v, %v", arrival, err)
	}
	f.readable(text)
	// The server stopped before the file was removed: it is not delivered twice.
	if _, err := f.DeliverQueued(f.ctx, "in-1", f.adopts(), Route{Accounts: []uint64{f.account}}, RoleInbox, f.spool(text), f.clock, nil, junk); !errors.Is(err, ErrExists) {
		t.Errorf("taken in twice: %v", err)
	}
	if n := len(f.list(f.account, f.mailbox(f.account, RoleJunk))); n != 1 {
		t.Errorf("%d messages in Junk", n)
	}
	if err := f.RemoveOldTaken(f.ctx); err != nil {
		t.Error(err)
	}

	text = "Subject: out\r\n\r\nbye\r\n"
	f.adopt(text)
	id, err := f.OutgoingID(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	if got, due, err := f.AddOutgoingQueued(f.ctx, NewOutgoing{ID: id, Content: f.spool(text), Recipients: to("a@example.org")}, f.adopts()); err != nil || got != id || len(due) != 1 {
		t.Fatalf("got %d and %v, %v", got, due, err)
	}
	f.readable(text)
	if n := f.count("SELECT COUNT(*) FROM pending_blobs"); n != 0 {
		t.Errorf("%d blobs in the database", n)
	}
	f.check()
}
