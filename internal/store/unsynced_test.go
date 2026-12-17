// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

package store

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gsid-nl/misiv-server/internal/blob"
	"github.com/gsid-nl/misiv-server/internal/changes"
)

// held is a blob store whose syncs wait until they are let go, and fail when broken is set.
type held struct {
	*blob.Disk
	dir     string
	release chan struct{}
	broken  bool
}

func (h *held) Place(ctx context.Context, content *blob.Spool) (func() error, error) {
	sync, err := h.Disk.Place(ctx, content)
	if err != nil {
		return nil, err
	}
	return func() error {
		<-h.release
		if h.broken {
			ref, _ := content.Ref()
			os.Remove(h.path(ref.ID))
			return errors.New("the disk is broken")
		}
		return sync()
	}, nil
}

func (h *held) path(id blob.ID) string {
	name := id.String()
	return filepath.Join(h.dir, name[:2], name)
}

func newHeld(f *fixture) *held {
	dir := filepath.Join(f.t.TempDir(), "blobs")
	disk, err := blob.NewDisk(dir)
	if err != nil {
		f.t.Fatal(err)
	}
	h := &held{Disk: disk, dir: dir, release: make(chan struct{})}
	f.Store = New(f.db, h, changes.NewHub())
	f.now = func() time.Time { return f.clock }
	if f.boot == "" {
		f.t.Skip("this machine has no boot_id")
	}
	return h
}

func large(text string) string {
	return "Subject: " + text + "\r\n\r\n" + strings.Repeat(text+"\r\n", 300_000/(len(text)+2))
}

func (f *fixture) unsynced() (n int) {
	f.t.Helper()
	if err := f.db.QueryRow("SELECT COUNT(*) FROM unsynced_blobs").Scan(&n); err != nil {
		f.t.Fatal(err)
	}
	return n
}

// A large message is committed while its bytes go to the disk, and the answer waits for both.
func TestPlaceWhileCommitting(t *testing.T) {
	f := newFixture(t)
	h := newHeld(f)
	for _, add := range []struct {
		name      string
		do        func() error
		committed string
	}{
		{"received", func() error {
			_, err := f.Deliver(f.ctx, Route{Accounts: []uint64{f.account}}, RoleInbox, f.spool(large("one")), f.clock, nil)
			return err
		}, "SELECT COUNT(*) FROM messages"},
		{"sent", func() error {
			_, _, err := f.AddOutgoing(f.ctx, NewOutgoing{Content: f.spool(large("two")), Recipients: to("a@example.org")})
			return err
		}, "SELECT COUNT(*) FROM outgoing"},
	} {
		h.release = make(chan struct{})
		done := make(chan error, 1)
		go func() { done <- add.do() }()
		for start := time.Now(); ; time.Sleep(10 * time.Millisecond) {
			var n int
			if err := f.db.QueryRow(add.committed).Scan(&n); err != nil || n > 0 {
				break
			}
			if time.Since(start) > 10*time.Second {
				t.Fatal(add.name, "not committed before the sync")
			}
		}
		select {
		case err := <-done:
			t.Fatal(add.name, "answered before the sync:", err)
		case <-time.After(50 * time.Millisecond):
		}
		if f.unsynced() != 1 {
			t.Error(add.name, "no row while it is synced")
		}
		close(h.release)
		if err := <-done; err != nil {
			t.Fatal(add.name, err)
		}
		// Once the sync is done, the row goes.
		if err := f.forgetSynced(f.ctx); err != nil || f.unsynced() != 0 {
			t.Errorf("%s: %d rows left, %v", add.name, f.unsynced(), err)
		}
	}
	if lost, err := f.CheckUnsynced(f.ctx); lost != 0 || err != nil {
		t.Errorf("lost %d, %v", lost, err)
	}
	if got, err := f.read(f.account, f.list(f.account, f.inbox)[0].ID); err != nil || got != large("one") {
		t.Errorf("read %d bytes, %v", len(got), err)
	}
}

// After a power failure the messages whose bytes were lost go: nobody confirmed them.
func TestCheckUnsynced(t *testing.T) {
	f := newFixture(t)
	h := newHeld(f)
	close(h.release)
	deliver := func(text string) blob.ID {
		t.Helper()
		if _, err := f.Deliver(f.ctx, Route{Accounts: []uint64{f.account}}, RoleInbox, f.spool(large(text)), f.clock, nil); err != nil {
			t.Fatal(err)
		}
		ref, _ := f.spool(large(text)).Ref()
		return ref.ID
	}
	lost, kept := deliver("lost"), deliver("kept")
	_, deliveries := f.send(NewOutgoing{Content: f.spool(large("lost too")), Recipients: to("a@example.org")})
	sent, _ := f.spool(large("lost too")).Ref()
	if f.unsynced() != 3 {
		t.Fatalf("%d rows", f.unsynced())
	}
	// A row of this run of the machine is left alone for a while: its sync is still going on.
	if n, err := f.CheckUnsynced(f.ctx); n != 0 || err != nil || f.unsynced() != 3 {
		t.Fatalf("lost %d, %v, %d rows", n, err, f.unsynced())
	}

	// The machine stopped, and two of the files are not complete.
	if _, err := f.db.Exec("UPDATE unsynced_blobs SET boot = 'another'"); err != nil {
		t.Fatal(err)
	}
	for _, id := range []blob.ID{lost, sent.ID} {
		if err := os.WriteFile(h.path(id), []byte("Subject: "), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if n, err := f.CheckUnsynced(f.ctx); n != 2 || err != nil {
		t.Fatalf("lost %d, %v", n, err)
	}
	list := f.list(f.account, f.inbox)
	if len(list) != 1 || list[0].Blob.ID != kept {
		t.Errorf("in the inbox: %v", list)
	}
	var left int
	if err := f.db.QueryRow("SELECT COUNT(*) FROM deliveries WHERE id = ?", deliveries[0]).Scan(&left); err != nil || left != 0 {
		t.Errorf("%d deliveries left, %v", left, err)
	}
	if f.unsynced() != 0 {
		t.Errorf("%d rows left", f.unsynced())
	}
	if _, checked := f.blobRow(lost); !checked {
		t.Error("the lost blob is not removed later")
	}
}

// When the sync fails, the sender hears so, and the message goes a while later.
func TestSyncFails(t *testing.T) {
	f := newFixture(t)
	h := newHeld(f)
	h.broken = true
	close(h.release)
	if _, err := f.Deliver(f.ctx, Route{Accounts: []uint64{f.account}}, RoleInbox, f.spool(large("broken")), f.clock, nil); err == nil {
		t.Fatal("no error")
	}
	if err := f.forgetSynced(f.ctx); err != nil || f.unsynced() != 1 {
		t.Fatalf("%d rows, %v", f.unsynced(), err)
	}
	f.clock = f.clock.Add(unsyncedAfter + time.Second)
	if n, err := f.CheckUnsynced(f.ctx); n != 1 || err != nil {
		t.Errorf("lost %d, %v", n, err)
	}
	if list := f.list(f.account, f.inbox); len(list) != 0 {
		t.Errorf("in the inbox: %v", list)
	}
}

// What an IMAP client adds is placed too. Without a boot_id the bytes are synced before the
// commit, as there is no way to tell what was before a crash.
func TestPlaceWithoutBoot(t *testing.T) {
	f := newFixture(t)
	h := newHeld(f)
	close(h.release)
	if _, err := f.AddMessage(f.ctx, f.account, NewMessage{Content: f.spool(large("appended")), Mailboxes: []uint64{f.inbox}, ReceivedAt: f.clock}); err != nil {
		t.Fatal(err)
	}
	if f.unsynced() != 1 {
		t.Errorf("%d rows", f.unsynced())
	}
	f.boot = ""
	if _, err := f.AddMessage(f.ctx, f.account, NewMessage{Content: f.spool(large("without a boot")), Mailboxes: []uint64{f.inbox}, ReceivedAt: f.clock}); err != nil {
		t.Fatal(err)
	}
	if f.unsynced() != 1 {
		t.Errorf("%d rows", f.unsynced())
	}
}
