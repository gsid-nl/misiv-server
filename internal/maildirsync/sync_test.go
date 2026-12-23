// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

package maildirsync

import (
	"context"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/gsid-nl/misiv-server/internal/address"
	"github.com/gsid-nl/misiv-server/internal/blob"
	"github.com/gsid-nl/misiv-server/internal/changes"
	"github.com/gsid-nl/misiv-server/internal/maildir"
	"github.com/gsid-nl/misiv-server/internal/store"
	"github.com/gsid-nl/misiv-server/internal/testdb"
	"github.com/gsid-nl/misiv-server/internal/uidset"
)

type fixture struct {
	t       *testing.T
	ctx     context.Context
	store   *store.Store
	disk    *blob.Disk
	spooler *blob.Spooler
	sync    *Sync
	account uint64
	root    string
}

func newFixture(t *testing.T) *fixture {
	ctx := context.Background()
	database := testdb.New(t)
	dir := t.TempDir()
	disk, err := blob.NewDisk(filepath.Join(dir, "blobs"))
	if err != nil {
		t.Fatal(err)
	}
	spooler, err := blob.NewSpooler(filepath.Join(dir, "spool"))
	if err != nil {
		t.Fatal(err)
	}
	s := store.New(database, disk, changes.NewHub())
	if err := s.AddDomain(ctx, "example.com"); err != nil {
		t.Fatal(err)
	}
	ada, _ := address.Parse("ada@example.com")
	account, err := s.AddAccount(ctx, store.NewAccount{Address: ada})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(dir, "vmail"), 0o700); err != nil {
		t.Fatal(err)
	}
	template := filepath.Join(dir, "vmail", "%d", "%n")
	if err := Check(disk, template); err != nil {
		t.Fatal(err)
	}
	// The link it tried is gone again, on both sides.
	for _, d := range []string{disk.Dir(), filepath.Join(dir, "vmail")} {
		if left, _ := filepath.Glob(filepath.Join(d, ".link-check-*")); len(left) > 0 {
			t.Fatalf("Check left %v", left)
		}
	}
	return &fixture{t: t, ctx: ctx, store: s, disk: disk, spooler: spooler, account: account, root: filepath.Join(dir, "vmail", "example.com", "ada"),
		sync: &Sync{Store: s, Blobs: disk, Template: template, Host: "mx", Log: slog.New(slog.DiscardHandler)}}
}

func (f *fixture) run() {
	f.t.Helper()
	if err := f.sync.Run(f.ctx); err != nil {
		f.t.Fatal(err)
	}
	// Every account that is behind failed.
	if list, err := f.store.MaildirAccounts(f.ctx, 0, 10); err != nil || len(f.sync.failed) > 0 {
		f.t.Fatalf("behind: %v, %v, failed %v", list, err, f.sync.failed)
	}
}

// files gives the names of the files in cur/ and new/ of a folder.
func (f *fixture) files(dir string) []string {
	f.t.Helper()
	var names []string
	for _, sub := range []string{"cur", "new"} {
		entries, err := os.ReadDir(filepath.Join(f.root, dir, sub))
		if err != nil {
			f.t.Fatal(err)
		}
		for _, e := range entries {
			names = append(names, sub+"/"+e.Name())
		}
	}
	return names
}

func (f *fixture) mailbox(parent uint64, name string) uint64 {
	f.t.Helper()
	id, err := f.store.AddMailbox(f.ctx, f.account, store.NewMailbox{Parent: parent, Name: name})
	if err != nil {
		f.t.Fatal(err)
	}
	return id
}

func TestSync(t *testing.T) {
	f := newFixture(t)
	ctx := f.ctx
	inbox, err := f.store.MailboxByRole(ctx, f.account, store.RoleInbox)
	if err != nil {
		t.Fatal(err)
	}
	content := f.spooler.New(1 << 20)
	defer content.Close()
	io.WriteString(content, "From: bob@example.com\r\nSubject: hi\r\n\r\nhi\r\n")
	received := time.Unix(1700000000, 0)
	added, err := f.store.AddMessage(ctx, f.account, store.NewMessage{Content: content, Mailboxes: []uint64{inbox}, ReceivedAt: received,
		Flags: store.Seen, Keywords: []string{"$forwarded"}})
	if err != nil {
		t.Fatal(err)
	}

	// The message is in the database still: the maildir waits for it.
	if err := f.sync.Run(ctx); err != nil {
		t.Fatal(err)
	}
	if got := f.files(""); len(got) != 0 {
		t.Fatalf("before the blob is on the disk: %q", got)
	}
	if list, _ := f.store.MaildirAccounts(ctx, 0, 10); len(list) != 1 || list[0].Synced != 0 {
		t.Fatalf("synced without the message: %+v", list)
	}
	if _, err := f.store.MovePendingBlobs(ctx, ^uint64(0)); err != nil {
		t.Fatal(err)
	}
	f.run()
	base := maildir.Base(received, added.ID, "mx", added.Blob.Size, added.Blob.Size)
	if got := f.files(""); !slices.Equal(got, []string{"cur/" + base + ":2,Sa"}) {
		t.Fatalf("inbox %q", got)
	}
	blobFile, _, err := f.disk.Path(added.Blob.ID)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := os.Stat(blobFile)
	m, _ := os.Stat(filepath.Join(f.root, "cur", base+":2,Sa"))
	if !os.SameFile(b, m) {
		t.Error("the maildir has a copy, not a link")
	}
	keywords, _ := maildir.ReadKeywords(f.root)
	if keywords[0] != "$forwarded" {
		t.Errorf("keywords %q", keywords)
	}
	list, err := maildir.ReadUIDList(f.root)
	if err != nil || len(list.Entries) != 1 || list.Entries[0] != (maildir.UIDEntry{UID: 1, Base: base}) || list.UIDNext != 2 {
		t.Fatalf("uidlist %+v, %v", list, err)
	}

	// Moved to a folder in another one, flagged and deleted there.
	archive := f.mailbox(0, "Archief")
	year := f.mailbox(archive, "2023")
	if _, err := f.store.CopyMessages(ctx, f.account, inbox, uidset.Set{{First: 1, Last: 1}}, year, true); err != nil {
		t.Fatal(err)
	}
	if _, err := f.store.ChangeMailboxFlags(ctx, f.account, year, uidset.Set{{First: 1, Last: 1}},
		store.MailboxFlags{FlagChange: store.FlagChange{Add: store.Flagged}, AddDeleted: true}); err != nil {
		t.Fatal(err)
	}
	f.run()
	if got := f.files(""); len(got) != 0 {
		t.Errorf("inbox after the move %q", got)
	}
	if got := f.files(".Archief.2023"); !slices.Equal(got, []string{"cur/" + base + ":2,FSTa"}) {
		t.Errorf("archive %q", got)
	}
	if list, _ := maildir.ReadUIDList(f.root); len(list.Entries) != 0 || list.UIDNext != 2 {
		t.Errorf("inbox uidlist after the move %+v", list)
	}

	// Renamed: the folder and the one in it.
	name := "Oud"
	if err := f.store.UpdateMailbox(ctx, f.account, archive, store.MailboxUpdate{Name: &name}); err != nil {
		t.Fatal(err)
	}
	f.run()
	if got := f.files(".Oud.2023"); len(got) != 1 {
		t.Errorf("after the rename %q", got)
	}
	for _, gone := range []string{".Archief", ".Archief.2023"} {
		if _, err := os.Stat(filepath.Join(f.root, gone)); err == nil {
			t.Errorf("%s is still there", gone)
		}
	}

	// Another program put a file in the inbox; the server starts again and looks at all of it.
	foreign := filepath.Join(f.root, "new", "1700000001.M1P1.other")
	if err := os.WriteFile(foreign, []byte("x\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	f.sync = &Sync{Store: f.store, Blobs: f.disk, Template: f.sync.Template, Host: "mx", Log: f.sync.Log}
	f.run()
	if _, err := os.Stat(foreign); err != nil {
		t.Errorf("the file of another program: %v", err)
	}

	// Expunged, and the folder destroyed.
	if _, _, err := f.store.Expunge(ctx, f.account, year, uidset.Set{{First: 1, Last: 1}}); err != nil {
		t.Fatal(err)
	}
	f.run()
	if got := f.files(".Oud.2023"); len(got) != 0 {
		t.Errorf("after expunge %q", got)
	}
	if err := f.store.DestroyMailbox(ctx, f.account, year, false); err != nil {
		t.Fatal(err)
	}
	f.run()
	if _, err := os.Stat(filepath.Join(f.root, ".Oud.2023")); err == nil {
		t.Error("the folder of a destroyed mailbox is there")
	}

	// What the importer reads, as Dovecot would.
	folders, err := maildir.Folders(f.root)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, folder := range folders {
		names = append(names, folder.Name())
		if folder.UIDValidity == 0 {
			t.Errorf("%s has no UIDVALIDITY", folder.Name())
		}
	}
	// A new account has these.
	if !slices.Equal(names, []string{"Archive", "Drafts", "INBOX", "Junk", "Oud", "Sent", "Trash"}) {
		t.Errorf("folders %q", names)
	}
	subscriptions, _ := os.ReadFile(filepath.Join(f.root, "subscriptions"))
	if string(subscriptions) != "V\t2\n\nArchive\nDrafts\nINBOX\nJunk\nOud\nSent\nTrash\n" {
		t.Errorf("subscriptions %q", subscriptions)
	}
}

func TestPath(t *testing.T) {
	if got := Path("/var/vmail/%d/%n/%u/100%%", "ada", "example.com"); got != "/var/vmail/example.com/ada/ada@example.com/100%" {
		t.Errorf("path %s", got)
	}
}

// A maildir with the UIDs of Dovecot is not written over, and a message that is lost is an error.
func TestRefuse(t *testing.T) {
	f := newFixture(t)
	ctx := f.ctx
	uidlist := "3 V1700000000 N4 G3085f01b7f11094c501100008c4a11c1\n3 :1700000003.M3P3.host\n"
	if err := os.MkdirAll(f.root, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(f.root, "dovecot-uidlist"), []byte(uidlist), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := f.sync.Run(ctx); err != nil {
		t.Fatal(err)
	}
	if _, failed := f.sync.failed[f.account]; !failed {
		t.Error("the maildir of Dovecot was taken")
	}
	if data, _ := os.ReadFile(filepath.Join(f.root, "dovecot-uidlist")); string(data) != uidlist {
		t.Errorf("uidlist written over: %q", data)
	}
	if err := os.Remove(filepath.Join(f.root, "dovecot-uidlist")); err != nil {
		t.Fatal(err)
	}
	delete(f.sync.failed, f.account)
	f.run()

	// Destroyed and made again in one go: the new one starts empty.
	old := f.mailbox(0, "Old")
	content := f.spooler.New(1 << 20)
	defer content.Close()
	io.WriteString(content, "Subject: lost\r\n\r\nhi\r\n")
	added, err := f.store.AddMessage(ctx, f.account, store.NewMessage{Content: content, Mailboxes: []uint64{old}, ReceivedAt: time.Now()})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.store.MovePendingBlobs(ctx, ^uint64(0)); err != nil {
		t.Fatal(err)
	}
	f.run()
	if got := f.files(".Old"); len(got) != 1 {
		t.Fatalf("old %q", got)
	}
	if err := f.store.DestroyMailbox(ctx, f.account, old, true); err != nil {
		t.Fatal(err)
	}
	f.mailbox(0, "Old")
	f.run()
	if got := f.files(".Old"); len(got) != 0 {
		t.Errorf("the new Old has %q", got)
	}

	// The file of a blob is gone.
	again := f.mailbox(0, "Again")
	if _, err := f.store.AddMessage(ctx, f.account, store.NewMessage{Blob: added.Blob, Mailboxes: []uint64{again}, ReceivedAt: time.Now()}); err != nil {
		t.Fatal(err)
	}
	name, _, err := f.disk.Path(added.Blob.ID)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(name); err != nil {
		t.Fatal(err)
	}
	if err := f.sync.Run(ctx); err != nil {
		t.Fatal(err)
	}
	if _, failed := f.sync.failed[f.account]; !failed {
		t.Error("a lost message is not an error")
	}
}

// The maildir of a removed account goes, but not one that a new account with the same address has.
func TestRemoved(t *testing.T) {
	f := newFixture(t)
	f.run()
	if _, err := os.Stat(filepath.Join(f.root, "cur")); err != nil {
		t.Fatal(err)
	}
	remove := func(account uint64) {
		t.Helper()
		if err := f.store.RemoveAccount(f.ctx, account); err != nil {
			t.Fatal(err)
		}
		for {
			worked, err := f.store.EmptyRemovedAccount(f.ctx)
			if err != nil {
				t.Fatal(err)
			}
			if !worked {
				break
			}
		}
	}
	remove(f.account)
	f.run()
	if _, err := os.Stat(f.root); !os.IsNotExist(err) {
		t.Fatalf("the maildir of the removed account: %v", err)
	}
	if list, err := f.store.MaildirRemovals(f.ctx, 10); err != nil || len(list) != 0 {
		t.Fatalf("removals left: %+v, %v", list, err)
	}

	// Removed and made again before the worker came by: the new account keeps the maildir.
	ada, _ := address.Parse("ada@example.com")
	again, err := f.store.AddAccount(f.ctx, store.NewAccount{Address: ada})
	if err != nil {
		t.Fatal(err)
	}
	f.run()
	bob, _ := address.Parse("bob@example.com")
	other, err := f.store.AddAccount(f.ctx, store.NewAccount{Address: bob})
	if err != nil {
		t.Fatal(err)
	}
	f.run()
	if err := f.store.SetMaildir(f.ctx, other, f.root); err != nil {
		t.Fatal(err)
	}
	remove(again)
	f.run()
	if _, err := os.Stat(filepath.Join(f.root, "cur")); err != nil {
		t.Fatalf("a maildir that an account has: %v", err)
	}

	// Not where the maildirs are: left alone.
	outside := t.TempDir()
	os.Mkdir(filepath.Join(outside, "cur"), 0o700)
	if err := f.store.SetMaildir(f.ctx, other, outside); err != nil {
		t.Fatal(err)
	}
	remove(other)
	f.run()
	if _, err := os.Stat(filepath.Join(outside, "cur")); err != nil {
		t.Fatalf("a maildir outside: %v", err)
	}
	if list, err := f.store.MaildirRemovals(f.ctx, 10); err != nil || len(list) != 0 {
		t.Fatalf("removals left: %+v, %v", list, err)
	}
}
