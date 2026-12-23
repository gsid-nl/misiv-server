// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io"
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
	"github.com/gsid-nl/misiv-server/internal/testblobs"
	"github.com/gsid-nl/misiv-server/internal/testdb"
	"github.com/gsid-nl/misiv-server/internal/uidset"
)

type fixture struct {
	*Store
	t       *testing.T
	ctx     context.Context
	spooler *blob.Spooler
	account uint64
	inbox   uint64
	clock   time.Time
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	dir := t.TempDir()
	database := testdb.New(t)
	blobs := testblobs.New(t, database, filepath.Join(dir, "blobs"))
	spooler, err := blob.NewSpooler(filepath.Join(dir, "spool"))
	if err != nil {
		t.Fatal(err)
	}
	f := &fixture{Store: New(database, blobs, changes.NewHub()), t: t, ctx: context.Background(), spooler: spooler}
	f.clock = time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)
	f.now = func() time.Time { return f.clock }
	if err := f.AddDomain(f.ctx, "example.com"); err != nil {
		t.Fatal(err)
	}
	f.account = f.addAccount("ada@example.com", 0)
	f.inbox = f.mailbox(f.account, RoleInbox)
	return f
}

func (f *fixture) addAccount(addr string, quota int64) uint64 {
	f.t.Helper()
	a, err := address.Parse(addr)
	if err != nil {
		f.t.Fatal(err)
	}
	id, err := f.AddAccount(f.ctx, NewAccount{Address: a, Quota: quota})
	if err != nil {
		f.t.Fatal(err)
	}
	return id
}

func (f *fixture) mailbox(account uint64, role string) uint64 {
	f.t.Helper()
	id, err := f.MailboxByRole(f.ctx, account, role)
	if err != nil {
		f.t.Fatal(err)
	}
	return id
}

func (f *fixture) spool(body string) *blob.Spool {
	f.t.Helper()
	spool := f.spooler.New(1 << 20)
	f.t.Cleanup(func() { spool.Close() })
	if _, err := io.WriteString(spool, body); err != nil {
		f.t.Fatal(err)
	}
	return spool
}

func (f *fixture) put(body string) blob.Ref {
	f.t.Helper()
	ref, err := f.PutBlob(f.ctx, f.spool(body))
	if err != nil {
		f.t.Fatal(err)
	}
	return ref
}

// read gives the bytes of a message.
func (f *fixture) read(account, id uint64) (string, error) {
	file, err := f.OpenMessage(f.ctx, account, id)
	if err != nil {
		return "", err
	}
	defer file.Close()
	b, err := io.ReadAll(file)
	return string(b), err
}

// onDisk tells whether a blob is in the blob store.
func (f *fixture) onDisk(id blob.ID) bool {
	file, err := f.blobs.Open(f.ctx, id)
	if err != nil {
		return false
	}
	file.Close()
	return true
}

func (f *fixture) add(account uint64, ref blob.Ref, mailboxes ...uint64) uint64 {
	f.t.Helper()
	added, err := f.AddMessage(f.ctx, account, NewMessage{Blob: ref, Mailboxes: mailboxes, ReceivedAt: f.clock})
	if err != nil {
		f.t.Fatal(err)
	}
	return added.ID
}

func (f *fixture) list(account, mailbox uint64) []MailboxMessage {
	f.t.Helper()
	list, err := f.MailboxMessages(f.ctx, account, mailbox, AllUIDs, false, WithMessage, 1000)
	if err != nil {
		f.t.Fatal(err)
	}
	return list
}

// remove takes messages out of a mailbox, in the two steps of IMAP.
func (f *fixture) remove(mailbox uint64, uids ...uint32) {
	f.t.Helper()
	var set uidset.Set
	for _, uid := range uids {
		set.Add(uid)
	}
	if _, err := f.ChangeMailboxFlags(f.ctx, f.account, mailbox, set, MailboxFlags{AddDeleted: true}); err != nil {
		f.t.Fatal(err)
	}
	if _, _, err := f.Expunge(f.ctx, f.account, mailbox, set); err != nil {
		f.t.Fatal(err)
	}
}

func (f *fixture) usage(account uint64) (used int64, modseq uint64) {
	f.t.Helper()
	used, _, modseq, err := f.Usage(f.ctx, account)
	if err != nil {
		f.t.Fatal(err)
	}
	return used, modseq
}

func TestAccounts(t *testing.T) {
	f := newFixture(t)
	if err := f.AddDomain(f.ctx, "example.com"); !errors.Is(err, ErrExists) {
		t.Errorf("the same domain: %v", err)
	}
	ada, _ := address.Parse("ada@example.com")
	if _, err := f.AddAccount(f.ctx, NewAccount{Address: ada}); !errors.Is(err, ErrExists) {
		t.Errorf("the same address: %v", err)
	}
	other, _ := address.Parse("ada@example.org")
	if _, err := f.AddAccount(f.ctx, NewAccount{Address: other}); !errors.Is(err, ErrNotFound) {
		t.Errorf("a domain that is not ours: %v", err)
	}
	alias, _ := address.Parse("Lovelace@example.com")
	if err := f.AddAddress(f.ctx, f.account, alias); err != nil {
		t.Fatal(err)
	}
	if got, err := f.FindAccount(f.ctx, alias); err != nil || got != f.account {
		t.Errorf("the alias is of account %d, %v; want %d", got, err, f.account)
	}
	if _, err := f.FindAccount(f.ctx, other); !errors.Is(err, ErrNotFound) {
		t.Errorf("an unknown address: %v", err)
	}
}

func TestMailboxes(t *testing.T) {
	f := newFixture(t)
	work, err := f.AddMailbox(f.ctx, f.account, NewMailbox{Name: "Work"})
	if err != nil {
		t.Fatal(err)
	}
	// The same name is free below another mailbox, and taken next to it.
	if _, err := f.AddMailbox(f.ctx, f.account, NewMailbox{Name: "Work", Parent: work}); err != nil {
		t.Error(err)
	}
	if _, err := f.AddMailbox(f.ctx, f.account, NewMailbox{Name: "Work"}); !errors.Is(err, ErrExists) {
		t.Errorf("the same name: %v", err)
	}
	// In IMAP these have the same name, whatever the inbox is called in JMAP.
	if _, err := f.AddMailbox(f.ctx, f.account, NewMailbox{Name: "INBOX"}); !errors.Is(err, ErrExists) {
		t.Errorf("a second inbox: %v", err)
	}
	other := f.addAccount("grace@example.com", 0)
	if _, err := f.AddMailbox(f.ctx, other, NewMailbox{Name: "Work", Parent: work}); !errors.Is(err, ErrInvalid) {
		t.Errorf("below a mailbox of another account: %v", err)
	}
	for _, name := range []string{"", " x", "a/b", "a\nb", "\xff", strings.Repeat("x", 256)} {
		if _, err := f.AddMailbox(f.ctx, f.account, NewMailbox{Name: name}); !errors.Is(err, ErrInvalid) {
			t.Errorf("name %q: %v", name, err)
		}
	}
	list, err := f.Mailboxes(f.ctx, f.account)
	if err != nil {
		t.Fatal(err)
	}
	if len(list) != len(defaultMailboxes)+2 {
		t.Errorf("%d mailboxes", len(list))
	}
	seen := map[uint32]bool{}
	for _, m := range list {
		if m.UIDValidity == 0 || seen[m.UIDValidity] || m.UIDNext != 1 {
			t.Errorf("mailbox %s: UIDVALIDITY %d, UIDNEXT %d", m.Name, m.UIDValidity, m.UIDNext)
		}
		seen[m.UIDValidity] = true
	}
}

// TestMailboxPath makes mailboxes in each other in one change, or none of them.
func TestMailboxPath(t *testing.T) {
	f := newFixture(t)
	_, before := f.usage(f.account)
	id, err := f.AddMailbox(f.ctx, f.account, NewMailbox{Path: []string{"a", "b"}, Name: "c"})
	if err != nil {
		t.Fatal(err)
	}
	if _, after := f.usage(f.account); after != before+1 {
		t.Errorf("%d changes", after-before)
	}
	if _, err := f.AddMailbox(f.ctx, f.account, NewMailbox{Path: slices.Repeat([]string{"deep"}, MaxMailboxDepth+1), Name: "er"}); !errors.Is(err, ErrInvalid) {
		t.Errorf("too deep: %v", err)
	}
	list, err := f.Mailboxes(f.ctx, f.account)
	if err != nil {
		t.Fatal(err)
	}
	var path []string
	for _, m := range slices.Backward(list) {
		if m.ID == id {
			path, id = append(path, m.Name), m.Parent
		}
	}
	if !slices.Equal(path, []string{"c", "b", "a"}) || id != 0 || len(list) != len(defaultMailboxes)+3 {
		t.Errorf("made %q in %d, of %d mailboxes", path, id, len(list))
	}
}

func TestAddMessage(t *testing.T) {
	f := newFixture(t)
	archive := f.mailbox(f.account, RoleArchive)
	signal, stop := f.hub.Subscribe(f.account)
	defer stop()

	const body = "Subject: hello\r\n\r\nhello\r\n"
	_, before := f.usage(f.account)
	ref := f.put(body)
	added, err := f.AddMessage(f.ctx, f.account, NewMessage{
		Blob: ref, Mailboxes: []uint64{f.inbox, archive, f.inbox}, ReceivedAt: f.clock,
		Flags: Seen | Flagged, Keywords: []string{"$Forwarded", "work", "$forwarded"},
	})
	if err != nil {
		t.Fatal(err)
	}
	id := added.ID
	select {
	case <-signal:
	default:
		t.Error("no signal")
	}
	used, modseq := f.usage(f.account)
	if used != int64(len(body)) || modseq != before+1 {
		t.Errorf("used %d bytes, MODSEQ %d after %d", used, modseq, before)
	}
	for _, mailbox := range []uint64{f.inbox, archive} {
		list := f.list(f.account, mailbox)
		if len(list) != 1 {
			t.Fatalf("%d messages", len(list))
		}
		m := list[0]
		if m.ID != id || m.UID != 1 || m.Blob != ref || m.Flags != Seen|Flagged || m.ModSeq != modseq ||
			!m.ReceivedAt.Equal(f.clock) || !slices.Equal(m.Keywords, []string{"$forwarded", "work"}) {
			t.Errorf("got %+v", m)
		}
	}
	file, err := f.OpenMessage(f.ctx, f.account, id)
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	if got, err := io.ReadAll(file); err != nil || string(got) != body {
		t.Errorf("read back %q, %v", got, err)
	}

	// What another account has does not exist for this one.
	other := f.addAccount("grace@example.com", 0)
	if _, err := f.OpenMessage(f.ctx, other, id); !errors.Is(err, ErrNotFound) {
		t.Errorf("the message of another account: %v", err)
	}
	if list := f.list(other, f.inbox); len(list) != 0 {
		t.Errorf("the mailbox of another account shows %d messages", len(list))
	}
	if _, err := f.AddMessage(f.ctx, other, NewMessage{Blob: ref, Mailboxes: []uint64{f.inbox}, ReceivedAt: f.clock}); !errors.Is(err, ErrNotFound) {
		t.Errorf("into the mailbox of another account: %v", err)
	}
	if used, _ := f.usage(other); used != 0 {
		t.Errorf("a message that was refused takes %d bytes", used)
	}
	for _, m := range []NewMessage{
		{Blob: ref},
		{Blob: ref, Mailboxes: []uint64{f.inbox}, Flags: 1 << 9},
		{Blob: ref, Mailboxes: []uint64{f.inbox}, Keywords: []string{"two words"}},
		{Blob: ref, Mailboxes: []uint64{f.inbox}, Keywords: []string{strings.Repeat("x", 1025)}},
	} {
		if _, err := f.AddMessage(f.ctx, f.account, m); !errors.Is(err, ErrInvalid) {
			t.Errorf("%+v: %v", m, err)
		}
	}
}

func TestQuota(t *testing.T) {
	f := newFixture(t)
	account := f.addAccount("grace@example.com", 10)
	inbox := f.mailbox(account, RoleInbox)
	f.add(account, f.put("123456"), inbox)
	_, err := f.AddMessage(f.ctx, account, NewMessage{Blob: f.put("12345"), Mailboxes: []uint64{inbox}})
	if !errors.Is(err, ErrOverQuota) {
		t.Errorf("got %v", err)
	}
	f.add(account, f.put("1234"), inbox)
	f.add(account, f.put(""), inbox)
	if _, err := f.ChangeMailboxFlags(f.ctx, account, inbox, AllUIDs, MailboxFlags{AddDeleted: true}); err != nil {
		t.Fatal(err)
	}
	if used, _ := f.usage(account); used != 10 {
		t.Errorf("used %d bytes before the messages are expunged", used)
	}
	if _, _, err := f.Expunge(f.ctx, account, inbox, uidset.Set{{First: 1, Last: 1}}); err != nil {
		t.Fatal(err)
	}
	if used, _ := f.usage(account); used != 4 {
		t.Errorf("used %d bytes", used)
	}
}

// Many connections deliver at once: every message gets a UID and a MODSEQ of its own, and
// a reader that sees a UID has seen all the ones before it.
func TestAddMessageConcurrently(t *testing.T) {
	f := newFixture(t)
	const senders, each = 8, 15
	ref := f.put("the same newsletter for everybody")
	other := f.addAccount("grace@example.com", 0)
	otherInbox := f.mailbox(other, RoleInbox)
	_, before := f.usage(f.account)

	done := make(chan struct{})
	var reader, writers sync.WaitGroup
	reader.Go(func() {
		for {
			list, err := f.MailboxMessages(f.ctx, f.account, f.inbox, AllUIDs, false, WithMessage, 1000)
			if err != nil {
				t.Error(err)
				return
			}
			if n := len(list); n > 0 && list[n-1].UID != uint32(n) {
				t.Errorf("UID %d is there with %d messages", list[n-1].UID, n)
				return
			}
			select {
			case <-done:
				return
			default:
			}
		}
	})
	for range senders {
		writers.Go(func() {
			for range each {
				for account, inbox := range map[uint64]uint64{f.account: f.inbox, other: otherInbox} {
					if _, err := f.AddMessage(f.ctx, account, NewMessage{Blob: ref, Mailboxes: []uint64{inbox}, ReceivedAt: f.clock}); err != nil {
						t.Error(err)
					}
				}
			}
		})
	}
	writers.Wait()
	close(done)
	reader.Wait()

	list := f.list(f.account, f.inbox)
	if len(list) != senders*each {
		t.Fatalf("%d messages", len(list))
	}
	for i, m := range list {
		if m.UID != uint32(i+1) || m.ModSeq != before+uint64(i+1) {
			t.Fatalf("message %d has UID %d and MODSEQ %d", i, m.UID, m.ModSeq)
		}
	}
}

func TestChangeFlags(t *testing.T) {
	f := newFixture(t)
	archive := f.mailbox(f.account, RoleArchive)
	one, two := f.add(f.account, f.put("one"), f.inbox, archive), f.add(f.account, f.put("two"), f.inbox)
	_, before := f.usage(f.account)

	change := FlagChange{Add: Seen, AddKeywords: []string{"$Junk"}}
	if err := f.ChangeFlags(f.ctx, f.account, []uint64{one, 999999}, change); err != nil {
		t.Fatal(err)
	}
	_, after := f.usage(f.account)
	if after != before+1 {
		t.Errorf("MODSEQ %d after %d", after, before)
	}
	for _, mailbox := range []uint64{f.inbox, archive} {
		if m := f.list(f.account, mailbox)[0]; m.Flags != Seen || !slices.Equal(m.Keywords, []string{"$junk"}) || m.ModSeq != after {
			t.Errorf("got %+v", m)
		}
	}
	if m, err := f.Message(f.ctx, f.account, two); err != nil || m.ModSeq >= after || m.Flags != 0 {
		t.Errorf("the other message: %+v, %v", m, err)
	}

	// Nothing to change is no change: no new MODSEQ and no signal.
	signal, stop := f.hub.Subscribe(f.account)
	defer stop()
	if err := f.ChangeFlags(f.ctx, f.account, []uint64{one}, change); err != nil {
		t.Fatal(err)
	}
	if _, now := f.usage(f.account); now != after || len(signal) != 0 {
		t.Errorf("MODSEQ %d after %d, %d signals", now, after, len(signal))
	}
	if err := f.ChangeFlags(f.ctx, f.account, []uint64{one}, FlagChange{Remove: Seen, RemoveKeywords: []string{"$JUNK"}}); err != nil {
		t.Fatal(err)
	}
	if m, err := f.Message(f.ctx, f.account, one); err != nil || m.Flags != 0 || len(m.Keywords) != 0 {
		t.Errorf("got %+v, %v", m, err)
	}
	other := f.addAccount("grace@example.com", 0)
	if err := f.ChangeFlags(f.ctx, other, []uint64{one}, change); err != nil {
		t.Fatal(err)
	}
	if m, _ := f.Message(f.ctx, f.account, one); m.Flags != 0 {
		t.Error("another account changed the flags")
	}
}

func TestExpunge(t *testing.T) {
	f := newFixture(t)
	archive := f.mailbox(f.account, RoleArchive)
	id := f.add(f.account, f.put("one"), f.inbox, archive)
	other := f.addAccount("grace@example.com", 0)
	if _, err := f.ChangeMailboxFlags(f.ctx, other, f.inbox, AllUIDs, MailboxFlags{AddDeleted: true}); !errors.Is(err, ErrNotFound) {
		t.Errorf("another account: %v", err)
	}
	if _, _, err := f.Expunge(f.ctx, other, f.inbox, AllUIDs); !errors.Is(err, ErrNotFound) {
		t.Errorf("another account: %v", err)
	}
	if len(f.list(f.account, f.inbox)) != 1 {
		t.Fatal("another account removed the message")
	}

	// Without \Deleted it stays.
	if expunged, modseq, err := f.Expunge(f.ctx, f.account, f.inbox, AllUIDs); err != nil || len(expunged) > 0 || modseq != 0 {
		t.Fatalf("expunged %s at %d, %v", expunged, modseq, err)
	}
	_, modseq := f.usage(f.account)
	f.remove(f.inbox, 1, 7)
	if m, err := f.Message(f.ctx, f.account, id); err != nil || m.ModSeq != modseq+1 {
		t.Errorf("still in the archive: %+v, %v", m, err)
	}
	_, modseq = f.usage(f.account)
	f.remove(archive, 1)
	if _, err := f.Message(f.ctx, f.account, id); !errors.Is(err, ErrNotFound) {
		t.Errorf("in no mailbox any more: %v", err)
	}
	if used, _ := f.usage(f.account); used != 0 {
		t.Errorf("used %d bytes", used)
	}
	var uids, destroyed int
	if err := f.db.QueryRow("SELECT (SELECT COUNT(*) FROM expunged_uids), (SELECT COUNT(*) FROM destroyed WHERE object_id = ? AND modseq = ?)",
		id, modseq+1).Scan(&uids, &destroyed); err != nil {
		t.Fatal(err)
	}
	if uids != 2 || destroyed != 1 {
		t.Errorf("recorded %d UIDs and %d messages", uids, destroyed)
	}
	// A UID is never given again.
	f.add(f.account, f.put("two"), f.inbox)
	if list := f.list(f.account, f.inbox); len(list) != 1 || list[0].UID != 2 {
		t.Errorf("got %+v", list)
	}
}

func TestRemoveUnusedBlobs(t *testing.T) {
	f := newFixture(t)
	exists := func(ref blob.Ref) bool { return f.onDisk(ref.ID) }
	clean := func(want int) {
		t.Helper()
		if n, err := f.RemoveUnusedBlobs(f.ctx); err != nil || n != want {
			t.Errorf("removed %d, %v; want %d", n, err, want)
		}
	}
	used, shared, refused := f.put("used"), f.put("shared"), f.put("refused")
	other := f.addAccount("grace@example.com", 0)
	f.add(f.account, used, f.inbox)
	f.add(f.account, shared, f.inbox)
	f.add(other, shared, f.mailbox(other, RoleInbox))

	clean(0)
	f.clock = f.clock.Add(blobGrace)
	clean(1)
	if exists(refused) || !exists(used) || !exists(shared) {
		t.Error("the wrong blob is gone")
	}

	f.remove(f.inbox, 1, 2)
	clean(0)
	f.clock = f.clock.Add(blobGrace)
	clean(1)
	if exists(used) || !exists(shared) {
		t.Error("the wrong blob is gone")
	}
	// The same message comes in again after its blob was removed.
	f.add(f.account, f.put("used"), f.inbox)
	if !exists(used) {
		t.Error("the blob was not written again")
	}
	if _, err := f.AddMessage(f.ctx, f.account, NewMessage{Blob: refused, Mailboxes: []uint64{f.inbox}}); err == nil {
		t.Error("a message without its blob is accepted")
	}
}

// A message comes in again, for several accounts, while its old blob is being removed: it
// is always accepted, and its bytes are always on the disk.
func TestPutBlobWhileRemoving(t *testing.T) {
	f := newFixture(t)
	past := New(f.db, f.blobs, f.hub)
	past.now = func() time.Time { return f.clock.Add(-2 * blobGrace) }
	put := func(s *Store, body string) (blob.Ref, error) {
		spool := f.spooler.New(1 << 20)
		defer spool.Close()
		io.WriteString(spool, body)
		return s.PutBlob(f.ctx, spool)
	}
	removed := 0
	for round := range 60 {
		body := fmt.Sprintf("message %d", round)
		if _, err := put(past, body); err != nil {
			t.Fatal(err)
		}
		var wg sync.WaitGroup
		wg.Go(func() {
			time.Sleep(3 * time.Millisecond)
			n, err := f.RemoveUnusedBlobs(f.ctx)
			if err != nil {
				t.Error(err)
			}
			removed += n
		})
		for range 3 {
			wg.Go(func() {
				// A little later every round, so in some the message is first and in some the
				// removal is.
				time.Sleep(time.Duration(round) * 100 * time.Microsecond)
				ref, err := put(f.Store, body)
				if err != nil {
					t.Error(err)
					return
				}
				added, err := f.AddMessage(f.ctx, f.account, NewMessage{Blob: ref, Mailboxes: []uint64{f.inbox}, ReceivedAt: f.clock})
				if err != nil {
					t.Error("the message is refused:", err)
					return
				}
				file, err := f.OpenMessage(f.ctx, f.account, added.ID)
				if err != nil {
					t.Error("a message without its blob:", err)
					return
				}
				file.Close()
			})
		}
		wg.Wait()
	}
	if t.Logf("%d of 60 blobs were removed and written again", removed); removed == 0 {
		t.Error("no blob was removed, so this tested only half")
	}
}

func TestDeliver(t *testing.T) {
	f := newFixture(t)
	grace := f.addAccount("grace@example.com", 5)
	message := f.spool("a message for two")
	signal, stop := f.hub.Subscribe(grace)
	defer stop()
	// One of the accounts does not exist: nobody gets it, so the sender can send it again.
	if _, err := f.Deliver(f.ctx, Route{Accounts: []uint64{f.account, grace, 999999}}, RoleInbox, message, f.clock, nil); !errors.Is(err, ErrNotFound) {
		t.Errorf("got %v", err)
	}
	if used, _ := f.usage(f.account); used != 0 || len(f.list(f.account, f.inbox)) != 0 || len(signal) != 0 {
		t.Error("a delivery that failed left something")
	}
	if _, err := f.Deliver(f.ctx, Route{Accounts: []uint64{grace, f.account, grace}}, RoleJunk, message, f.clock, nil); err != nil {
		t.Fatal(err)
	}
	for _, account := range []uint64{f.account, grace} {
		list := f.list(account, f.mailbox(account, RoleJunk))
		if used, modseq := f.usage(account); len(list) != 1 || used != message.Size() || list[0].ModSeq != modseq {
			t.Errorf("account %d: %+v, %d bytes", account, list, used)
		}
	}
	if len(signal) != 1 {
		t.Error("no signal")
	}
	if _, err := f.db.Exec("UPDATE mailboxes SET role = NULL WHERE account_id = ? AND role = 'junk'", f.account); err != nil {
		t.Fatal(err)
	}
	if _, err := f.Deliver(f.ctx, Route{Accounts: []uint64{f.account}}, RoleJunk, message, f.clock, nil); err != nil || len(f.list(f.account, f.inbox)) != 1 {
		t.Errorf("without a junk mailbox: %v", err)
	}
}

// Messages for many accounts come in at the same time: they wait for each other, and none
// of them fails.
func TestDeliverConcurrently(t *testing.T) {
	f := newFixture(t)
	accounts := []uint64{f.account}
	for i := range 11 {
		accounts = append(accounts, f.addAccount(fmt.Sprintf("u%d@example.com", i), 0))
	}
	var wg sync.WaitGroup
	for i := range 8 {
		wg.Go(func() {
			for n := range 10 {
				to := slices.Clone(accounts[(i+n)%6:][:6])
				slices.Reverse(to)
				if _, err := f.Deliver(f.ctx, Route{Accounts: to}, RoleInbox, f.spool(fmt.Sprintf("message %d from %d", n, i)), f.clock, nil); err != nil {
					t.Error(err)
				}
			}
		})
	}
	wg.Wait()
	total := 0
	for _, account := range accounts {
		total += len(f.list(account, f.mailbox(account, RoleInbox)))
	}
	if total != 8*10*6 {
		t.Errorf("%d messages", total)
	}
}

// A small message is in the database until it is moved, and can be read all the time. A
// large one goes to the disk at once.
func TestMovePendingBlobs(t *testing.T) {
	f := newFixture(t)
	small, large := "small", strings.Repeat("large", 100_000)
	deliver := func(body string) MailboxMessage {
		t.Helper()
		if _, err := f.Deliver(f.ctx, Route{Accounts: []uint64{f.account}}, RoleInbox, f.spool(body), f.clock, nil); err != nil {
			t.Fatal(err)
		}
		list := f.list(f.account, f.inbox)
		return list[len(list)-1]
	}
	move := func(want int) {
		t.Helper()
		if n, err := f.MovePendingBlobs(f.ctx, 1<<62); err != nil || n != want {
			t.Errorf("moved %d, %v; want %d", n, err, want)
		}
	}
	first, second := deliver(small), deliver(large)
	if f.onDisk(first.Blob.ID) || !f.onDisk(second.Blob.ID) {
		t.Error("the small message is on the disk, or the large one is not")
	}
	for range 2 {
		for body, m := range map[string]MailboxMessage{small: first, large: second} {
			if got, err := f.read(f.account, m.ID); err != nil || got != body {
				t.Errorf("read %d bytes, %v; want %d", len(got), err, len(body))
			}
		}
		if _, err := f.MovePendingBlobs(f.ctx, 1<<62); err != nil {
			t.Fatal(err)
		}
	}
	if !f.onDisk(first.Blob.ID) {
		t.Error("not moved")
	}
	move(0)

	// The row of a blob without its file, which PutBlob leaves when the server stops halfway.
	if err := f.blobs.Delete(f.ctx, first.Blob.ID); err != nil {
		t.Fatal(err)
	}
	deliver(small)
	move(1)
	if got, err := f.read(f.account, first.ID); err != nil || got != small {
		t.Errorf("read %q, %v", got, err)
	}

	// One that nobody uses any more before it was moved.
	gone := deliver("gone")
	f.remove(f.inbox, gone.UID)
	f.clock = f.clock.Add(blobGrace)
	if n, err := f.RemoveUnusedBlobs(f.ctx); err != nil || n != 1 {
		t.Errorf("removed %d, %v", n, err)
	}
	move(0)
}

// A server that stopped while a large message came in leaves a file that is not in the
// database.
func TestAdoptBlobs(t *testing.T) {
	f := newFixture(t)
	lost, kept := f.spool("lost"), f.put("kept")
	f.add(f.account, kept, f.inbox)
	ref, err := lost.Ref()
	if err != nil {
		t.Fatal(err)
	}
	if err := f.blobs.Put(f.ctx, lost); err != nil {
		t.Fatal(err)
	}
	for _, want := range []int{1, 0} {
		total := 0
		for part := range 256 {
			n, err := f.AdoptBlobs(f.ctx, byte(part))
			if err != nil {
				t.Fatal(err)
			}
			total += n
		}
		if total != want {
			t.Errorf("adopted %d, want %d", total, want)
		}
	}
	if n, err := f.RemoveUnusedBlobs(f.ctx); err != nil || n != 0 {
		t.Errorf("removed %d at once, %v", n, err)
	}
	f.clock = f.clock.Add(blobGrace)
	if n, err := f.RemoveUnusedBlobs(f.ctx); err != nil || n != 1 || f.onDisk(ref.ID) || !f.onDisk(kept.ID) {
		t.Errorf("removed %d after a day, %v", n, err)
	}
}

// A blob that lost its message while somebody else held it is found later.
func TestAdoptUnusedBlob(t *testing.T) {
	f := newFixture(t)
	ref, used := f.put("unused"), f.put("used")
	f.add(f.account, used, f.inbox)
	if _, err := f.db.Exec("UPDATE blobs SET check_after = NULL"); err != nil {
		t.Fatal(err)
	}
	for part := range 256 {
		if n, err := f.AdoptBlobs(f.ctx, byte(part)); err != nil || n != 0 {
			t.Fatalf("adopted %d, %v", n, err)
		}
	}
	f.clock = f.clock.Add(blobGrace)
	if n, err := f.RemoveUnusedBlobs(f.ctx); err != nil || n != 1 || f.onDisk(ref.ID) || !f.onDisk(used.ID) {
		t.Errorf("removed %d, %v", n, err)
	}
}

// countingBlobs counts how often a blob is written.
type countingBlobs struct {
	blob.Store
	puts atomic.Int32
}

func (b *countingBlobs) Put(ctx context.Context, content *blob.Spool) error {
	b.puts.Add(1)
	return b.Store.Put(ctx, content)
}

// While a message waits for the account, who has the account can give another message the same
// bytes, and remove one with them. Neither waits for the other, so nobody has to try again.
func TestSameBytesAtOnce(t *testing.T) {
	f := newFixture(t)
	blobs := &countingBlobs{Store: f.blobs}
	f.blobs = blobs
	body := strings.Repeat("large ", 100_000) // goes to the blobs at once, every time it is tried
	add := func() (Added, error) {
		return f.AddMessage(f.ctx, f.account, NewMessage{Content: f.spool(body), Mailboxes: []uint64{f.inbox}, ReceivedAt: f.clock})
	}
	first, err := add()
	if err != nil {
		t.Fatal(err)
	}
	blobs.puts.Store(0)
	var adding sync.WaitGroup
	tries := 0
	if err := f.change(f.ctx, f.account, func(tx *sql.Tx, modseq uint64) error {
		if tries++; tries == 1 {
			adding.Go(func() {
				if _, err := add(); err != nil {
					t.Error(err)
				}
			})
			// After writing the bytes it waits for the account.
			for blobs.puts.Load() == 0 {
				time.Sleep(time.Millisecond)
			}
			time.Sleep(50 * time.Millisecond)
		}
		if err := f.checkLater(f.ctx, tx, []any{first.Blob.ID[:]}); err != nil {
			return err
		}
		_, err := tx.Exec("INSERT INTO messages (account_id, blob_hash, size, received_at, created_modseq, modseq) VALUES (?, ?, 1, ?, ?, ?)",
			f.account, first.Blob.ID[:], f.clock, modseq, modseq)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	adding.Wait()
	if n := blobs.puts.Load(); n != 1 || tries != 1 {
		t.Errorf("adding took %d tries, and the other change %d", n, tries)
	}
}

// Delivering, moving and removing the same messages at the same time never loses one.
func TestDeliverWhileMovingAndRemoving(t *testing.T) {
	f := newFixture(t)
	past := New(f.db, f.blobs, f.hub)
	past.now = func() time.Time { return f.clock.Add(-2 * blobGrace) }
	removed, moved := 0, 0
	for round := range 60 {
		body := fmt.Sprintf("message %d", round)
		if round%3 == 0 {
			body = strings.Repeat(body, 30_000) // too large to be pending
		}
		if _, err := past.PutBlob(f.ctx, f.spool(body)); err != nil {
			t.Fatal(err)
		}
		var wg sync.WaitGroup
		wg.Go(func() {
			time.Sleep(3 * time.Millisecond)
			n, err := f.RemoveUnusedBlobs(f.ctx)
			if err != nil {
				t.Error("removing:", err)
			}
			removed += n
		})
		wg.Go(func() {
			for range 5 {
				n, err := f.MovePendingBlobs(f.ctx, 1<<62)
				if err != nil {
					t.Error("moving:", err)
				}
				moved += n
			}
		})
		for range 3 {
			spool := f.spool(body)
			wg.Go(func() {
				time.Sleep(time.Duration(round) * 100 * time.Microsecond)
				if _, err := f.Deliver(f.ctx, Route{Accounts: []uint64{f.account}}, RoleInbox, spool, f.clock, nil); err != nil {
					t.Error("delivering:", err)
				}
			})
		}
		wg.Wait()
		for _, m := range f.list(f.account, f.inbox)[round*3:] {
			if got, err := f.read(f.account, m.ID); err != nil || got != body {
				t.Errorf("read %.20q, %v; want %.20q", got, err, body)
			}
		}
	}
	if t.Logf("%d removed, %d moved meanwhile", removed, moved); removed == 0 || moved == 0 {
		t.Error("nothing was removed or moved, so this tested only half")
	}
}

// TestOften asks the same prepared queries from many goroutines, over connections that the
// pool closes all the time.
func TestOften(t *testing.T) {
	f := newFixture(t)
	f.db.SetMaxOpenConns(4)
	f.db.SetMaxIdleConns(1)
	id := f.add(f.account, f.put("Subject: one\r\n\r\nhello\r\n"), f.inbox)
	now, err := f.State(f.ctx, f.account)
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for range 16 {
		wg.Go(func() {
			for range 50 {
				if state, err := f.State(f.ctx, f.account); err != nil || state != now {
					t.Errorf("state: %v, %v, want %v", state, err, now)
					return
				}
				list, err := f.MailboxMessages(f.ctx, f.account, f.inbox, uidset.Of(uidset.Range{First: 1, Last: 1}), false, WithContent, 10)
				if err != nil || len(list) != 1 || list[0].ID != id {
					t.Errorf("messages: %+v, %v", list, err)
					return
				}
				emails, err := f.Emails(f.ctx, f.account, []uint64{id}, true)
				if err != nil || len(emails) != 1 || !slices.Equal(emails[id].Mailboxes, []uint64{f.inbox}) {
					t.Errorf("emails: %+v, %v", emails, err)
					return
				}
			}
		})
	}
	wg.Wait()
	if len(f.statements) != 4 {
		t.Errorf("%d prepared statements, want 4", len(f.statements))
	}
	// Another account, and one that is not there, with the same statements.
	if _, err := f.State(f.ctx, f.account+1000); !errors.Is(err, ErrNotFound) {
		t.Errorf("state of no account: %v", err)
	}
	other := f.addAccount("bob@example.com", 0)
	if list, err := f.MailboxMessages(f.ctx, other, f.inbox, uidset.Of(uidset.Range{First: 1, Last: 1}), false, WithContent, 10); err != nil || len(list) != 0 {
		t.Errorf("messages of somebody else: %+v, %v", list, err)
	}
}

// PostgreSQL gets back what LAST_INSERT_ID would give with RETURNING.
func TestReturning(t *testing.T) {
	for query, want := range map[string]string{
		"UPDATE accounts SET modseq = LAST_INSERT_ID(modseq + 1), used_bytes = used_bytes + ? WHERE id = ?": "modseq|UPDATE accounts SET modseq = modseq + 1, used_bytes = used_bytes + ? WHERE id = ?",
		"UPDATE a SET v = LAST_INSERT_ID(GREATEST(v + 1, ?)) WHERE id = ?":                                  "v|UPDATE a SET v = GREATEST(v + 1, ?) WHERE id = ?",
		"UPDATE m SET uidnext = LAST_INSERT_ID(uidnext) + 1 WHERE id = ?":                                   "",
	} {
		query, column, err := returning(query)
		if got := column + "|" + query; err != nil && want != "" || err == nil && got != want {
			t.Errorf("got %q, %v", got, err)
		}
	}
}
