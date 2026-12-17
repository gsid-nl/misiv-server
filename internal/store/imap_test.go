// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

package store

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/gsid-nl/misiv-server/internal/uidset"
)

// follower is what a connection of IMAP knows of a mailbox it has open.
type follower struct {
	f       *fixture
	mailbox uint64
	uids    uidset.Set
	state   uint64
	flags   map[uint32]string
}

func (f *fixture) open(mailbox uint64) *follower {
	f.t.Helper()
	m := must(f.OpenMailbox(f.ctx, f.account, mailbox))
	if m.HighestModSeq > m.ReadAt || m.UIDs.Len() != m.Total+m.Deleted {
		f.t.Fatalf("%+v", m)
	}
	return &follower{f: f, mailbox: mailbox, uids: m.UIDs, state: m.ReadAt, flags: f.describe(mailbox)}
}

// describe reads all of a mailbox.
func (f *fixture) describe(mailbox uint64) map[uint32]string {
	f.t.Helper()
	all := map[uint32]string{}
	for _, deleted := range []bool{false, true} {
		for _, m := range must(f.MailboxMessages(f.ctx, f.account, mailbox, AllUIDs, deleted, FlagsOnly, 1000)) {
			all[m.UID] = describe(m)
		}
	}
	return all
}

func describe(m MailboxMessage) string {
	text := fmt.Sprintf("%04b", m.Flags)
	if m.Deleted {
		text += " deleted"
	}
	return strings.TrimSpace(text + " " + strings.Join(m.Keywords, " "))
}

// look asks what changed, and compares what it knows then with what there is.
func (w *follower) look() {
	w.f.t.Helper()
	c := must(w.f.MailboxChanges(w.f.ctx, w.f.account, w.mailbox, w.state))
	w.state = c.ModSeq
	for _, m := range c.Changed {
		w.flags[m.UID] = describe(m)
	}
	for uid := range c.Expunged.All() {
		delete(w.flags, uid)
	}
	if want := w.f.describe(w.mailbox); !reflect.DeepEqual(w.flags, want) {
		w.f.t.Fatalf("a connection knows %v, there is %v", w.flags, want)
	}
	m := must(w.f.OpenMailbox(w.f.ctx, w.f.account, w.mailbox))
	if len(m.UIDs.Without(AllUIDs)) > 0 || m.UIDs.Len() != len(w.flags) {
		w.f.t.Fatalf("the mailbox opens with %s, there is %v", m.UIDs, w.flags)
	}
	for uid := range m.UIDs.All() {
		if _, ok := w.flags[uid]; !ok {
			w.f.t.Fatalf("the mailbox opens with %d, there is %v", uid, w.flags)
		}
	}
}

// A message with \Deleted is gone for JMAP, and comes back when it loses that.
func TestDeleted(t *testing.T) {
	f := newFixture(t)
	first := f.deliver("Subject: Lunch\nMessage-ID: <a1>\n\n")
	second := f.deliver("Subject: Re: Lunch\nMessage-ID: <a2>\nReferences: <a1>\n\n")
	size, _ := f.usage(f.account)
	_, before := f.usage(f.account)
	one := uidset.Set{{First: 1, Last: 1}}

	change := func(uids uidset.Set, c MailboxFlags) FlagResult {
		t.Helper()
		defer f.check()
		return must(f.ChangeMailboxFlags(f.ctx, f.account, f.inbox, uids, c))
	}
	result := change(one, MailboxFlags{FlagChange: FlagChange{Add: Flagged}, AddDeleted: true})
	if len(result.Messages) != 1 || describe(result.Messages[0]) != "0100 deleted" || result.Messages[0].ModSeq != before+1 {
		t.Errorf("got %+v", result)
	}
	if _, err := f.Message(f.ctx, f.account, first.ID); !errors.Is(err, ErrNotFound) {
		t.Errorf("JMAP sees it: %v", err)
	}
	if c := must(f.Changes(f.ctx, f.account, KindMessage, State{ModSeq: before}, 10)); !slices.Equal(c.Destroyed, []uint64{first.ID}) {
		t.Errorf("changes %+v", c)
	}
	inbox := func() Mailbox {
		for _, m := range must(f.Mailboxes(f.ctx, f.account)) {
			if m.ID == f.inbox {
				return m
			}
		}
		return Mailbox{}
	}
	if m := inbox(); m.Total != 1 || m.Unseen != 1 || m.Deleted != 1 || m.NotSeen != 2 || m.Bytes != size {
		t.Errorf("the inbox is %+v", m)
	}
	if used, _ := f.usage(f.account); used != size {
		t.Errorf("used %d, want %d until it is expunged", used, size)
	}

	// Other flags change while it has \Deleted, and only once.
	change(one, MailboxFlags{FlagChange: FlagChange{Add: Seen, AddKeywords: []string{"$Forwarded"}}})
	_, state := f.usage(f.account)
	if result := change(one, MailboxFlags{FlagChange: FlagChange{Add: Seen}}); describe(result.Messages[0]) != "0101 deleted $forwarded" {
		t.Errorf("got %+v", result)
	}
	if _, now := f.usage(f.account); now != state {
		t.Error("a change that changes nothing got a MODSEQ")
	}

	// Back, as the same message in the same thread.
	result = change(one, MailboxFlags{RemoveDeleted: true})
	if describe(result.Messages[0]) != "0101 $forwarded" {
		t.Errorf("got %+v", result)
	}
	if m := must(f.Message(f.ctx, f.account, first.ID)); m.Thread != second.Thread || m.Flags != Seen|Flagged || !m.ReceivedAt.Equal(first.ReceivedAt) {
		t.Errorf("got %+v", m)
	}
	if list := f.list(f.account, f.inbox); len(list) != 2 || list[0].UID != 1 || list[0].ID != first.ID {
		t.Errorf("got %+v", list)
	}
	if got, err := f.read(f.account, first.ID); err != nil || !strings.Contains(got, "<a1>") {
		t.Errorf("read %q, %v", got, err)
	}

	// All at once, with a thread that is gone for a moment, and then for good.
	change(AllUIDs, MailboxFlags{Replace: true, AddDeleted: true})
	change(AllUIDs, MailboxFlags{Replace: true, FlagChange: FlagChange{Add: Seen}})
	one1, two1 := must(f.Message(f.ctx, f.account, first.ID)), must(f.Message(f.ctx, f.account, second.ID))
	if one1.Thread != two1.Thread || one1.Thread == first.Thread || one1.Flags != Seen {
		t.Errorf("got %+v and %+v", one1, two1)
	}
	change(AllUIDs, MailboxFlags{AddDeleted: true})
	f.clock = f.clock.Add(2 * blobGrace)
	if n, err := f.RemoveUnusedBlobs(f.ctx); err != nil || n != 0 {
		t.Errorf("removed %d blobs that can come back, %v", n, err)
	}
	expunged, modseq, err := f.Expunge(f.ctx, f.account, f.inbox, one)
	if _, now := f.usage(f.account); err != nil || expunged.String() != "1" || modseq != now {
		t.Errorf("expunged %s at %d, %v", expunged, modseq, err)
	}
	if expunged, _, err := f.Expunge(f.ctx, f.account, f.inbox, AllUIDs); err != nil || expunged.String() != "2" {
		t.Errorf("expunged %s, %v", expunged, err)
	}
	if used, _ := f.usage(f.account); used != 0 {
		t.Errorf("used %d", used)
	}
	f.check()
	f.clock = f.clock.Add(2 * blobGrace)
	if n, err := f.RemoveUnusedBlobs(f.ctx); err != nil || n != 2 {
		t.Errorf("removed %d blobs, %v", n, err)
	}
}

// With several threads at once each gets a thread of its own again.
func TestUndeleteThreads(t *testing.T) {
	f := newFixture(t)
	for i := range 3 {
		f.deliver(fmt.Sprintf("Subject: %d\nMessage-ID: <%d>\n\n", i, i))
	}
	must(f.ChangeMailboxFlags(f.ctx, f.account, f.inbox, AllUIDs, MailboxFlags{AddDeleted: true}))
	_, state := f.usage(f.account)
	must(f.ChangeMailboxFlags(f.ctx, f.account, f.inbox, AllUIDs, MailboxFlags{RemoveDeleted: true}))
	threads := map[uint64]bool{}
	for _, m := range f.list(f.account, f.inbox) {
		threads[m.Thread] = true
	}
	if c := must(f.Changes(f.ctx, f.account, KindThread, State{ModSeq: state}, 10)); len(threads) != 3 || len(c.Created) != 3 {
		t.Errorf("threads %v, changes %+v", threads, c)
	}
	f.check()
}

func TestUnchangedSince(t *testing.T) {
	f := newFixture(t)
	for range 3 {
		f.deliver("Subject: a\n\n")
	}
	_, state := f.usage(f.account)
	must(f.ChangeMailboxFlags(f.ctx, f.account, f.inbox, uidset.Set{{First: 2, Last: 2}}, MailboxFlags{FlagChange: FlagChange{Add: Flagged}}))
	for _, deleted := range []bool{true, false} {
		result := must(f.ChangeMailboxFlags(f.ctx, f.account, f.inbox, AllUIDs, MailboxFlags{
			FlagChange: FlagChange{Add: Seen}, AddDeleted: deleted, RemoveDeleted: !deleted, UnchangedSince: &state,
		}))
		if result.Modified.String() != "2" || len(result.Messages) != 2 || result.Messages[1].UID != 3 {
			t.Errorf("got %+v", result)
		}
		_, state = f.usage(f.account)
		must(f.ChangeMailboxFlags(f.ctx, f.account, f.inbox, uidset.Set{{First: 2, Last: 2}}, MailboxFlags{FlagChange: FlagChange{Remove: Flagged}}))
	}
}

func TestCopyMessages(t *testing.T) {
	f := newFixture(t)
	archive := f.mailbox(f.account, RoleArchive)
	for i := range 4 {
		f.deliver(fmt.Sprintf("Subject: %d\nMessage-ID: <%d>\n\n", i, i))
	}
	size, _ := f.usage(f.account)
	two, all := uidset.Set{{First: 2, Last: 3}, {First: 9, Last: 12}}, AllUIDs
	ids := func(mailbox uint64) (list []uint64) {
		for _, m := range f.list(f.account, mailbox) {
			list = append(list, m.ID)
		}
		return list
	}
	inbox := ids(f.inbox)

	copied := must(f.CopyMessages(f.ctx, f.account, f.inbox, two, archive, false))
	if !slices.Equal(copied.From, []uint32{2, 3}) || !slices.Equal(copied.To, []uint32{1, 2}) || copied.UIDValidity == 0 {
		t.Errorf("copied %+v", copied)
	}
	if got := ids(archive); !slices.Equal(got, inbox[1:3]) {
		t.Errorf("the archive has %d of %d", got, inbox)
	}
	if used, _ := f.usage(f.account); used != size {
		t.Errorf("used %d, want %d: it is the same message", used, size)
	}
	f.check()

	// Once more: IMAP expects new messages, and an expunge of the old ones leaves those.
	must(f.CopyMessages(f.ctx, f.account, f.inbox, two, archive, false))
	got := ids(archive)
	if len(got) != 4 || got[2] == inbox[1] {
		t.Errorf("the archive has %d of %d", got, inbox)
	}
	if used, _ := f.usage(f.account); used != size+size/2 {
		t.Errorf("used %d of %d", used, size)
	}
	f.check()

	// Within a mailbox, and then without the first one: the copy stays.
	must(f.CopyMessages(f.ctx, f.account, f.inbox, uidset.Set{{First: 1, Last: 1}}, f.inbox, false))
	f.remove(f.inbox, 1)
	if list := f.list(f.account, f.inbox); len(list) != 4 || list[3].UID != 5 || list[3].ID == inbox[0] {
		t.Errorf("got %+v", list)
	}

	// Moving one that is in both, one with \Deleted, and one within the mailbox.
	must(f.ChangeMailboxFlags(f.ctx, f.account, f.inbox, uidset.Set{{First: 4, Last: 4}}, MailboxFlags{AddDeleted: true}))
	copied = must(f.CopyMessages(f.ctx, f.account, f.inbox, all, archive, true))
	if !slices.Equal(copied.From, []uint32{2, 3, 4, 5}) || !slices.Equal(copied.To, []uint32{5, 6, 7, 8}) {
		t.Errorf("moved %+v", copied)
	}
	if left := f.describe(f.inbox); len(left) != 0 {
		t.Errorf("left %v", left)
	}
	if moved := f.list(f.account, archive); len(moved) != 8 || moved[7].Deleted {
		t.Errorf("got %+v", moved)
	}
	f.check()
	copied = must(f.CopyMessages(f.ctx, f.account, archive, uidset.Set{{First: 8, Last: 8}}, archive, true))
	if list := f.list(f.account, archive); len(list) != 8 || list[7].UID != 9 || copied.To[0] != 9 {
		t.Errorf("moved %+v, got %+v", copied, list)
	}
	f.check()

	if _, err := f.CopyMessages(f.ctx, f.account, archive, all, 999, false); !errors.Is(err, ErrNotFound) {
		t.Errorf("to nowhere: %v", err)
	}
	other := f.addAccount("grace@example.com", 0)
	if _, err := f.CopyMessages(f.ctx, f.account, archive, all, f.mailbox(other, RoleInbox), false); !errors.Is(err, ErrNotFound) {
		t.Errorf("to another account: %v", err)
	}
	if _, err := f.db.Exec("UPDATE accounts SET quota_bytes = used_bytes + 1 WHERE id = ?", f.account); err != nil {
		t.Fatal(err)
	}
	if _, err := f.CopyMessages(f.ctx, f.account, archive, all, archive, false); !errors.Is(err, ErrOverQuota) {
		t.Errorf("without room: %v", err)
	}
	f.check()
}

// JMAP puts a message back in the mailbox where it has \Deleted.
func TestDeletedTwice(t *testing.T) {
	f := newFixture(t)
	archive := f.mailbox(f.account, RoleArchive)
	id := f.add(f.account, f.put("Subject: a\r\n\r\n"), f.inbox, archive)
	one := uidset.Set{{First: 1, Last: 1}}
	must(f.ChangeMailboxFlags(f.ctx, f.account, f.inbox, one, MailboxFlags{AddDeleted: true}))
	must(f.UpdateMessages(f.ctx, f.account, []Update{{ID: id, AddMailboxes: []uint64{f.inbox}}}))
	if got := f.describe(f.inbox); !reflect.DeepEqual(got, map[uint32]string{1: "0000 deleted", 2: "0000"}) {
		t.Errorf("got %v", got)
	}
	f.check()
	must(f.ChangeMailboxFlags(f.ctx, f.account, f.inbox, AllUIDs, MailboxFlags{RemoveDeleted: true}))
	if list := f.list(f.account, f.inbox); len(list) != 2 || list[0].ID == list[1].ID || list[1].ID != id {
		t.Errorf("got %+v", list)
	}
	f.check()
	// A mailbox with nothing but such messages can go.
	must(f.ChangeMailboxFlags(f.ctx, f.account, archive, AllUIDs, MailboxFlags{AddDeleted: true}))
	if err := f.DestroyMailbox(f.ctx, f.account, archive, false); err != nil {
		t.Error(err)
	}
	f.check()
}

// Opening a mailbox reads the shorter of what is in it and what is gone.
func TestOpenMailbox(t *testing.T) {
	f := newFixture(t)
	if m := must(f.OpenMailbox(f.ctx, f.account, f.inbox)); len(m.UIDs) != 0 || m.HighestModSeq == 0 {
		t.Errorf("an empty mailbox: %+v", m)
	}
	ref := f.put("Subject: a\r\n\r\n")
	for range 12 {
		f.add(f.account, ref, f.inbox)
	}
	look := func(want string) {
		t.Helper()
		if got := f.open(f.inbox).uids.String(); got != want {
			t.Errorf("got %s, want %s", got, want)
		}
	}
	look("1:12")
	f.remove(f.inbox, 3, 4, 12)
	look("1:2,5:11")
	f.remove(f.inbox, 1, 5, 6, 7, 8)
	look("2,9:11")
	// When the expunged UIDs are not all known any more, it reads the messages.
	f.remove(f.inbox, 9, 10, 11)
	for range 20 {
		f.add(f.account, ref, f.inbox)
	}
	if _, err := f.db.Exec("DELETE FROM expunged_uids WHERE uid = 5"); err != nil {
		t.Fatal(err)
	}
	look("2,13:32")
	if _, err := f.OpenMailbox(f.ctx, f.addAccount("grace@example.com", 0), f.inbox); !errors.Is(err, ErrNotFound) {
		t.Errorf("by another account: %v", err)
	}
	if _, err := f.MailboxChanges(f.ctx, f.account, 999, 0); !errors.Is(err, ErrNotFound) {
		t.Errorf("changes of no mailbox: %v", err)
	}
}

func TestMailboxMessages(t *testing.T) {
	f := newFixture(t)
	for i := range 5 {
		f.deliver(fmt.Sprintf("Subject: %d\n\n", i))
	}
	must(f.ChangeMailboxFlags(f.ctx, f.account, f.inbox, uidset.Set{{First: 2, Last: 2}}, MailboxFlags{AddDeleted: true}))
	read := func(uids uidset.Set, deleted bool, limit int) string {
		var got []string
		for _, m := range must(f.MailboxMessages(f.ctx, f.account, f.inbox, uids, deleted, WithContent, limit)) {
			c := must(f.MessageContent(f.ctx, m))
			if m.Blob.Size != 14 || m.ReceivedAt.IsZero() || m.ID == 0 || m.Thread == 0 {
				t.Errorf("got %+v", m)
			}
			got = append(got, fmt.Sprintf("%d:%s", m.UID, *c.Subject))
		}
		return strings.Join(got, " ")
	}
	var many uidset.Set
	for uid := uint32(1); uid < 1000; uid += 2 {
		many.Add(uid)
	}
	for _, c := range []struct {
		uids    uidset.Set
		deleted bool
		limit   int
		want    string
	}{
		{AllUIDs, false, 10, "1:0 3:2 4:3 5:4"}, {AllUIDs, true, 10, "2:1"}, {AllUIDs, false, 2, "1:0 3:2"}, {many, false, 10, "1:0 3:2 5:4"}, {nil, false, 10, ""},
	} {
		if got := read(c.uids, c.deleted, c.limit); got != c.want {
			t.Errorf("%s: got %q, want %q", c.uids, got, c.want)
		}
	}
}

func TestWatchOthers(t *testing.T) {
	f := newFixture(t)
	signal, stop := f.hub.Subscribe(f.account)
	defer stop()
	ctx, cancel := context.WithCancel(f.ctx)
	defer cancel()
	go f.WatchOthers(ctx, 10*time.Millisecond, nil)
	wait := func() bool {
		select {
		case <-signal:
			return true
		case <-time.After(300 * time.Millisecond):
			return false
		}
	}
	if !wait() {
		t.Error("no signal at first")
	}
	if wait() {
		t.Error("a signal without a change")
	}
	if _, err := f.db.Exec("UPDATE accounts SET modseq = modseq + 1"); err != nil {
		t.Fatal(err)
	}
	if !wait() {
		t.Error("no signal after a change by somebody else")
	}
}
