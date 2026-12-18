// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

package store

import (
	"errors"
	"fmt"
	"io"
	"maps"
	"math/rand/v2"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/gsid-nl/misiv-server/internal/blob"
	"github.com/gsid-nl/misiv-server/internal/group"
	"github.com/gsid-nl/misiv-server/internal/message"
	"github.com/gsid-nl/misiv-server/internal/uidset"
)

// check fails when something the database has twice is not the same, or a count is wrong.
func (f *fixture) check() {
	f.t.Helper()
	for what, query := range map[string]string{
		"copies in mailbox_messages": `SELECT COUNT(*) FROM mailbox_messages mm JOIN messages m ON m.id = mm.message_id WHERE mm.thread_id <> m.thread_id
			OR mm.received_at <> m.received_at OR mm.flags <> m.flags OR mm.keywords <> m.keywords OR mm.modseq > m.modseq`,
		"totals": `SELECT COUNT(*) FROM mailboxes b WHERE total <> (SELECT COUNT(*) FROM mailbox_messages mm WHERE mm.mailbox_id = b.id)`,
		"unseen": `SELECT COUNT(*) FROM mailboxes b WHERE unseen <> (SELECT COUNT(*) FROM mailbox_messages mm WHERE mm.mailbox_id = b.id AND mm.flags & 9 = 0)`,
		"threads in": `SELECT COUNT(*) FROM mailboxes b WHERE total_threads <> (SELECT COUNT(DISTINCT mm.thread_id) FROM mailbox_messages mm WHERE mm.mailbox_id = b.id)
			OR unseen_threads <> (SELECT COUNT(DISTINCT mm.thread_id) FROM mailbox_messages mm WHERE mm.mailbox_id = b.id
				AND EXISTS (SELECT 1 FROM messages m WHERE m.account_id = b.account_id AND m.thread_id = mm.thread_id AND m.flags & 9 = 0))`,
		"for IMAP": `SELECT COUNT(*) FROM mailboxes b WHERE deleted <> (SELECT COUNT(*) FROM deleted_messages d WHERE d.mailbox_id = b.id)
			OR not_seen <> (SELECT COUNT(*) FROM mailbox_messages mm WHERE mm.mailbox_id = b.id AND mm.flags & 1 = 0)
				+ (SELECT COUNT(*) FROM deleted_messages d WHERE d.mailbox_id = b.id AND d.flags & 1 = 0)
			OR bytes <> (SELECT COALESCE(SUM(m.size), 0) FROM mailbox_messages mm JOIN messages m ON m.id = mm.message_id WHERE mm.mailbox_id = b.id)
				+ (SELECT COALESCE(SUM(d.size), 0) FROM deleted_messages d WHERE d.mailbox_id = b.id)`,
		// A message counts once, wherever it is.
		"used": `SELECT COUNT(*) FROM accounts a WHERE used_bytes <> (SELECT COALESCE(SUM(size), 0) FROM messages m WHERE m.account_id = a.id)
			+ (SELECT COALESCE(SUM(x.size), 0) FROM (SELECT DISTINCT account_id, message_id, size FROM deleted_messages d
				WHERE NOT EXISTS (SELECT 1 FROM messages m WHERE m.id = d.message_id)) x WHERE x.account_id = a.id)`,
		"lost":    `SELECT COUNT(*) FROM messages m WHERE NOT EXISTS (SELECT 1 FROM mailbox_messages mm WHERE mm.message_id = m.id)`,
		"threads": `SELECT COUNT(*) FROM messages WHERE thread_id = 0`,
		"refs":    `SELECT COUNT(*) FROM thread_refs r WHERE NOT EXISTS (SELECT 1 FROM messages m WHERE m.account_id = r.account_id AND m.thread_id = r.thread_id)`,
		"uids":    `SELECT COUNT(*) FROM mailbox_messages mm JOIN mailboxes b ON b.id = mm.mailbox_id WHERE mm.uid >= b.uidnext`,
		"places": `SELECT COUNT(*) FROM (SELECT mailbox_id, uid FROM mailbox_messages UNION ALL SELECT mailbox_id, uid FROM deleted_messages
			UNION ALL SELECT mailbox_id, uid FROM expunged_uids) x GROUP BY mailbox_id, uid HAVING COUNT(*) > 1 UNION ALL SELECT 0 LIMIT 1`,
		"all UIDs": `SELECT COUNT(*) FROM mailboxes b WHERE uidnext - 1 <> total + deleted + (SELECT COUNT(*) FROM expunged_uids e WHERE e.mailbox_id = b.id)`,
		"accounts": `SELECT COUNT(*) FROM mailbox_messages mm JOIN mailboxes b ON b.id = mm.mailbox_id JOIN messages m ON m.id = mm.message_id WHERE m.account_id <> b.account_id`,
	} {
		var wrong int
		if err := f.db.QueryRowContext(f.ctx, query).Scan(&wrong); err != nil {
			f.t.Fatalf("%s: %v", what, err)
		}
		if wrong != 0 {
			f.t.Errorf("%s: %d rows are wrong", what, wrong)
		}
	}
}

func (f *fixture) deliver(content string) Message {
	f.t.Helper()
	if _, err := f.Deliver(f.ctx, Route{Accounts: []uint64{f.account}}, RoleInbox, f.spool(strings.ReplaceAll(content, "\n", "\r\n")), f.clock, nil); err != nil {
		f.t.Fatal(err)
	}
	list := f.list(f.account, f.inbox)
	return list[len(list)-1].Message
}

func TestThreads(t *testing.T) {
	f := newFixture(t)
	a1 := f.deliver("Subject: Lunch\nMessage-ID: <a1>\n\n")
	b1 := f.deliver("Subject: Dinner\nMessage-ID: <b1>\n\n")
	a2 := f.deliver("Subject: Re: lunch\nMessage-ID: <a2>\nIn-Reply-To: <a1>\n\n")
	a3 := f.deliver("Subject: Antw: RE:  Lunch\nMessage-ID: <a3>\nReferences: <a1> <a2>\n\n")
	// It answers the same message about something else.
	c1 := f.deliver("Subject: The weather\nMessage-ID: <c1>\nIn-Reply-To: <a1>\n\n")
	// The answer comes in before the message it answers.
	d2 := f.deliver("Subject: Re: Later\nMessage-ID: <d2>\nReferences: <d1>\n\n")
	d1 := f.deliver("Subject: Later\nMessage-ID: <d1>\n\n")
	none := f.deliver("Subject: Lunch\n\n")
	if a1.Thread != a2.Thread || a1.Thread != a3.Thread || d1.Thread != d2.Thread {
		t.Errorf("not together: %d %d %d, %d %d", a1.Thread, a2.Thread, a3.Thread, d1.Thread, d2.Thread)
	}
	different := []uint64{a1.Thread, b1.Thread, c1.Thread, d1.Thread, none.Thread}
	slices.Sort(different)
	if len(slices.Compact(different)) != 5 {
		t.Errorf("threads %v", different)
	}
	got, err := f.Threads(f.ctx, f.account, []uint64{a1.Thread, b1.Thread, 999})
	if want := map[uint64][]uint64{a1.Thread: {a1.ID, a2.ID, a3.ID}, b1.Thread: {b1.ID}}; err != nil || !reflect.DeepEqual(got, want) {
		t.Errorf("got %v, %v; want %v", got, err, want)
	}
	// Another account has threads of its own.
	other := f.addAccount("grace@example.com", 0)
	if _, err := f.Deliver(f.ctx, Route{Accounts: []uint64{other}}, RoleInbox, f.spool("Subject: Lunch\r\nMessage-ID: <a4>\r\nReferences: <a1>\r\n\r\n"), f.clock, nil); err != nil {
		t.Fatal(err)
	}
	if got, err := f.Threads(f.ctx, other, []uint64{a1.Thread}); err != nil || len(got[a1.Thread]) > 1 {
		t.Errorf("threads of another account: %v, %v", got, err)
	}
	f.check()
}

func TestEmails(t *testing.T) {
	f := newFixture(t)
	m := f.deliver("From: Ada <ada@example.org>\nSubject: Hi\nDate: Tue, 15 Dec 2026 12:00:00 +0100\n\nHello\n")
	for range 2 {
		got, err := f.Emails(f.ctx, f.account, []uint64{m.ID, 999}, true)
		if err != nil || len(got) != 1 {
			t.Fatalf("got %v, %v", got, err)
		}
		e := got[m.ID]
		if !slices.Equal(e.Mailboxes, []uint64{f.inbox}) || e.Content == nil || *e.Content.Subject != "Hi" || e.Content.Preview != "Hello" || e.Content.SentAt != "2026-12-15T12:00:00+01:00" {
			t.Errorf("got %+v", e)
		}
		// Written by a server with another version of the parser.
		if _, err := f.db.Exec("UPDATE blobs SET content_version = ?, content = '{}'", message.ContentVersion-1); err != nil {
			t.Fatal(err)
		}
		if _, err := f.db.Exec("UPDATE messages SET subject_text = ''"); err != nil {
			t.Fatal(err)
		}
	}
	var subject string
	if _, err := f.Emails(f.ctx, f.account, []uint64{m.ID}, true); err != nil {
		t.Fatal(err)
	}
	if err := f.db.QueryRow("SELECT subject_text FROM messages").Scan(&subject); err != nil || subject != "hi" {
		t.Errorf("the subject is %q, %v", subject, err)
	}
	if got, err := f.Emails(f.ctx, f.addAccount("grace@example.com", 0), []uint64{m.ID}, true); err != nil || len(got) != 0 {
		t.Errorf("another account sees %v, %v", got, err)
	}
}

// Whatever is in a message, it can be stored.
func TestDeliverOddText(t *testing.T) {
	f := newFixture(t)
	for _, content := range []string{
		"Subject: " + strings.Repeat("é", 3000) + "\nFrom: " + strings.Repeat("x", 5000) + "\n\n",
		"Subject: =?utf-8?q?a=00b=FF=F0=9F=98=80?=\nTo: \xff\xfe <\xff@x>\nMessage-ID: <\xff>\n\n\xff\x00",
		"Date: Mon, 1 Jan 0001 00:00:00 +0000\n\n", "Date: Fri, 31 Dec 9999 23:59:59 -1200\n\n",
		"Content-Type: multipart/mixed; boundary=b\n\n" + strings.Repeat("--b\n\n\n", 3000),
		"References: " + strings.Repeat("<a@b> <c@d> ", 500) + "\n\n",
	} {
		f.deliver(content)
	}
	f.check()
}

func TestUpdateMessages(t *testing.T) {
	f := newFixture(t)
	archive, trash := f.mailbox(f.account, RoleArchive), f.mailbox(f.account, RoleTrash)
	a, b := f.deliver("Subject: a\n\n"), f.deliver("Subject: b\n\n")
	other := f.addAccount("grace@example.com", 0)

	failed, err := f.UpdateMessages(f.ctx, f.account, []Update{
		{ID: a.ID, FlagChange: FlagChange{Add: Seen, AddKeywords: []string{"Work"}}, AddMailboxes: []uint64{archive}},
		{ID: b.ID, ReplaceMailboxes: true, AddMailboxes: []uint64{trash}, ReplaceFlags: true, FlagChange: FlagChange{Add: Flagged}},
		{ID: 999, FlagChange: FlagChange{Add: Seen}},
	})
	if err != nil || len(failed) != 1 || !errors.Is(failed[999], ErrNotFound) {
		t.Fatalf("failed %v, %v", failed, err)
	}
	got, err := f.Emails(f.ctx, f.account, []uint64{a.ID, b.ID}, false)
	if err != nil {
		t.Fatal(err)
	}
	if e := got[a.ID]; e.Flags != Seen || !slices.Equal(e.Keywords, []string{"work"}) || !slices.Equal(e.Mailboxes, []uint64{f.inbox, archive}) {
		t.Errorf("a: %+v", e)
	}
	if e := got[b.ID]; e.Flags != Flagged || !slices.Equal(e.Mailboxes, []uint64{trash}) || e.ModSeq != got[a.ID].ModSeq {
		t.Errorf("b: %+v", e)
	}
	f.check()

	_, before := f.usage(f.account)
	for what, u := range map[string]Update{
		"no mailbox":              {ID: a.ID, RemoveMailboxes: []uint64{f.inbox, archive}},
		"no mailbox at all":       {ID: a.ID, ReplaceMailboxes: true},
		"mailbox of someone else": {ID: a.ID, AddMailboxes: []uint64{f.mailbox(other, RoleInbox)}},
		"keyword":                 {ID: a.ID, FlagChange: FlagChange{AddKeywords: []string{"a b"}}},
	} {
		if failed, err := f.UpdateMessages(f.ctx, f.account, []Update{u}); err != nil || !errors.Is(failed[a.ID], ErrInvalid) {
			t.Errorf("%s: %v, %v", what, failed, err)
		}
	}
	if failed, err := f.UpdateMessages(f.ctx, f.account, []Update{{ID: a.ID, FlagChange: FlagChange{Add: Seen}, AddMailboxes: []uint64{archive}}}); err != nil || len(failed) != 0 {
		t.Errorf("nothing to change: %v, %v", failed, err)
	}
	if _, after := f.usage(f.account); after != before {
		t.Errorf("MODSEQ went from %d to %d without a change", before, after)
	}

	if gone, err := f.DestroyMessages(f.ctx, other, []uint64{a.ID}); err != nil || len(gone) != 0 {
		t.Errorf("another account destroyed %v, %v", gone, err)
	}
	if gone, err := f.DestroyMessages(f.ctx, f.account, []uint64{b.ID, a.ID, 999}); err != nil || !slices.Equal(gone, []uint64{a.ID, b.ID}) {
		t.Errorf("destroyed %v, %v", gone, err)
	}
	if used, _ := f.usage(f.account); used != 0 {
		t.Errorf("used %d bytes", used)
	}
	f.check()
}

func TestMailboxChanges(t *testing.T) {
	f := newFixture(t)
	add := func(m NewMailbox) uint64 {
		t.Helper()
		id, err := f.AddMailbox(f.ctx, f.account, m)
		if err != nil {
			t.Fatal(err)
		}
		return id
	}
	work := add(NewMailbox{Name: "Work", SortOrder: 5})
	project := add(NewMailbox{Name: "Project", Parent: work, NotSubscribed: true})
	name, order, subscribed, top := "Werk", uint32(7), true, uint64(0)
	if err := f.UpdateMailbox(f.ctx, f.account, work, MailboxUpdate{Name: &name, SortOrder: &order}); err != nil {
		t.Fatal(err)
	}
	if err := f.UpdateMailbox(f.ctx, f.account, project, MailboxUpdate{IsSubscribed: &subscribed}); err != nil {
		t.Fatal(err)
	}
	list, err := f.Mailboxes(f.ctx, f.account)
	if err != nil {
		t.Fatal(err)
	}
	find := func(id uint64) Mailbox {
		return list[slices.IndexFunc(list, func(m Mailbox) bool { return m.ID == id })]
	}
	if w, p := find(work), find(project); w.Name != "Werk" || w.SortOrder != 7 || !w.IsSubscribed || p.Parent != work || !p.IsSubscribed {
		t.Errorf("got %+v and %+v", w, p)
	}
	inbox, capitals, trash, slash, trashRole := "Inbox", "INBOX", "Trash", "a/b", RoleTrash
	for what, test := range map[string]struct {
		id   uint64
		u    MailboxUpdate
		want error
	}{
		"in itself":      {work, MailboxUpdate{Parent: &work}, ErrInvalid},
		"in its child":   {work, MailboxUpdate{Parent: &project}, ErrInvalid},
		"taken":          {work, MailboxUpdate{Name: &trash}, ErrExists},
		"the inbox":      {work, MailboxUpdate{Name: &inbox}, ErrExists},
		"as the inbox":   {work, MailboxUpdate{Name: &capitals}, ErrExists},
		"role taken":     {work, MailboxUpdate{Role: &trashRole}, ErrExists},
		"name":           {work, MailboxUpdate{Name: &slash}, ErrInvalid},
		"not there":      {9999, MailboxUpdate{Parent: &top}, ErrNotFound},
		"no such parent": {work, MailboxUpdate{Parent: &[]uint64{9999}[0]}, ErrInvalid},
	} {
		if err := f.UpdateMailbox(f.ctx, f.account, test.id, test.u); !errors.Is(err, test.want) {
			t.Errorf("%s: %v, want %v", what, err, test.want)
		}
	}

	if err := f.DestroyMailbox(f.ctx, f.account, work, true); !errors.Is(err, ErrHasChildren) {
		t.Errorf("with children: %v", err)
	}
	both, only := f.deliver("Subject: both\n\n"), f.deliver("Subject: only\n\n")
	if _, err := f.UpdateMessages(f.ctx, f.account, []Update{
		{ID: both.ID, AddMailboxes: []uint64{project}}, {ID: only.ID, ReplaceMailboxes: true, AddMailboxes: []uint64{project}},
	}); err != nil {
		t.Fatal(err)
	}
	if err := f.DestroyMailbox(f.ctx, f.account, project, false); !errors.Is(err, ErrHasMessages) {
		t.Errorf("with messages: %v", err)
	}
	if err := f.DestroyMailbox(f.ctx, f.account, project, true); err != nil {
		t.Fatal(err)
	}
	if left, err := f.Emails(f.ctx, f.account, []uint64{both.ID, only.ID}, false); err != nil || len(left) != 1 || !slices.Equal(left[both.ID].Mailboxes, []uint64{f.inbox}) {
		t.Errorf("left: %v, %v", left, err)
	}
	if err := f.DestroyMailbox(f.ctx, f.account, f.inbox, true); !errors.Is(err, ErrInvalid) {
		t.Errorf("the inbox: %v", err)
	}
	f.check()
}

// Any order of changes leaves everything right, and someone who follows the changes in
// small steps ends up with the same as someone who reads all.
func TestRandomChanges(t *testing.T) {
	for seed := range uint64(3) {
		t.Run(fmt.Sprint(seed), func(t *testing.T) { testRandomChanges(t, seed) })
	}
}

func testRandomChanges(t *testing.T, seed uint64) {
	f := newFixture(t)
	random := rand.New(rand.NewPCG(seed, 0))
	var mailboxes []uint64
	for _, m := range must(f.Mailboxes(f.ctx, f.account)) {
		mailboxes = append(mailboxes, m.ID)
	}
	var ids []uint64
	some := func(list []uint64, n int) []uint64 {
		var out []uint64
		for range random.IntN(n) + 1 {
			out = append(out, list[random.IntN(len(list))])
		}
		return out
	}
	// The followers know the objects and the MODSEQ they had.
	undeleted := false // a message can be new again
	known := map[Kind]map[uint64]bool{KindMessage: {}, KindMailbox: {}, KindThread: {}}
	states := map[Kind]State{}
	for kind := range known {
		states[kind] = State{}
	}
	follow := func(kind Kind, limit int) {
		for {
			c := must(f.Changes(f.ctx, f.account, kind, states[kind], limit))
			if n := len(c.Created) + len(c.Updated) + len(c.Destroyed); n > limit || c.More && n < limit {
				t.Fatalf("%d changes with a limit of %d", n, limit)
			}
			for _, id := range c.Created {
				if known[kind][id] && !(kind == KindMessage && undeleted) {
					t.Fatalf("%s %d is created twice", kind, id)
				}
				known[kind][id] = true
			}
			for _, id := range c.Updated {
				if !known[kind][id] {
					t.Fatalf("%s %d is updated and was never created", kind, id)
				}
			}
			for _, id := range c.Destroyed {
				delete(known[kind], id)
			}
			states[kind] = must(ParseState(c.State.String()))
			if !c.More {
				return
			}
		}
	}
	// And what a connection of IMAP knows of each mailbox.
	open := map[uint64]*follower{}
	for step := range 250 {
		switch n := random.IntN(10); {
		case n < 4 || len(ids) < 5:
			thread := random.IntN(8)
			added := must(f.AddMessage(f.ctx, f.account, NewMessage{
				Content:   f.spool(fmt.Sprintf("Subject: %d\r\nMessage-ID: <%d>\r\nReferences: <t%d>\r\n\r\n", thread, step, thread)),
				Mailboxes: some(mailboxes, 3), ReceivedAt: f.clock.Add(time.Duration(step) * time.Second), Flags: Flags(random.IntN(16)),
			}))
			ids = append(ids, added.ID)
		case n < 6:
			var updates []Update
			for _, id := range slices.Compact(slices.Sorted(slices.Values(some(ids, 6)))) {
				u := Update{ID: id, FlagChange: FlagChange{Add: Flags(random.IntN(16)), Remove: Flags(random.IntN(16))}, ReplaceFlags: random.IntN(3) == 0}
				if random.IntN(2) == 0 {
					u.AddMailboxes, u.ReplaceMailboxes = some(mailboxes, 3), random.IntN(2) == 0
				}
				if random.IntN(3) == 0 {
					u.RemoveMailboxes = some(mailboxes, 2)
				}
				updates = append(updates, u)
			}
			must(f.UpdateMessages(f.ctx, f.account, updates))
		case n < 7:
			must(f.DestroyMessages(f.ctx, f.account, some(ids, 3)))
		default:
			mailbox := mailboxes[random.IntN(len(mailboxes))]
			uids := uidset.Of(uidset.Range{First: 1 + random.Uint32N(30), Last: 31 + random.Uint32N(20)}, uidset.Range{First: 1, Last: 1 + random.Uint32N(5)})
			change := MailboxFlags{FlagChange: FlagChange{Add: Flags(random.IntN(16)), Remove: Flags(random.IntN(16))}, Replace: random.IntN(4) == 0}
			switch random.IntN(7) {
			case 0:
				must(f.ChangeMailboxFlags(f.ctx, f.account, mailbox, uids, change))
				undeleted = undeleted || change.Replace
			case 1, 2:
				change.AddDeleted = true
				must(f.ChangeMailboxFlags(f.ctx, f.account, mailbox, uids, change))
			case 3:
				must(f.ChangeMailboxFlags(f.ctx, f.account, mailbox, uids, MailboxFlags{RemoveDeleted: true}))
				undeleted = true
			case 4:
				if _, _, err := f.Expunge(f.ctx, f.account, mailbox, uids); err != nil {
					t.Fatal(err)
				}
			default:
				copied := must(f.CopyMessages(f.ctx, f.account, mailbox, uids, mailboxes[random.IntN(len(mailboxes))], random.IntN(2) == 0))
				if len(copied.From) != len(copied.To) || !slices.IsSorted(copied.From) || !slices.IsSorted(copied.To) {
					t.Fatalf("copied %d to %d", copied.From, copied.To)
				}
			}
		}
		mailbox := mailboxes[random.IntN(len(mailboxes))]
		if open[mailbox] == nil || random.IntN(10) == 0 {
			open[mailbox] = f.open(mailbox)
		}
		open[mailbox].look()
		if random.IntN(4) == 0 {
			follow(KindMessage, 1+random.IntN(5))
			follow(KindThread, 1+random.IntN(5))
			follow(KindMailbox, 1+random.IntN(5))
			undeleted = false
		}
	}
	f.check()
	var deleted int
	if err := f.db.QueryRow("SELECT COUNT(*) FROM deleted_messages").Scan(&deleted); err != nil || deleted == 0 {
		t.Errorf("%d messages with \\Deleted are left, %v", deleted, err)
	}
	for kind, query := range map[Kind]string{
		KindMessage: "SELECT id FROM messages", KindMailbox: "SELECT id FROM mailboxes", KindThread: "SELECT DISTINCT thread_id FROM messages",
	} {
		follow(kind, 3)
		rows := must(f.db.Query(query))
		var all []uint64
		if err := scanAll(rows, func() error {
			var id uint64
			err := rows.Scan(&id)
			all = append(all, id)
			return err
		}); err != nil {
			t.Fatal(err)
		}
		slices.Sort(all)
		if got := slices.Sorted(maps.Keys(known[kind])); !slices.Equal(got, all) {
			t.Errorf("%s: the follower knows %d, there are %d", kind, len(got), len(all))
		}
	}
}

func must[T any](v T, err error) T {
	if err != nil {
		panic(err)
	}
	return v
}

// TestEmailsNow compares messages that are read one by one with those that are read together.
func TestEmailsNow(t *testing.T) {
	f := newFixture(t)
	grace := f.addAccount("grace@example.com", 0)
	var many []uint64
	for i := range 250 {
		// Their IDs have more than three digits, so a list of them is longer than 1000 characters.
		must(f.db.ExecContext(f.ctx, "INSERT INTO mailboxes (id, account_id, name, uidvalidity, modseq, created_modseq) VALUES (?, ?, ?, 1, 1, 1)", 10_000+i, f.account, fmt.Sprintf("m%d", i)))
		many = append(many, uint64(10_000+i))
	}
	one, two, all := f.deliver("Subject: one\n\ntext\n"), f.deliver("Subject: two\n\n"), f.deliver("Subject: all\n\n")
	f.update(Update{ID: one.ID, FlagChange: FlagChange{Add: Seen, AddKeywords: []string{"a", "b"}}}, Update{ID: two.ID, AddMailboxes: many[:1]}, Update{ID: all.ID, AddMailboxes: many})
	now := must(f.State(f.ctx, f.account))
	for _, withContent := range []bool{false, true} {
		for what, id := range map[string]uint64{"in one mailbox": one.ID, "in two": two.ID, "in many": all.ID, "not there": 999} {
			want := must(f.Emails(f.ctx, f.account, []uint64{id}, withContent))
			state, got, err := f.EmailsNow(f.ctx, f.account, []uint64{id}, withContent)
			if err != nil || state != now || len(got) != len(want) || !reflect.DeepEqual(got, want) {
				t.Errorf("%s, content %v: %v %+v %v, want %+v", what, withContent, state, got, err, want)
			}
		}
		if state, got, err := f.EmailsNow(f.ctx, f.account, []uint64{one.ID, 999, all.ID}, withContent); err != nil || state != now || len(got) != 2 || len(got[all.ID].Mailboxes) != 251 {
			t.Errorf("together, content %v: %v %d %v", withContent, state, len(got), err)
		}
	}
	if _, got, err := f.EmailsNow(f.ctx, grace, []uint64{one.ID}, true); err != nil || len(got) != 0 {
		t.Errorf("a message of somebody else: %v %v", got, err)
	}
	if _, _, err := f.EmailsNow(f.ctx, 999, []uint64{one.ID}, true); !errors.Is(err, ErrNotFound) {
		t.Errorf("no account: %v", err)
	}
}

func TestChangesOfMailbox(t *testing.T) {
	f := newFixture(t)
	state := must(f.State(f.ctx, f.account))
	f.deliver("Subject: a\n\n")
	c := must(f.Changes(f.ctx, f.account, KindMailbox, state, 100))
	if !slices.Equal(c.Updated, []uint64{f.inbox}) || !c.CountsOnly || c.State != must(f.State(f.ctx, f.account)) {
		t.Errorf("after a message: %+v", c)
	}
	name := "Postvak IN"
	if err := f.UpdateMailbox(f.ctx, f.account, f.inbox, MailboxUpdate{Name: &name}); err != nil {
		t.Fatal(err)
	}
	if c := must(f.Changes(f.ctx, f.account, KindMailbox, state, 100)); !slices.Equal(c.Updated, []uint64{f.inbox}) || c.CountsOnly {
		t.Errorf("after a new name: %+v", c)
	}
	now := must(f.State(f.ctx, f.account))
	for kind := range changeQueries {
		if c := must(f.Changes(f.ctx, f.account, kind, now, 100)); !reflect.DeepEqual(c, Changes{State: now}) {
			t.Errorf("nothing changed in %v: %+v", kind, c)
		}
	}
	if _, err := f.Changes(f.ctx, f.account, KindMailbox, State{ModSeq: 999}, 100); !errors.Is(err, ErrInvalid) {
		t.Errorf("a state in the future: %v", err)
	}
}

func TestOpenBlob(t *testing.T) {
	f := newFixture(t)
	other := f.addAccount("grace@example.com", 0)
	open := func(account uint64, id blob.ID) string {
		file, err := f.OpenBlob(f.ctx, account, id)
		if errors.Is(err, ErrNotFound) {
			return "not found"
		}
		if err != nil {
			t.Fatal(err)
		}
		defer file.Close()
		return string(must(io.ReadAll(file)))
	}
	ref := must(f.Upload(f.ctx, f.account, f.spool("a file")))
	if mine, theirs := open(f.account, ref.ID), open(other, ref.ID); mine != "a file" || theirs != "not found" {
		t.Errorf("an upload: %q and %q", mine, theirs)
	}
	m := f.deliver("Subject: a\n\n")
	if mine, theirs := open(f.account, m.Blob.ID), open(other, m.Blob.ID); mine != "Subject: a\r\n\r\n" || theirs != "not found" {
		t.Errorf("a message: %q and %q", mine, theirs)
	}
	// After a day the upload is gone, and the message is not.
	f.clock = f.clock.Add(25 * time.Hour)
	must(f.RemoveUnusedBlobs(f.ctx))
	if upload, message := open(f.account, ref.ID), open(f.account, m.Blob.ID); upload != "not found" || message == "not found" {
		t.Errorf("after a day: %q and %q", upload, message)
	}
}

func TestLogin(t *testing.T) {
	f := newFixture(t)
	if account, _, err := f.Login(f.ctx, "ada", "example.com"); err != nil || account != f.account {
		t.Errorf("account %d, %v", account, err)
	}
	if _, _, err := f.Login(f.ctx, "nobody", "example.com"); !errors.Is(err, ErrNotFound) {
		t.Errorf("an unknown address: %v", err)
	}
}

func TestReadOldMessages(t *testing.T) {
	f := newFixture(t)
	f.deliver("Subject: Één\n\n")
	f.deliver("Subject: Twee\n\n")
	must(f.Upload(f.ctx, f.account, f.spool("not a message")))
	if _, err := f.db.Exec("UPDATE blobs SET content_version = 0, content = NULL"); err != nil {
		t.Fatal(err)
	}
	if _, err := f.db.Exec("UPDATE messages SET subject_text = '', base_subject = ''"); err != nil {
		t.Fatal(err)
	}
	found := func() int {
		return len(must(f.Query(f.ctx, f.account, Query{Filter: Condition{Subject: "een"}, Limit: 10})).IDs)
	}
	if found() != 0 {
		t.Fatal("found before it was read")
	}
	var after blob.ID
	for run := range 3 {
		var done bool
		var err error
		if after, done, err = f.ReadOldMessages(f.ctx, after); err != nil || done != (run > 0) {
			t.Fatalf("run %d: done %v, %v", run, done, err)
		}
	}
	if found() != 1 {
		t.Error("not found after it was read")
	}

	// One that crashes the server says which it is, so that the others can be read.
	if _, err := f.db.Exec("UPDATE blobs SET content_version = 0, content = NULL"); err != nil {
		t.Fatal(err)
	}
	if _, err := f.db.Exec("DELETE FROM finished_work"); err != nil {
		t.Fatal(err)
	}
	must(f.MovePendingBlobs(f.ctx, 1<<62))
	disk := f.blobs
	f.blobs = crashes{disk}
	seen := map[blob.ID]bool{}
	after = blob.ID{}
	for range 2 {
		var err error
		var crash *group.Crash
		if after, _, err = f.ReadOldMessages(f.ctx, after); !errors.As(err, &crash) {
			t.Fatalf("a crash: %v", err)
		}
		seen[after] = true
	}
	if _, done, err := f.ReadOldMessages(f.ctx, after); !done || err != nil || len(seen) != 2 {
		t.Errorf("after %d messages: %v, %v", len(seen), done, err)
	}
	f.blobs = disk
}

// ReadBlobs reads the blobs of a store of files ahead, and opens the others as OpenBlobs does.
func TestReadBlobs(t *testing.T) {
	f := newFixture(t)
	var (
		ids  []blob.ID
		want []string
	)
	for i := range 5 {
		m := f.deliver(fmt.Sprintf("Subject: %d\n\nhello\n", i))
		ids = append(ids, m.Blob.ID)
		want = append(want, fmt.Sprintf("Subject: %d\r\n\r\nhello\r\n", i))
	}
	// Small ones wait in the database first.
	must(f.MovePendingBlobs(f.ctx, 1<<62))
	// One twice, and one that is not there.
	ids = append(ids, ids[0], blob.ID{1})
	want = append(want, want[0], "not found")
	b := f.ReadBlobs(ids)
	defer b.Close()
	_, ahead := f.blobs.(inOrder)
	for i, id := range ids {
		if i == 1 {
			// Not every blob has to be opened.
			continue
		}
		file, err := b.Open(f.ctx, id)
		got := "not found"
		if err == nil {
			got = string(must(io.ReadAll(file)))
			file.Close()
		} else if !errors.Is(err, blob.ErrNotFound) {
			t.Fatal(err)
		}
		if got != want[i] {
			t.Errorf("%d: %q, want %q", i, got, want[i])
		}
		if i == 0 && ahead && len(b.read) != 4 {
			t.Errorf("read ahead: %d", len(b.read))
		}
	}
}
