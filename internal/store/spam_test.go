// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

package store

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/gsid-nl/misiv-server/internal/bayes"
	"github.com/gsid-nl/misiv-server/internal/blob"
	"github.com/gsid-nl/misiv-server/internal/group"
	"github.com/gsid-nl/misiv-server/internal/uidset"
)

// spamText and hamText are messages that look like others of their kind.
func spamText(n int) string {
	return fmt.Sprintf("From: Winner <win%d@prize.example>\r\nSubject: Claim your prize\r\n\r\nCongratulations lucky winner, claim your million dollars prize today, limited casino bonus offer number%d\r\n", n, n)
}

func hamText(n int) string {
	return fmt.Sprintf("From: Grace <grace@example.org>\r\nSubject: The meeting of week %d\r\n\r\nHello Ada, can you send the minutes of our meeting about the compiler project before lunch, see page%d\r\n", n, n)
}

func (f *fixture) arrive(to Route, body string, forwards ...NewOutgoing) Arrival {
	f.t.Helper()
	arrival, err := f.Deliver(f.ctx, to, RoleInbox, f.spool(body), f.clock, forwards)
	if err != nil {
		f.t.Fatal(err)
	}
	return arrival
}

func (f *fixture) update(updates ...Update) {
	f.t.Helper()
	if failed, err := f.UpdateMessages(f.ctx, f.account, updates); err != nil || len(failed) > 0 {
		f.t.Fatal(failed, err)
	}
}

// learn has the filters learn all there is, and gives the totals of the account.
func (f *fixture) learnAll(tell bool) bayes.Counts {
	f.t.Helper()
	for {
		learned, err := f.Learn(f.ctx, tell)
		if err != nil {
			f.t.Fatal(err)
		}
		if learned == LearnedNothing {
			break
		}
	}
	var c bayes.Counts
	if err := f.db.QueryRow("SELECT COALESCE(SUM(spam), 0), COALESCE(SUM(ham), 0) FROM spam_words WHERE account_id = ? AND word = 0", f.account).Scan(&c.Spam, &c.Ham); err != nil {
		f.t.Fatal(err)
	}
	return c
}

// unreadable is a blob store of which the disk is broken.
type unreadable struct{ blob.Store }

func (unreadable) Open(context.Context, blob.ID) (blob.File, error) { return nil, errors.New("broken") }

// crashes is a blob store with messages that nothing can read without a crash.
type crashes struct{ blob.Store }

type crashingFile struct{ blob.File }

func (c crashes) Open(ctx context.Context, id blob.ID) (blob.File, error) {
	f, err := c.Store.Open(ctx, id)
	return crashingFile{f}, err
}

func (crashingFile) Read([]byte) (int, error) { panic("a bug") }

func (crashingFile) ReadAt([]byte, int64) (int, error) { panic("a bug") }

// Mail that came from another server has spam in Junk already: the filter learns from it, and from
// mail that was read elsewhere as examples of what is no spam.
func TestLearnFromJunk(t *testing.T) {
	f := newFixture(t)
	junk, archive := f.mailbox(f.account, RoleJunk), f.mailbox(f.account, RoleArchive)
	for i := range 12 {
		f.add(f.account, f.put(spamText(i)), junk)
	}
	for i := range 30 {
		if _, err := f.AddMessage(f.ctx, f.account, NewMessage{Blob: f.put(hamText(i)), Mailboxes: []uint64{archive}, ReceivedAt: f.clock, Flags: Seen}); err != nil {
			t.Fatal(err)
		}
	}
	// Not read: it says nothing.
	f.add(f.account, f.put(hamText(99)), f.inbox)
	if n, err := f.LearnFromJunk(f.ctx, f.account, 10); err != nil || n != 10 {
		t.Fatalf("took %d, want the newest 10 (%v)", n, err)
	}
	if n, err := f.LearnFromJunk(f.ctx, f.account, 10); err != nil || n != 2 {
		t.Fatalf("took %d again, want the 2 that were left (%v)", n, err)
	}
	if got, want := f.learnAll(false), (bayes.Counts{Spam: 12, Ham: 30}); got != want {
		t.Errorf("learned %+v, want %+v", got, want)
	}
	if n, err := f.LearnFromJunk(f.ctx, f.account, 10); err != nil || n != 0 {
		t.Errorf("took %d after it learned all, want 0 (%v)", n, err)
	}
	var filters bool
	if err := f.db.QueryRow("SELECT filters_spam FROM accounts WHERE id = ?", f.account).Scan(&filters); err != nil || !filters {
		t.Errorf("the filter is not used after it learned enough (%v)", err)
	}
}

func TestLearnFromMoves(t *testing.T) {
	f := newFixture(t)
	junk, trash, archive := f.mailbox(f.account, RoleJunk), f.mailbox(f.account, RoleTrash), f.mailbox(f.account, RoleArchive)
	first := f.add(f.account, f.put(spamText(1)), f.inbox)
	move := func(id uint64, to ...uint64) {
		t.Helper()
		f.update(Update{ID: id, ReplaceMailboxes: true, AddMailboxes: to})
	}
	expect := func(what string, want bayes.Counts) {
		t.Helper()
		if got := f.learnAll(false); got != want {
			t.Errorf("%s: learned %+v, want %+v", what, got, want)
		}
	}
	expect("nothing was moved", bayes.Counts{})
	move(first, archive)
	expect("to another mailbox", bayes.Counts{})
	move(first, junk)
	expect("to Junk", bayes.Counts{Spam: 1})
	move(first, f.inbox)
	expect("and back", bayes.Counts{Ham: 1})
	move(first, junk)
	move(first, trash)
	expect("to Junk and then to the trash", bayes.Counts{Spam: 1})
	move(first, junk)
	expect("from the trash to Junk once more", bayes.Counts{Spam: 1})
	move(first, junk, f.inbox)
	expect("also in the inbox", bayes.Counts{Spam: 1})
	move(first, f.inbox)
	expect("only in the inbox", bayes.Counts{Ham: 1})
	var wrong int
	if err := f.db.QueryRow("SELECT COUNT(*) FROM spam_words WHERE account_id = ? AND (spam <> 0 OR ham <> 1)", f.account).Scan(&wrong); err != nil || wrong != 0 {
		t.Errorf("%d words have another count than the message (%v)", wrong, err)
	}

	// The same over IMAP: with MOVE, and with COPY and \Deleted.
	f.add(f.account, f.put(spamText(2)), f.inbox)
	uids := func(mailbox uint64) uidset.Set {
		list := f.list(f.account, mailbox)
		return uidset.Of(uidset.Range{First: list[len(list)-1].UID, Last: list[len(list)-1].UID})
	}
	if _, err := f.CopyMessages(f.ctx, f.account, f.inbox, uids(f.inbox), junk, true); err != nil {
		t.Fatal(err)
	}
	expect("MOVE to Junk", bayes.Counts{Spam: 1, Ham: 1})
	from := uids(junk)
	if _, err := f.CopyMessages(f.ctx, f.account, junk, from, f.inbox, false); err != nil {
		t.Fatal(err)
	}
	expect("COPY out of Junk", bayes.Counts{Spam: 1, Ham: 1})
	if _, err := f.ChangeMailboxFlags(f.ctx, f.account, junk, from, MailboxFlags{AddDeleted: true}); err != nil {
		t.Fatal(err)
	}
	expect("and then deleted there", bayes.Counts{Ham: 2})

	// What is gone before it is learned is no problem, and neither is what came in Junk by itself.
	third := f.add(f.account, f.put(spamText(3)), junk)
	expect("delivered to Junk", bayes.Counts{Ham: 2})
	move(third, f.inbox)
	if _, err := f.db.Exec("DELETE FROM pending_blobs"); err != nil {
		t.Fatal(err)
	}
	if err := f.blobs.Delete(f.ctx, f.put(spamText(3)).ID); err != nil {
		t.Fatal(err)
	}
	expect("without its bytes", bayes.Counts{Ham: 2})

	// One that cannot be read is tried for a day.
	fourth := f.add(f.account, f.put(spamText(4)), f.inbox)
	disk := f.blobs
	f.blobs = unreadable{disk}
	move(fourth, junk)
	if learned, err := f.Learn(f.ctx, false); learned != LearnedNothing || err == nil {
		t.Errorf("learned from one that cannot be read: %v, %v", learned, err)
	}
	f.clock = f.clock.Add(25 * time.Hour)
	expect("a day later", bayes.Counts{Ham: 2})

	// One that crashes the filter would do that again, so the others do not wait for it.
	f.blobs = disk
	fifth, sixth := f.add(f.account, f.put(spamText(5)), f.inbox), f.add(f.account, f.put(spamText(6)), f.inbox)
	move(fifth, junk)
	move(sixth, junk)
	f.blobs = crashes{disk}
	var crash *group.Crash
	if learned, err := f.Learn(f.ctx, false); learned != LearnedSpam || !errors.As(err, &crash) {
		t.Errorf("learned from one that crashes the filter: %v, %v", learned, err)
	}
	f.blobs = disk
	expect("the next one", bayes.Counts{Spam: 1, Ham: 2})
	f.check()
}

func TestFilter(t *testing.T) {
	f := newFixture(t)
	junk := f.mailbox(f.account, RoleJunk)
	grace := f.addAccount("grace@example.com", 0)
	f.forward("ada@example.com", "ada@example.net")
	if err := f.KeepForwarded(f.ctx, f.address("ada@example.com"), true); err != nil {
		t.Fatal(err)
	}
	route := func() Route {
		t.Helper()
		r, err := f.Route(f.ctx, f.address("ada@example.com"), 0, false)
		if err != nil {
			t.Fatal(err)
		}
		other, err := f.Route(f.ctx, f.address("grace@example.com"), 0, false)
		if err != nil {
			t.Fatal(err)
		}
		r.Add(other)
		return r
	}
	var spam []uint64
	for i := range 120 {
		f.add(f.account, f.put(hamText(i)), f.inbox)
	}
	for i := range 12 {
		spam = append(spam, f.add(f.account, f.put(spamText(i)), f.inbox))
	}
	// Half of the good mail was read. Only that is an example.
	var read []Update
	for _, m := range f.list(f.account, f.inbox)[:60] {
		read = append(read, Update{ID: m.ID, FlagChange: FlagChange{Add: Seen}})
	}
	f.update(read...)
	for i, id := range spam {
		if i == 9 {
			if r := route(); len(r.Taught) != 0 {
				t.Error("the filter works after 9 messages")
			}
		}
		f.update(Update{ID: id, ReplaceMailboxes: true, AddMailboxes: []uint64{junk}})
		f.learnAll(false)
	}
	if got := f.learnAll(false); got != (bayes.Counts{Spam: 12, Ham: 50}) {
		t.Errorf("learned %+v", got)
	}
	to := route()
	if len(to.Taught) != 1 || to.Taught[0] != f.account || len(to.Accounts) != 2 {
		t.Fatalf("the route is %+v", to)
	}

	before := len(f.list(f.account, junk))
	out := forwarded("eve@example.org", 0)
	out.ForwardedFor = "ada@example.com"
	if a := f.arrive(to, spamText(100), out); len(a.Junk) != 1 || a.Junk[f.account] < bayes.Spam || len(a.Due) != 0 {
		t.Errorf("spam: %+v", a)
	}
	if n := len(f.list(f.account, junk)); n != before+1 {
		t.Errorf("%d messages came in Junk", n-before)
	}
	// Before the queue folder it is judged the same.
	for body, want := range map[string]int{spamText(100): 1, hamText(200): 0} {
		got, scores, err := f.Judge(f.ctx, to, RoleInbox, f.spool(body))
		if err != nil || len(got) != want || want == 1 && got[f.account] < bayes.Spam {
			t.Errorf("judged %v, %v", got, err)
		}
		// The score is there also when it is not spam, for the log.
		if score, ok := scores[f.account]; !ok || want == 1 && score != got[f.account] || want == 0 && score >= bayes.Spam {
			t.Errorf("scores %v for %v", scores, got)
		}
	}
	if got, scores, err := f.Judge(f.ctx, to, RoleSent, f.spool(spamText(100))); err != nil || len(got) != 0 || len(scores) != 0 {
		t.Errorf("judged for Sent: %v, %v, %v", got, scores, err)
	}
	if n := len(f.list(grace, f.mailbox(grace, RoleInbox))); n != 1 {
		t.Errorf("another account, which learned nothing, has %d in its inbox", n)
	}
	// Somebody that this account wrote to can write what they like, and so can a colleague of theirs,
	// but not at a domain where anybody can have an address.
	f.send(NewOutgoing{Account: f.account, Content: f.spool("hello"), Sender: "ada@example.com",
		Recipients: []NewRecipient{{Address: f.address("win100@prize.example")}, {Address: f.address("win100@gmail.com")}}})
	for author, junk := range map[string]int{
		"win100@prize.example": 0, "win101@prize.example": 0, "win101@prizes.example": 1, "win100@gmail.com": 0, "win101@gmail.com": 1,
	} {
		to.Author = f.address(author)
		if a := f.arrive(to, spamText(100), out); len(a.Junk) != junk || len(a.Due) != 1-junk {
			t.Errorf("from %s: %+v", author, a)
		}
	}
	to = route()
	for _, body := range []string{hamText(200), "Subject: x\r\n\r\nSomething else that nobody has ever seen before\r\n"} {
		if a := f.arrive(to, body, out); len(a.Junk) != 0 || len(a.Due) != 1 {
			t.Errorf("%q: %+v", body, a)
		}
	}
	// It was wrong: after some of those it learns that this is no spam.
	for i := range 12 {
		f.update(Update{ID: spam[i], ReplaceMailboxes: true, AddMailboxes: []uint64{f.inbox}})
	}
	if got := f.learnAll(false); got != (bayes.Counts{Ham: 62}) {
		t.Errorf("after all came back: %+v", got)
	}
	if a := f.arrive(to, spamText(101)); len(a.Junk) != 0 {
		t.Errorf("after all came back: %+v", a)
	}
	f.check()
}

func TestTellLesson(t *testing.T) {
	f := newFixture(t)
	junk := f.mailbox(f.account, RoleJunk)
	for i := range 3 {
		f.update(Update{ID: f.add(f.account, f.put(hamText(i)), f.inbox), FlagChange: FlagChange{Add: Seen}})
	}
	id := f.add(f.account, f.put(spamText(1)), f.inbox)
	f.update(Update{ID: id, ReplaceMailboxes: true, AddMailboxes: []uint64{junk}})
	if got := f.learnAll(true); got != (bayes.Counts{Spam: 1, Ham: 3}) {
		t.Fatalf("learned %+v", got)
	}
	failed := errors.New("away")
	if told, err := f.TellLesson(f.ctx, func(Lesson) error { return failed }); told || !errors.Is(err, failed) {
		t.Errorf("%v, %v", told, err)
	}
	var heard []string
	for {
		told, err := f.TellLesson(f.ctx, func(l Lesson) error {
			b, err := io.ReadAll(l.Content)
			if int64(len(b)) != l.Size {
				t.Errorf("%d bytes, and it says %d", len(b), l.Size)
			}
			heard = append(heard, fmt.Sprintf("%s %t %t", l.Account, l.Spam, strings.Contains(string(b), "Claim your prize")))
			return err
		})
		if err != nil {
			t.Fatal(err)
		}
		if !told {
			break
		}
	}
	// Not of the examples, which nobody said anything about.
	if len(heard) != 1 || heard[0] != "ada@example.com true true" {
		t.Errorf("told %q", heard)
	}
	var left int
	if err := f.db.QueryRow("SELECT COUNT(*) FROM spam_lessons").Scan(&left); err != nil || left != 0 {
		t.Errorf("%d lessons are left (%v)", left, err)
	}
}
