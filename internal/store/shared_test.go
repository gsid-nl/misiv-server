// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

package store

import (
	"fmt"
	"testing"
	"time"

	"github.com/gsid-nl/misiv-server/internal/address"
	"github.com/gsid-nl/misiv-server/internal/bayes"
)

// teacher has the filters learn from messages of accounts.
type teacher struct {
	*fixture
	n int
}

// teach has an account put messages in Junk, and gives examples of other mail of it.
func (f *teacher) teach(account uint64, spam, ham int) {
	f.t.Helper()
	for i := range spam + ham {
		f.n++
		text := hamText(f.n)
		if i < spam {
			text = spamText(f.n)
		}
		f.lesson(account, text, i < spam, i >= spam)
	}
	f.learnAll(false)
}

func (f *teacher) lesson(account uint64, text string, spam, example bool) {
	f.t.Helper()
	ref := f.put(text)
	if _, err := f.db.Exec("INSERT INTO spam_lessons (account_id, blob_hash, is_spam, is_example, created_at) VALUES (?, ?, ?, ?, ?)", account, ref.ID[:], spam, example, f.clock); err != nil {
		f.t.Fatal(err)
	}
}

func (f *teacher) shared() (c bayes.Counts) {
	f.t.Helper()
	if err := f.db.QueryRow("SELECT COALESCE(SUM(spam), 0), COALESCE(SUM(ham), 0) FROM spam_words WHERE account_id = 0 AND word = 0").Scan(&c.Spam, &c.Ham); err != nil {
		f.t.Fatal(err)
	}
	return c
}

func TestSharedFilter(t *testing.T) {
	f := &teacher{fixture: newFixture(t)}
	var accounts []uint64
	for i := range 6 {
		accounts = append(accounts, f.addAccount(fmt.Sprintf("teacher%d@example.com", i), 0))
	}
	all := Route{Accounts: append([]uint64{f.account}, accounts...)}
	for _, account := range accounts[:4] {
		f.teach(account, 25, 45)
	}
	// Four people are not enough, whatever they say.
	if got := f.shared(); got != (bayes.Counts{Spam: 80, Ham: 160}) {
		t.Errorf("learned from four: %+v", got)
	}
	if a := f.arrive(all, spamText(1000)); len(a.Junk) != 0 {
		t.Errorf("with four: %v", a.Junk)
	}
	f.teach(accounts[4], 30, 50)
	if got := f.shared(); got != (bayes.Counts{Spam: 106, Ham: 210}) {
		t.Errorf("learned from five: %+v", got)
	}
	// Now there is room for more of the others, up to a quarter of all.
	f.teach(accounts[0], 10, 0)
	if got := f.shared(); got != (bayes.Counts{Spam: 114, Ham: 210}) {
		t.Errorf("learned more from the first: %+v", got)
	}
	// It does not look all the time whether there is enough.
	if a := f.arrive(all, spamText(1001)); len(a.Junk) != 0 {
		t.Errorf("at once: %v", a.Junk)
	}
	f.clock = f.clock.Add(sharedFor)
	a := f.arrive(all, spamText(1002))
	if len(a.Junk) != len(all.Accounts) || a.Junk[f.account] < bayes.Sure {
		t.Errorf("spam: %v", a.Junk)
	}
	for what, to := range map[string]Route{
		"somebody here wrote it": {Accounts: all.Accounts, Trusted: true},
		"nobody has it":          {Forwards: []Forward{{}}},
	} {
		if a := f.arrive(to, spamText(1003), forwarded("eve@example.org", 0)); len(a.Junk) != 0 {
			t.Errorf("%s: %v", what, a.Junk)
		}
	}
	if a := f.arrive(all, hamText(1004)); len(a.Junk) != 0 {
		t.Errorf("other mail: %v", a.Junk)
	}

	// Who does not agree is right, for their own mail.
	for i := range 20 {
		f.lesson(f.account, fmt.Sprintf("Subject: Other things\r\n\r\nThis is what one person calls spam number%d\r\n", i), true, false)
		f.lesson(f.account, spamText(2000+i), false, true)
	}
	f.learnAll(false)
	to := f.route("ada@example.com")
	to.Add(f.route("teacher5@example.com"))
	if a := f.arrive(to, spamText(1005)); len(to.Taught) != 1 || len(a.Junk) != 1 || a.Junk[accounts[5]] < bayes.Sure {
		t.Errorf("taught %v, junk for %v", to.Taught, a.Junk)
	}
}

// What others say has to be more certain than what somebody taught their own filter.
func TestSharedFilterIsStrict(t *testing.T) {
	f := newFixture(t)
	taught := f.addAccount("bob@example.com", 0)
	words := []uint64{0}
	for word := range uint64(12) {
		words = append(words, word+1)
	}
	doubt, younger := 0, 0
	for spam := 80; spam < 200; spam += 5 {
		for _, account := range []uint64{everybody, taught} {
			for _, word := range words {
				c := bayes.Counts{Spam: uint32(spam), Ham: 50}
				if word == 0 {
					c = bayes.Counts{Spam: 200, Ham: 200}
				}
				if _, err := f.db.Exec("INSERT INTO spam_words (account_id, word, spam, ham, learned_on) VALUES (?, ?, ?, ?, ?)"+
					f.dialect.OnDuplicate("account_id, word", "spam = VALUES(spam), ham = VALUES(ham), learned_on = VALUES(learned_on)"), account, word, c.Spam, c.Ham, f.clock); err != nil {
					t.Fatal(err)
				}
			}
		}
		for account, limit := range map[uint64]float64{f.account: bayes.Sure, taught: bayes.Spam} {
			is, _, score, err := f.score(f.ctx, account, true, words, nil, false)
			if err != nil || is != (score >= limit) {
				t.Errorf("%d of 200 spam: account %d has %f: %v, %v", spam, account, score, is, err)
			}
			if score >= bayes.Spam && score < bayes.Sure {
				doubt++
			}
			// From a young domain it needs less.
			young, _, same, err := f.score(f.ctx, account, true, words, nil, true)
			if err != nil || same != score || young != (score >= limit-bayes.Young) {
				t.Errorf("%d of 200 spam, from a young domain: account %d has %f: %v, %v", spam, account, same, young, err)
			}
			if young && !is {
				younger++
			}
		}
	}
	if doubt < 2 {
		t.Error("no score was in between")
	}
	if younger == 0 {
		t.Error("no message was spam only for coming from a young domain")
	}
}

func (f *fixture) route(addr string) Route {
	f.t.Helper()
	r, err := f.Route(f.ctx, f.address(addr), 0, false)
	if err != nil {
		f.t.Fatal(err)
	}
	return r
}

// What was learned long ago counts for less, and words that are not used any more go.
func TestSharedFilterForgets(t *testing.T) {
	f := &teacher{fixture: newFixture(t)}
	f.teach(f.account, 2, 3)
	words := f.count("SELECT COUNT(*) FROM spam_words WHERE account_id = 0")
	if _, err := f.db.Exec("UPDATE spam_words SET ham = ? WHERE account_id = 0 AND word = 0", mostShared-1); err != nil {
		t.Fatal(err)
	}
	f.teach(f.account, 0, 1)
	if got := f.shared(); got != (bayes.Counts{Spam: 2, Ham: mostShared / 2}) {
		t.Errorf("it has %+v", got)
	}
	if n := f.count("SELECT COUNT(*) FROM spam_words WHERE account_id = 0"); n >= words {
		t.Errorf("%d words, and there were %d", n, words)
	}
	if n := f.count("SELECT COUNT(*) FROM spam_words WHERE account_id = 0 AND spam = 0 AND ham = 0"); n != 0 {
		t.Errorf("%d words say nothing", n)
	}
	if n := f.count("SELECT COUNT(*) FROM spam_learned WHERE account_id = 0"); n != 0 {
		t.Errorf("%d messages can still be taken back", n)
	}
	if n := f.count("SELECT ham FROM spam_shares WHERE account_id = ?", f.account); n != 2 {
		t.Errorf("the share of the account is %d", n)
	}
	// Its own filter keeps it all.
	if got := f.learnAll(false); got != (bayes.Counts{Spam: 2, Ham: 4}) {
		t.Errorf("the own filter has %+v", got)
	}
}

// Whoever takes a message out of Junk does not have to do that with the next one.
func TestTrustAfterJunk(t *testing.T) {
	f := newFixture(t)
	junk := f.mailbox(f.account, RoleJunk)
	trusts := func(when string, want bool) {
		t.Helper()
		if got, err := f.trusts(f.ctx, f.account, address.Address{Local: "GRACE", Domain: "example.org"}); err != nil || got != want {
			t.Errorf("%s: %v, %v", when, got, err)
		}
	}
	id := f.add(f.account, f.put("From: Grace <Grace@Example.ORG>\r\n\r\nHello\r\n"), junk)
	nobody := f.add(f.account, f.put("Subject: without an author\r\n\r\nx\r\n"), junk)
	f.learnAll(false)
	trusts("in Junk", false)
	f.update(Update{ID: id, ReplaceMailboxes: true, AddMailboxes: []uint64{f.inbox}}, Update{ID: nobody, ReplaceMailboxes: true, AddMailboxes: []uint64{f.inbox}})
	f.learnAll(false)
	trusts("taken out", true)
	if n := f.count("SELECT COUNT(*) FROM written_to"); n != 1 {
		t.Errorf("%d authors are trusted", n)
	}
	f.update(Update{ID: id, ReplaceMailboxes: true, AddMailboxes: []uint64{junk}})
	f.learnAll(false)
	trusts("put back", false)
	// An example is not what somebody said.
	f.clock = f.clock.Add(time.Hour)
	tch := &teacher{fixture: f, n: 100}
	tch.teach(f.account, 0, 1)
	trusts("read", false)
	f.check()
}
