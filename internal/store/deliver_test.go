// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

package store

import (
	"fmt"
	"math/rand/v2"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"
)

// TestDeliverTogether delivers the same messages to some accounts together and to others one by
// one. Afterwards these have to have the same in the database.
func TestDeliverTogether(t *testing.T) {
	f := newFixture(t)
	random := rand.New(rand.NewPCG(5, 6))
	pick := func(list ...string) string { return list[random.IntN(len(list))] }
	const people = 6
	var together, alone []uint64
	for i := range people {
		together = append(together, f.addAccount(fmt.Sprintf("a%d@example.com", i), 0))
		alone = append(alone, f.addAccount(fmt.Sprintf("b%d@example.com", i), 0))
	}
	// One of them has no Junk.
	if _, err := f.db.Exec("UPDATE mailboxes SET role = NULL WHERE account_id IN (?, ?) AND role = 'junk'", together[2], alone[2]); err != nil {
		t.Fatal(err)
	}
	var sent []string
	for n := range 60 {
		// Some answer others, which not everybody has.
		var b strings.Builder
		subject := pick("lunch", "plan", "")
		if len(sent) > 0 && random.IntN(2) == 0 {
			fmt.Fprintf(&b, "References: <%s> <%s>\n", sent[random.IntN(len(sent))], sent[random.IntN(len(sent))])
			subject = "Re: " + subject
		}
		if random.IntN(5) > 0 {
			id := fmt.Sprintf("m%d@example.org", n)
			sent = append(sent, id)
			fmt.Fprintf(&b, "Message-ID: <%s>\n", id)
		}
		fmt.Fprintf(&b, "Subject: %s\nFrom: ada@example.com\n\n%s\n", subject, strings.Repeat("text ", random.IntN(30)))
		role := pick(RoleInbox, RoleInbox, RoleJunk)
		at := f.clock.Add(time.Duration(n) * time.Minute)
		var to []uint64
		for _, i := range random.Perm(people)[:2+random.IntN(people-1)] {
			to = append(to, together[i])
			if _, err := f.Deliver(f.ctx, Route{Accounts: []uint64{alone[i]}}, role, f.spool(b.String()), at, nil); err != nil {
				t.Fatal(err)
			}
		}
		if _, err := f.Deliver(f.ctx, Route{Accounts: to}, role, f.spool(b.String()), at, nil); err != nil {
			t.Fatal(err)
		}
		// What is read counts in another way for the next one in the thread.
		if i := random.IntN(people); random.IntN(3) == 0 {
			for _, account := range []uint64{together[i], alone[i]} {
				var id uint64
				if err := f.db.QueryRow("SELECT COALESCE(MAX(id), 0) FROM messages WHERE account_id = ?", account).Scan(&id); err != nil {
					t.Fatal(err)
				}
				if id > 0 {
					if _, err := f.UpdateMessages(f.ctx, account, []Update{{ID: id, FlagChange: FlagChange{Add: Seen}}}); err != nil {
						t.Fatal(err)
					}
				}
			}
		}
	}
	f.check()

	dump := func(account uint64) []string {
		var list []string
		for _, query := range []string{
			"SELECT CONCAT_WS(' ', modseq, used_bytes) FROM accounts WHERE id = ?",
			`SELECT CONCAT_WS(' ', name, role, uidnext, counts_modseq, modseq, total, unseen, total_threads, unseen_threads, deleted, not_seen, bytes)
				FROM mailboxes WHERE account_id = ? ORDER BY name`,
			`SELECT CONCAT_WS(' ', b.name, i.uid, i.modseq, i.thread_id, i.received_at, i.flags, i.keywords, HEX(m.blob_hash), m.size, m.received_at, m.flags,
				m.keywords, m.created_modseq, m.modseq, m.thread_id, m.subject_text, m.base_subject, m.from_text, HEX(m.reply_ids))
				FROM messages m JOIN mailbox_messages i ON i.message_id = m.id JOIN mailboxes b ON b.id = i.mailbox_id WHERE m.account_id = ? ORDER BY m.id`,
			"SELECT CONCAT_WS(' ', HEX(ref), thread_id) FROM thread_refs WHERE account_id = ? ORDER BY ref, thread_id",
		} {
			if f.dialect.Postgres() {
				query = regexp.MustCompile(`HEX\(([\w.]+)\)`).ReplaceAllString(query, "ENCODE($1, 'hex')")
			}
			rows, err := f.db.Query(query, account)
			if err != nil {
				t.Fatal(err)
			}
			if err := scanAll(rows, func() error {
				var line string
				err := rows.Scan(&line)
				list = append(list, line)
				return err
			}); err != nil {
				t.Fatal(err)
			}
		}
		return list
	}
	for i := range people {
		got, want := dump(together[i]), dump(alone[i])
		if len(want) < 50 {
			t.Errorf("only %d rows to compare", len(want))
		}
		if !slices.Equal(got, want) {
			for n := range min(len(got), len(want)) {
				if got[n] != want[n] {
					t.Errorf("account %d has\n%s\nand not\n%s", i, got[n], want[n])
					break
				}
			}
			t.Errorf("account %d has %d rows, not %d", i, len(got), len(want))
		}
	}
}

// TestDeliverToMany has more accounts than go in one statement.
func TestDeliverToMany(t *testing.T) {
	f := newFixture(t)
	accounts := []uint64{f.account}
	for i := range 30 {
		accounts = append(accounts, f.addAccount(fmt.Sprintf("u%d@example.com", i), 0))
	}
	// 50 references make that 100 accounts, and this much text in To about 10.
	var b strings.Builder
	b.WriteString("Subject: for many\nMessage-ID: <1@example.org>\nTo: ")
	for i := range 20_000 {
		fmt.Fprintf(&b, "person%d@example.org,\n ", i)
	}
	b.WriteString("last@example.org\n\nHello\n")
	if _, err := f.Deliver(f.ctx, Route{Accounts: accounts}, RoleInbox, f.spool(b.String()), f.clock, nil); err != nil {
		t.Fatal(err)
	}
	for _, account := range accounts {
		if list := f.list(account, f.mailbox(account, RoleInbox)); len(list) != 1 {
			t.Errorf("account %d has %d messages", account, len(list))
		}
	}
	f.check()
}
