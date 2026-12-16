// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

package imap

import (
	"fmt"
	"io"
	"log/slog"
	"maps"
	"slices"
	"strings"
	"testing"

	"github.com/gsid-nl/misiv-server/internal/store"
)

// Of a large FETCH several parts are made at the same time. The answer must be the same as
// that about one message after the other.
func TestFetchAhead(t *testing.T) {
	before := maps.Clone(fetchAtOnce)
	t.Cleanup(func() { maps.Copy(fetchAtOnce, before) })
	for detail := range fetchAtOnce {
		fetchAtOnce[detail] = 3
	}
	item := simpleItems["PREVIEW"]
	t.Cleanup(func() { simpleItems["PREVIEW"] = item })
	simpleItems["PREVIEW"] = itemWithBug(item, 35)

	f := newFixture(t, func(s *server) { s.Log = slog.New(slog.DiscardHandler) })
	var last store.Added
	for i := range 60 {
		lines := i
		if i%9 == 4 {
			// More than what may wait for its turn.
			lines = 5000
		}
		last = f.deliver(fmt.Sprintf("Subject: Message %d\n\n", i) + strings.Repeat(strings.Repeat("x", 70)+"\n", lines))
	}
	c := f.logIn()
	c.open("INBOX")
	c.ok(`STORE 5,17:19 +FLAGS.SILENT (\Deleted \Flagged)`)
	for _, items := range []string{
		"(UID FLAGS)", "(FLAGS RFC822.SIZE)", "(ENVELOPE BODYSTRUCTURE)", "(UID BODY.PEEK[])", "(BODY.PEEK[HEADER.FIELDS (SUBJECT)])", "(BODY.PEEK[1]<100.1000> FLAGS)",
		"BINARY.PEEK[1]", "BODY[TEXT]",
	} {
		all := c.ok("FETCH 1:* " + items)
		var each []string
		for i := range 60 {
			each = append(each, c.ok(fmt.Sprintf("FETCH %d %s", i+1, items))...)
		}
		if items == "BODY[TEXT]" {
			// The first time it tells of \Seen too.
			for i := range all {
				if !strings.Contains(all[i], `\Seen`) {
					t.Errorf("%d is not \\Seen: %.50q", i+1, all[i])
				}
			}
			all = c.ok("FETCH 1:* " + items)
		}
		if !slices.Equal(all, each) {
			t.Errorf("%s: %d lines together, and %d one by one", items, len(all), len(each))
		}
	}

	// With several commands at once the answers come in their order.
	c.send("B1 FETCH 1:* (UID)\r\nB2 FETCH 1:* (BODY.PEEK[])\r\nB3 FETCH 4 (UID)\r\n")
	if got := c.answer("B1"); len(got) != 61 || got[59] != "* 60 FETCH (UID 60)" {
		t.Errorf("B1: %d lines", len(got))
	}
	if got := c.answer("B2"); len(got) != 61 {
		t.Errorf("B2: %d lines", len(got))
	}
	if got := c.answer("B3"); len(got) != 2 || got[0] != "* 4 FETCH (UID 4)" {
		t.Errorf("B3: %q", got)
	}

	// Who goes away halfway leaves nothing behind.
	for range 3 {
		gone := f.logIn()
		gone.open("INBOX")
		gone.send(strings.Repeat("C FETCH 1:* (BODY.PEEK[])\r\n", 20))
		io.CopyN(io.Discard, gone.r, 1000)
		gone.conn.Close()
	}

	// One that cannot be read does not keep the others away.
	if _, err := f.db.Exec("DELETE FROM pending_blobs WHERE hash = (SELECT blob_hash FROM messages WHERE id = ?)", last.ID); err != nil {
		t.Fatal(err)
	}
	if got := c.do("FETCH 1:* BODY.PEEK[HEADER]"); len(got) != 60 || !strings.HasPrefix(got[59], "NO [SERVERBUG]") {
		t.Errorf("with one that is gone: %d lines, and %q", len(got), got[len(got)-1])
	}

	// A bug ends one connection, and not the server.
	other := f.logIn()
	other.open("INBOX")
	other.send("D FETCH 1:* PREVIEW\r\n")
	if _, err := io.Copy(io.Discard, other.r); err != nil {
		t.Error(err)
	}
	c.ok("FETCH 1:* FLAGS")
	for range cap(f.server.helpers) {
		// All of them are free again, also after the connections that went away.
		f.server.helpers <- struct{}{}
	}
}

// itemWithBug gives the item, with a bug that shows with one message.
func itemWithBug(i item, seq uint32) item {
	write := i.write
	i.write = func(m *fetched) error {
		if m.seq == seq {
			panic("a bug")
		}
		return write(m)
	}
	return i
}
