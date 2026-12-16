// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

package imap

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/gsid-nl/misiv-server/internal/store"
)

// hears reads lines that come without a command. Nothing else may come, which a command after
// it shows.
func (c *client) hears(want ...string) {
	c.t.Helper()
	for _, w := range want {
		if got := strings.ReplaceAll(c.line(), "\r\n", "\n"); got != w {
			c.t.Fatalf("got %q, not %q", got, w)
		}
	}
	c.expect("CAPABILITY", c.ok("CAPABILITY")[0], "OK")
}

func (f *fixture) archive() uint64 {
	f.t.Helper()
	id, err := f.store.MailboxByRole(f.ctx, f.ada, store.RoleArchive)
	if err != nil {
		f.t.Fatal(err)
	}
	return id
}

func TestNotify(t *testing.T) {
	f := newFixture(t, nil)
	f.deliver("Subject: one\n\n")
	archive := f.archive()
	c, other := f.logIn(), f.logIn()
	if got := c.ok("CAPABILITY"); !strings.Contains(got[0], " NOTIFY ") {
		t.Errorf("got %q", got)
	}
	c.open("INBOX")
	other.open("INBOX")
	validity := strings.TrimSuffix(strings.Split(c.ok("STATUS Archive (UIDVALIDITY)")[0], "UIDVALIDITY ")[1], ")")
	status := func(messages, next, unseen int) string {
		return fmt.Sprintf("* STATUS \"Archive\" (MESSAGES %d UIDNEXT %d UIDVALIDITY %s UNSEEN %d)", messages, next, validity, unseen)
	}
	f.deliver("Subject: two\n\n")
	// What happened before is told first, and then the status of the others.
	c.expect("NOTIFY SET STATUS (selected (MessageNew (FLAGS BODY.PEEK[HEADER.FIELDS (SUBJECT)]) MessageExpunge FlagChange))"+
		" (mailboxes (Archive Nowhere) (MessageNew MessageExpunge FlagChange)) (personal (MailboxName SubscriptionChange))",
		"* 2 EXISTS", status(0, 1, 0), "OK")

	// The open mailbox.
	f.deliver("Subject: three\n\n")
	c.hears("* 3 EXISTS", "* 3 FETCH (UID 3 FLAGS () BODY[HEADER.FIELDS (SUBJECT)] {18}\nSubject: three\n\n)")
	other.ok(`STORE 1 +FLAGS (\Seen \Deleted)`)
	c.hears(`* 1 FETCH (UID 1 FLAGS (\Seen \Deleted))`)
	other.ok("EXPUNGE")
	c.hears("* 1 EXPUNGE")

	// Another one.
	f.deliverTo(archive, "Subject: four\n\n")
	c.hears(status(1, 2, 1))
	other.ok("SELECT Archive")
	other.ok(`STORE 1 +FLAGS (\Seen)`)
	c.hears(status(1, 2, 0))
	other.ok(`STORE 1 +FLAGS (\Flagged)`) // which shows nowhere in it
	other.ok(`STORE 1 +FLAGS (\Deleted)`)
	other.ok("EXPUNGE")
	c.hears(status(0, 2, 0))

	// The mailboxes themselves.
	other.ok("CREATE New/In")
	c.hears(`* LIST (\HasChildren \Subscribed) "/" "New"`, `* LIST (\HasNoChildren \Subscribed) "/" "New/In"`)
	other.ok("UNSUBSCRIBE New/In")
	c.hears(`* LIST (\HasNoChildren) "/" "New/In"`)
	other.ok("RENAME New Old")
	c.hears(`* LIST (\HasChildren \Subscribed) "/" "Old" ("OLDNAME" ("New"))`)
	other.ok("DELETE Old/In")
	c.hears(`* LIST (\NonExistent) "/" "Old/In"`, `* LIST (\HasNoChildren \Subscribed) "/" "Old"`)

	// What the client does itself it knows.
	c.ok("CREATE Mine")
	c.hears()
	c.expect("APPEND INBOX {4+}\r\nA: b", "* 3 EXISTS", "OK")
	c.expect("COPY 1 INBOX", "* 4 EXISTS", "OK")
	c.expect("COPY 1 Archive", "OK")
	c.hears()
	c.expect(`STORE 1 +FLAGS (\Deleted)`, `* 1 FETCH (FLAGS (\Deleted))`, "OK")
	c.hears()

	// IDLE tells the same.
	c.send("a IDLE\r\n")
	c.read("+ ")
	f.deliverTo(archive, "Subject: five\n\n")
	c.read(status(2, 4, 2))
	f.deliver("Subject: six\n\n")
	c.read("* 5 EXISTS")
	c.read("* 5 FETCH (UID 6 ")
	c.send("DONE\r\n")
	c.read("a OK")

	// With MODSEQ any flag counts.
	c.ok("ENABLE CONDSTORE")
	other.ok("NOOP")
	other.ok(`STORE 1:* +FLAGS (\Flagged)`)
	if line := c.line(); !strings.HasPrefix(line, strings.TrimSuffix(status(2, 4, 2), ")")+" HIGHESTMODSEQ ") {
		t.Errorf("got %q", line)
	}

	// Another mailbox is open, and the first one is one of the others.
	c.ok("NOTIFY SET (selected (MessageNew MessageExpunge)) (subtree INBOX (MessageNew MessageExpunge))")
	c.ok("SELECT Archive")
	f.deliver("Subject: seven\n\n")
	if line := c.line(); !strings.HasPrefix(line, `* STATUS "INBOX" (MESSAGES 6 UIDNEXT 8 `) {
		t.Errorf("got %q", line)
	}
	f.deliverTo(archive, "Subject: eight\n\n")
	c.hears("* 3 EXISTS")
	other.ok(`STORE 1 -FLAGS (\Flagged)`)
	c.hears()
	c.ok("CLOSE")
	f.deliver("Subject: nine\n\n")
	if line := c.line(); !strings.HasPrefix(line, `* STATUS "INBOX" (MESSAGES 7 UIDNEXT 9 `) {
		t.Errorf("got %q", line)
	}
}

func TestNotifyDelayed(t *testing.T) {
	f := newFixture(t, nil)
	f.deliver("Subject: one\n\n")
	f.deliver("Subject: two\n\n")
	c, other := f.logIn(), f.logIn()
	c.open("INBOX")
	other.open("INBOX")
	c.ok("NOTIFY SET (selected-delayed (MessageNew MessageExpunge))")
	other.ok(`STORE 1 +FLAGS (\Deleted)`)
	other.ok("EXPUNGE")
	f.deliver("Subject: three\n\n")
	c.read("* 3 EXISTS")
	c.expect("FETCH 2 UID", "* 2 FETCH (UID 2)", "OK")
	c.expect("NOOP", "* 1 EXPUNGE", "OK")

	// Nothing at all, like a photograph.
	c.ok("NOTIFY NONE")
	f.deliver("Subject: four\n\n")
	other.ok(`STORE 1 +FLAGS (\Deleted)`)
	other.ok("EXPUNGE")
	c.expect("NOOP", "OK")
	c.expect("SEARCH ALL", "* SEARCH 1 2", "OK")
	c.expect("FETCH 2 UID", "* 2 FETCH (UID 3)", "OK")
	c.expect("STORE 2 +FLAGS (\\Deleted)", "* 2 FETCH (FLAGS (\\Deleted))", "OK")
	c.send("a IDLE\r\n")
	c.read("+ ")
	f.deliver("Subject: five\n\n")
	c.send("DONE\r\n")
	c.read("a OK")
	// Until the client removes something itself, or wants to hear again.
	c.expect("EXPUNGE", "* 2 EXPUNGE", "* 1 EXPUNGE", "* 2 EXISTS", "OK")
	f.deliver("Subject: six\n\n")
	c.expect("NOOP", "OK")
	c.expect("NOTIFY SET (selected (MessageNew MessageExpunge))", "* 3 EXISTS", "OK")
}

func TestNotifyWrong(t *testing.T) {
	f := newFixture(t, func(s *server) { s.commandTimeout = 2 * time.Second })
	c := f.logIn()
	for command, want := range map[string]string{
		"":                             "BAD",
		"SET":                          "BAD",
		"SET ()":                       "BAD",
		"NONE SET":                     "BAD",
		"SET (selected)":               "BAD",
		"SET (selected (MessageNew))":  "BAD",
		"SET (personal (FlagChange))":  "BAD",
		"SET (selected (MailboxName))": "BAD",
		"SET (other (MessageNew MessageExpunge))":                    "BAD",
		"SET (selected NONE) (selected-delayed NONE)":                "BAD",
		"SET (personal (MessageNew (UID) MessageExpunge))":           "BAD",
		"SET (personal (AnnotationChange))":                          "NO [BADEVENT (MessageNew MessageExpunge FlagChange MailboxName SubscriptionChange)]",
		"SET (mailboxes (" + strings.Repeat("a ", 1001) + "a) NONE)": "NO [NOTIFICATIONOVERFLOW]",
	} {
		c.expect("NOTIFY "+command, want)
	}
	// As the examples of the RFC write it.
	c.ok("NOTIFY SET STATUS (selected MessageNew (uid body.peek[header.fields (from to subject)]) MessageExpunge) (subtree Lists MessageNew MessageExpunge)")
	c.ok("NOTIFY SET (selected NONE) (subscribed (SubscriptionChange)) (inboxes (MailboxName))")
	// Listening is not doing something.
	c.read("* BYE [UNAVAILABLE] Nothing came in for too long")
}
