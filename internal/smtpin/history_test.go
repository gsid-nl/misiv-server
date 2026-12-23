// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

package smtpin

import (
	"fmt"
	"strings"
	"testing"

	"github.com/gsid-nl/misiv-server/internal/blocklist"
	"github.com/gsid-nl/misiv-server/internal/spamhistory"
	"github.com/gsid-nl/misiv-server/internal/store"
	"github.com/gsid-nl/misiv-server/internal/testdns"
)

// history gives what the spam history has, one line per message.
func historyNoted() []string {
	var got []string
	for _, h := range spamhistory.Take() {
		var to []string
		for _, t := range h.To {
			to = append(to, t.Address+" "+t.Outcome)
		}
		got = append(got, fmt.Sprintf("%s from %s (%s, %q) %q: %s [%s] to %s", h.Outcome, h.MailFrom, h.Author, h.AuthorName, h.Subject, h.IP,
			strings.Join(h.Reasons, "; "), strings.Join(to, ", ")))
	}
	return got
}

func TestSpamHistory(t *testing.T) {
	spamhistory.Take()
	f := newFixture(t, func(o *Options) {
		listed(blocklist.Listing{List: "junk.example"})(o)
		o.SpamHistory = true
		o.DNS = withNames{testdns.Records{"mail.example.org": {"127.0.0.1"}}, map[string][]string{"127.0.0.1": {"mail.example.org."}}}
	})
	c := f.connect()
	c.send(hello, "250", "ada@example.com", "grace@example.com")
	list := spamhistory.Take()
	if len(list) != 1 {
		t.Fatalf("%d in the spam history", len(list))
	}
	h := list[0]
	if h.LogID == "" || h.Duration <= 0 || h.Size == 0 || h.SPF == "" || h.TLS != "" || h.Host != "mail.example.org" {
		t.Errorf("got %+v", h)
	}
	spamhistory.Note(h)
	want := `junk from ada@example.org (ada@example.org, "Ada") "hello": 127.0.0.1 [blocklist junk.example] to ada@example.com junk, grace@example.com junk`
	if got := historyNoted(); len(got) != 1 || got[0] != want {
		t.Errorf("got %q, expected %q", got, want)
	}

	// A message that is refused, and one that does not come.
	c.send("Subject: no From\r\n\r\nhello\r\n", "550 5.6.0", "ada@example.com")
	c.do("MAIL FROM:<ada@example.org>", "250")
	c.do("RCPT TO:<nobody@example.com>", "550 5.1.1")
	c.do("RSET", "250")
	want = `refused from ada@example.org (, "") "no From": 127.0.0.1 [The message must have one From field with one valid address] to ada@example.com refused`
	if got := historyNoted(); len(got) != 1 || got[0] != want {
		t.Errorf("got %q, expected %q", got, want)
	}
}

func TestSpamHistoryRefused(t *testing.T) {
	spamhistory.Take()
	f := newFixture(t, func(o *Options) {
		listed(blocklist.Listing{List: "bl.example", Reason: "https://bl.example/127.0.0.1", Refuse: true})(o)
		o.SpamHistory = true
	})
	c := f.connect()
	c.do("MAIL FROM:<ada@example.org>", "250")
	c.do("RCPT TO:<ada@example.com>", "550 5.7.1")
	c.do("RCPT TO:<grace@example.com>", "550 5.7.1")
	c.do("RSET", "250")
	want := `refused from ada@example.org (, "") "": 127.0.0.1 [127.0.0.1 is on the blocklist bl.example: https://bl.example/127.0.0.1] to ada@example.com refused, grace@example.com refused`
	if got := historyNoted(); len(got) != 1 || got[0] != want {
		t.Errorf("got %q, expected %q", got, want)
	}
}

func TestSpamHistoryOff(t *testing.T) {
	spamhistory.Take()
	f := newFixture(t, nil)
	c := f.connect()
	c.send(hello, "250", "ada@example.com")
	if got := historyNoted(); len(got) != 0 {
		t.Errorf("got %q", got)
	}
	if in := f.messages(f.ada, store.RoleInbox); len(in) != 1 {
		t.Errorf("%d in the inbox", len(in))
	}
}
