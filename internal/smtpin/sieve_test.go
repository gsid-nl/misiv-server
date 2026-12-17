// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

package smtpin

import (
	"log/slog"
	"slices"
	"strings"
	"testing"

	"github.com/gsid-nl/misiv-server/internal/sievefilter"
	"github.com/gsid-nl/misiv-server/internal/store"
)

const graceScript = `require ["fileinto", "mailbox", "imap4flags", "editheader", "copy", "reject"];
if header :contains "subject" "list" { fileinto :create "Lists/IETF"; stop; }
if header :contains "subject" "drop" { discard; stop; }
if header :contains "subject" "bounce" { reject "No thanks"; stop; }
if header :contains "subject" "pass" { redirect "carol@example.net"; stop; }
if header :contains "subject" "edit" { addheader "X-Sieve" "edited"; redirect :copy "dave@example.net"; stop; }
addflag "\\Flagged";
`

func TestSieve(t *testing.T) {
	f, q := forwarding(t, func(o *Options) {
		o.Sieve = &sievefilter.Filter{Store: o.Store, Hostname: o.Hostname, Log: slog.New(slog.NewTextHandler(t.Output(), nil))}
	})
	ctx := t.Context()
	id, err := f.store.AddSieveScript(ctx, f.grace, "main", []byte(graceScript))
	if err != nil {
		t.Fatal(err)
	}
	if err := f.store.ActivateSieveScript(ctx, f.grace, id); err != nil {
		t.Fatal(err)
	}
	f.dns["example.org"] = []string{"v=spf1 ip4:127.0.0.1 -all"}
	c := f.connect()
	message := func(subject string) string {
		return "From: Ada <ada@example.org>\r\nSubject: " + subject + "\r\n\r\nhello\r\n"
	}

	c.send(message("plain"), "250", "grace@example.com")
	inbox, err := f.store.MailboxByRole(ctx, f.grace, store.RoleInbox)
	if err != nil {
		t.Fatal(err)
	}
	list, err := f.store.MailboxMessages(ctx, f.grace, inbox, store.AllUIDs, false, store.FlagsOnly, 10)
	if err != nil || len(list) != 1 || list[0].Flags != store.Flagged {
		t.Errorf("plain: %+v %v", list, err)
	}

	c.send(message("a list message"), "250", "grace@example.com")
	mailboxes, err := f.store.Mailboxes(ctx, f.grace)
	if err != nil {
		t.Fatal(err)
	}
	i := slices.IndexFunc(mailboxes, func(m store.Mailbox) bool { return m.Name == "IETF" })
	if i < 0 || mailboxes[i].Total != 1 || !slices.ContainsFunc(mailboxes, func(m store.Mailbox) bool { return m.Name == "Lists" && m.ID == mailboxes[i].Parent }) {
		t.Errorf("Lists/IETF: %+v", mailboxes)
	}

	c.send(message("drop it"), "250", "grace@example.com")
	c.send(message("bounce it"), "550 5.7.1 No thanks", "grace@example.com")
	if n := len(f.messages(f.grace, store.RoleInbox)); n != 1 {
		t.Errorf("%d in the inbox", n)
	}

	c.send(message("pass it on"), "250", "grace@example.com")
	if d, content := f.next(q); len(d.Recipients) != 1 || d.Recipients[0].Address != "carol@example.net" ||
		!strings.Contains(content, "Delivered-To: grace@example.com\r\n") || !strings.Contains(content, "Subject: pass it on") {
		t.Errorf("redirect %+v\n%s", d, content)
	}

	c.send(message("edit it"), "250", "grace@example.com")
	got := f.messages(f.grace, store.RoleInbox)
	if len(got) != 2 || !strings.HasPrefix(got[1], "Return-Path: <ada@example.org>\r\nX-Sieve: edited\r\n") {
		t.Errorf("edited %q", got)
	}
	if d, content := f.next(q); len(d.Recipients) != 1 || d.Recipients[0].Address != "dave@example.net" || !strings.Contains(content, "X-Sieve: edited\r\n") ||
		strings.Contains(content, "Return-Path") {
		t.Errorf("redirect of the edited one %+v\n%s", d, content)
	}

	// With another recipient the sender hears nothing, and gets a report later.
	c.send(message("bounce this"), "250", "grace@example.com", "ada@example.com")
	var actions int
	if err := f.db.QueryRow("SELECT COUNT(*) FROM sieve_actions WHERE account_id = ?", f.grace).Scan(&actions); err != nil || actions != 1 {
		t.Errorf("actions %d %v", actions, err)
	}
	if n := len(f.messages(f.grace, store.RoleInbox)); n != 2 {
		t.Errorf("%d in the inbox", n)
	}
}
