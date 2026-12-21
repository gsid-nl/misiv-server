// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

package worker

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gsid-nl/misiv-server/internal/address"
	"github.com/gsid-nl/misiv-server/internal/blob"
	"github.com/gsid-nl/misiv-server/internal/changes"
	"github.com/gsid-nl/misiv-server/internal/message"
	"github.com/gsid-nl/misiv-server/internal/outbox"
	"github.com/gsid-nl/misiv-server/internal/queueworker"
	"github.com/gsid-nl/misiv-server/internal/sievefilter"
	"github.com/gsid-nl/misiv-server/internal/store"
	"github.com/gsid-nl/misiv-server/internal/testblobs"
	"github.com/gsid-nl/misiv-server/internal/testdb"
)

const actionsScript = `require ["vacation", "reject", "enotify", "fcc", "mailbox"];
if header :contains "subject" "away" { vacation :days 1 :subject "Gone" :fcc "Sent" "I am gone."; }
if header :contains "subject" "refuse" { reject "Not wanted"; }
if header :contains "subject" "tell" { notify :message "News" "mailto:alerts@example.org?subject=Alert"; }
`

func TestSieveActions(t *testing.T) {
	ctx := context.Background()
	database := testdb.New(t)
	disk := testblobs.New(t, database, t.TempDir())
	spooler, err := blob.NewSpooler(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	s := store.New(database, disk, changes.NewHub())
	if err := s.AddDomain(ctx, "example.com"); err != nil {
		t.Fatal(err)
	}
	log := slog.New(slog.NewTextHandler(t.Output(), nil))
	out := outbox.New(outbox.Options{Hostname: "mail.example.com", Store: s, Queue: noQueue{}, Spooler: spooler, Log: log})
	defer out.Close()
	through, err := queueworker.NewThrough(filepath.Join(t.TempDir(), "queue"), s, out, log)
	if err != nil {
		t.Fatal(err)
	}
	// It can still be making its next log file when the test ends.
	t.Cleanup(func() { through.Dir.Close() })
	ada, _ := address.Parse("ada@example.com")
	account, err := s.AddAccount(ctx, store.NewAccount{Address: ada, Name: "Ada"})
	if err != nil {
		t.Fatal(err)
	}
	id, err := s.AddSieveScript(ctx, account, "main", []byte(actionsScript))
	if err != nil {
		t.Fatal(err)
	}
	if err := s.ActivateSieveScript(ctx, account, id); err != nil {
		t.Fatal(err)
	}
	filter := &sievefilter.Filter{Store: s, Hostname: "mail.example.com", Log: log}
	a := sieveActions{s, out, spooler, filter, log}

	sent := uint64(0)
	// deliver gives what is sent after a message came in: the recipient, and the message.
	deliver := func(sender, subject string) (to string, text string) {
		t.Helper()
		spool := spooler.New(1 << 20)
		defer spool.Close()
		fmt.Fprintf(spool, "Return-Path: <%s>\r\nFrom: <%s>\r\nTo: <ada@example.com>\r\nMessage-ID: <%d@example.org>\r\nSubject: %s\r\n\r\nHello\r\n", sender, sender, sent, subject)
		route, err := s.Route(ctx, ada, 0, false)
		if err != nil {
			t.Fatal(err)
		}
		header, bodyStart, err := message.ReadHeader(spool.Reader())
		if err != nil {
			t.Fatal(err)
		}
		if _, err := filter.Run(ctx, &route, sievefilter.Message{Content: spool.Reader(), Size: spool.Size(), Header: header, BodyStart: bodyStart, Sender: sender, Received: time.Now()}); err != nil {
			t.Fatal(err)
		}
		if _, err := s.Deliver(ctx, route, store.RoleInbox, spool, time.Now(), nil); err != nil {
			t.Fatal(err)
		}
		if err := a.run(ctx); err != nil {
			t.Fatal(err)
		}
		list, err := s.Deliveries(ctx, []uint64{sent + 1, sent + 2})
		if err != nil || len(list) > 1 {
			t.Fatal(list, err)
		}
		if len(list) == 0 {
			return "", ""
		}
		sent = list[0].ID
		if list[0].Sender != "" {
			t.Errorf("it has a sender: %q", list[0].Sender)
		}
		file, err := s.OpenKnownBlob(ctx, list[0].Blob)
		if err != nil {
			t.Fatal(err)
		}
		defer file.Close()
		content, _ := io.ReadAll(file)
		return list[0].Recipients[0].Address, list[0].Header + string(content)
	}
	contains := func(what, text string, parts ...string) {
		t.Helper()
		for _, p := range parts {
			if !strings.Contains(text, p) {
				t.Errorf("%s: no %q in\n%s", what, p, text)
			}
		}
	}

	to, text := deliver("bob@example.org", "I am away?")
	if to != "bob@example.org" {
		t.Fatalf("the answer went to %q", to)
	}
	contains("vacation", text, "\r\nSubject: Gone\r\n", "\r\nAuto-Submitted: auto-replied\r\n", "\r\nIn-Reply-To: <0@example.org>\r\n", "\r\n\r\nI am gone.")
	if to, _ := deliver("bob@example.org", "still away?"); to != "" {
		t.Errorf("a second answer went to %s", to)
	}
	sentBox, err := s.MailboxByRole(ctx, account, store.RoleSent)
	if err != nil {
		t.Fatal(err)
	}
	if list, err := s.MailboxMessages(ctx, account, sentBox, store.AllUIDs, false, store.FlagsOnly, 10); err != nil || len(list) != 1 || list[0].Flags != store.Seen {
		t.Errorf("fcc %+v %v", list, err)
	}

	to, text = deliver("carol@example.org", "refuse this")
	if to != "carol@example.org" {
		t.Fatalf("the report went to %q", to)
	}
	contains("reject", text, "multipart/report; report-type=disposition-notification", "Not wanted", "Final-Recipient: rfc822; ada@example.com",
		"Disposition: automatic-action/MDN-sent-automatically; deleted", "Subject: refuse this")
	if to, _ := deliver("", "refuse this bounce"); to != "" {
		t.Errorf("a bounce was refused to %s", to)
	}

	to, text = deliver("dave@example.org", "tell me")
	if to != "alerts@example.org" {
		t.Fatalf("the notification went to %q", to)
	}
	contains("notify", text, "\r\nSubject: Alert\r\n", "\r\nAuto-Submitted: auto-notified\r\n", "\r\n\r\nNews")
}
