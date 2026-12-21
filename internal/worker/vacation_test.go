// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

package worker

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"log/slog"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/gsid-nl/misiv-server/internal/address"
	"github.com/gsid-nl/misiv-server/internal/blob"
	"github.com/gsid-nl/misiv-server/internal/changes"
	"github.com/gsid-nl/misiv-server/internal/message"
	"github.com/gsid-nl/misiv-server/internal/outbox"
	"github.com/gsid-nl/misiv-server/internal/queueworker"
	"github.com/gsid-nl/misiv-server/internal/store"
	"github.com/gsid-nl/misiv-server/internal/testblobs"
	"github.com/gsid-nl/misiv-server/internal/testdb"
)

func TestAnswersTo(t *testing.T) {
	for fields, want := range map[string]string{
		"Return-Path: <bob@example.org>\r\n":                                                  "bob@example.org",
		"Return-Path: <bob@example.org>\r\nAuto-Submitted: no\r\nPrecedence: first-class\r\n": "bob@example.org",
		"Return-Path: <>\r\n": "",
		"Received: by a\r\nReturn-Path: <bob@example.org>\r\n": "",
		"Subject: x\r\n": "",
		"Return-Path: <bob@example.org>\r\nAuto-Submitted: auto-replied (vacation)\r\n":          "",
		"Return-Path: <bob@example.org>\r\nAuto-Submitted: auto-generated; type=x\r\n":           "",
		"Return-Path: <bob@example.org>\r\nauto-submitted: No; x=y\r\n":                          "bob@example.org",
		"Return-Path: <bob@example.org>\r\nPrecedence: Bulk\r\n":                                 "",
		"Return-Path: <bob@example.org>\r\nList-Id: Friends <f.example.org>\r\n":                 "",
		"Return-Path: <bob@example.org>\r\nList-Unsubscribe: <https://example.org/u>\r\n":        "",
		"Return-Path: <bob@example.org>\r\nX-Auto-Response-Suppress: DR, OOF, AutoReply\r\n":     "",
		"Return-Path: <bob@example.org>\r\nX-Auto-Response-Suppress: RN, NRN\r\n":                "bob@example.org",
		"Return-Path: <MAILER-DAEMON@example.org>\r\n":                                           "",
		"Return-Path: <owner-friends@example.org>\r\n":                                           "",
		"Return-Path: <friends-request@example.org>\r\n":                                         "",
		"Return-Path: <bounces+12-ab@example.org>\r\n":                                           "",
		"Return-Path: <no-reply@example.org>\r\n":                                                "",
		"Return-Path: <do_not_reply.shop@example.org>\r\n":                                       "",
		"Return-Path: <nora@example.org>\r\n":                                                    "nora@example.org",
		"Return-Path: <bob>\r\n":                                                                 "",
		"Return-Path: <bob@example.org>\r\nTo: " + strings.Repeat("a@example.com, ", 9) + "\r\n": "bob@example.org",
	} {
		header, err := message.ParseHeader(strings.NewReader(fields + "\r\n"))
		if err != nil {
			t.Fatal(err)
		}
		got, ok := answersTo(header)
		if !ok {
			got = ""
		}
		if got != want {
			t.Errorf("%q: %q, want %q", fields, got, want)
		}
	}
}

type noQueue struct{}

func (noQueue) Add(context.Context, []store.Due) error { return nil }

func TestAnswer(t *testing.T) {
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
	out := outbox.New(outbox.Options{Hostname: "mail.example.com", Store: s, Queue: noQueue{}, Spooler: spooler, Log: log, RecipientsPerHour: 7})
	defer out.Close()
	through, err := queueworker.NewThrough(filepath.Join(t.TempDir(), "queue"), s, out, log)
	if err != nil {
		t.Fatal(err)
	}
	// It can still be making its next log file when the test ends.
	t.Cleanup(func() { through.Dir.Close() })
	ada, _ := address.Parse("ada@example.com")
	account, err := s.AddAccount(ctx, store.NewAccount{Address: ada, Name: "Ada, of course"})
	if err != nil {
		t.Fatal(err)
	}
	a := answerer{s, out, spooler, log}
	// deliver gives what is sent after a message came in: the recipient, and the message.
	sent := uint64(0)
	deliver := func(sender, fields string) (to string, c *message.Content, text string) {
		t.Helper()
		spool := spooler.New(1 << 20)
		defer spool.Close()
		fmt.Fprintf(spool, "Return-Path: <%s>\r\n%s\r\nHello\r\n", sender, strings.ReplaceAll(fields, "\n", "\r\n"))
		route, err := s.Route(ctx, ada, 0, false)
		if err != nil {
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
			return "", nil, ""
		}
		sent = list[0].ID
		if list[0].Sender != "" {
			t.Errorf("the answer has a sender: %q", list[0].Sender)
		}
		file, err := s.OpenKnownBlob(ctx, list[0].Blob)
		if err != nil {
			t.Fatal(err)
		}
		defer file.Close()
		content, _ := io.ReadAll(file)
		whole := list[0].Header + string(content)
		if c, err = message.Parse(strings.NewReader(whole)); err != nil {
			t.Fatal(err)
		}
		return list[0].Recipients[0].Address, c, whole
	}
	set := func(v store.Vacation) {
		t.Helper()
		v.Enabled = true
		if err := s.SetVacation(ctx, account, v); err != nil {
			t.Fatal(err)
		}
	}
	const toAda = "To: Ada <ada+news@example.com>\n"

	if to, _, _ := deliver("bob@example.org", toAda); to != "" {
		t.Errorf("not away, and %s had an answer", to)
	}
	subject, text, html := "Weg tot maandag, café", "Ik ben er niet.\nAda", "<p>Ik ben er <b>niet</b>.</p>"
	set(store.Vacation{Subject: &subject, Text: &text, HTML: &html})
	to, c, whole := deliver("bob@example.org", "From: Bob <other@example.org>\nCc: ADA+News@example.com\nMessage-ID: <2@example.org>\nReferences: <0@example.org> <1@example.org>\nSubject: Hi\n")
	if to != "bob@example.org" {
		t.Fatalf("the answer goes to %q", to)
	}
	if *c.Subject != subject || len(c.From) != 1 || c.From[0] != (message.Address{Name: "Ada, of course", Email: "ADA+News@example.com"}) || c.To[0].Email != "bob@example.org" ||
		!slices.Equal(c.InReplyTo, []string{"2@example.org"}) || !slices.Equal(c.References, []string{"0@example.org", "1@example.org", "2@example.org"}) {
		t.Errorf("header: %s", whole)
	}
	for _, field := range []string{"\r\nAuto-Submitted: auto-replied\r\n", "\r\nX-Auto-Response-Suppress: All\r\n", "\r\nDate: ", "\r\nMessage-ID: <"} {
		if !strings.Contains("\r\n"+whole, field) {
			t.Errorf("no %q in %s", field, whole)
		}
	}
	part := func(p *message.Part) string {
		text, err := p.Text(bytes.NewReader([]byte(whole)), 1<<20)
		if err != nil {
			t.Fatal(err)
		}
		return strings.TrimSpace(strings.ReplaceAll(text, "\r\n", "\n"))
	}
	if c.Body.Type != "multipart/alternative" || len(c.Body.Parts) != 2 || part(c.Body.Parts[0]) != text || part(c.Body.Parts[1]) != html {
		t.Errorf("body: %s", whole)
	}

	// Once, and not to oneself, to who wrote to a list, or to who does not exist.
	for sender, fields := range map[string]string{
		"bob@example.org": toAda, "ada@example.com": toAda, "ada+me@example.com": toAda, "carol@example.org": "To: list@example.org\n", "nobody@example.com": toAda, "": toAda,
		"dave@example.org": toAda + "Precedence: list\n",
	} {
		if to, _, _ := deliver(sender, fields); to != "" {
			t.Errorf("%q with %q: %s had an answer", sender, fields, to)
		}
	}

	// What is not given the server makes.
	set(store.Vacation{HTML: &html})
	if _, c, whole = deliver("bob@example.org", toAda+"Subject: =?utf-8?q?caf=C3=A9?=\nIn-Reply-To: <1@example.org>\nMessage-ID: <3@example.org>\n"); *c.Subject != "Auto: café" ||
		!slices.Equal(c.References, []string{"1@example.org", "3@example.org"}) || part(c.Body.Parts[0]) != "Ik ben er niet." {
		t.Errorf("only HTML: %s", whole)
	}
	set(store.Vacation{})
	if _, c, whole = deliver("bob@example.org", toAda+"Subject: "+strings.Repeat("é", 300)+"\n"); *c.Subject != "Auto: "+strings.Repeat("é", 200)+"..." || c.Body.Type != "text/plain" || !strings.HasPrefix(part(c.Body), "I am away") {
		t.Errorf("nothing: %s", whole)
	}
	set(store.Vacation{Text: &text})
	if _, c, whole = deliver("bob@example.org", toAda); *c.Subject != "Automatic answer" || len(c.References) != 0 || part(c.Body) != text {
		t.Errorf("no subject, and no ID: %s", whole)
	}

	// A message that makes it crash is left out, and the next ones are not.
	a.spooler = nil
	if to, _, _ := deliver("carol@example.org", toAda); to != "" {
		t.Errorf("%s had an answer without a spooler", to)
	}
	a.spooler = spooler
	if to, _, _ := deliver("carol@example.org", toAda); to != "carol@example.org" {
		t.Errorf("after a crash the answer goes to %q", to)
	}

	// Not more than the account may send.
	count := 0
	for i := range 6 {
		if to, _, _ := deliver(fmt.Sprintf("p%d@example.org", i), toAda); to != "" {
			count++
		}
	}
	if count != 2 {
		t.Errorf("%d answers, and 2 were left", count)
	}
}
