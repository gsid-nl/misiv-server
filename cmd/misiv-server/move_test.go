// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/gsid-nl/misiv-server/internal/address"
	"github.com/gsid-nl/misiv-server/internal/backup"
	"github.com/gsid-nl/misiv-server/internal/blob"
	"github.com/gsid-nl/misiv-server/internal/changes"
	"github.com/gsid-nl/misiv-server/internal/segstore"
	"github.com/gsid-nl/misiv-server/internal/store"
	"github.com/gsid-nl/misiv-server/internal/testblobs"
	"github.com/gsid-nl/misiv-server/internal/testdb"
)

// TestMoveFromMaildir: a server that kept the maildirs of Dovecot moves to segments, and the
// maildirs stay as they were.
func TestMoveFromMaildir(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	database := testdb.New(t)
	disk, err := blob.NewDisk(filepath.Join(dir, "blobs"))
	if err != nil {
		t.Fatal(err)
	}
	spooler, err := blob.NewSpooler(filepath.Join(dir, "spool"))
	if err != nil {
		t.Fatal(err)
	}
	s := store.New(database, disk, changes.NewHub())
	if err := s.AddDomain(ctx, "example.com"); err != nil {
		t.Fatal(err)
	}
	account, err := s.AddAccount(ctx, store.NewAccount{Address: address.Address{Local: "ada", Domain: "example.com"}})
	if err != nil {
		t.Fatal(err)
	}
	root := filepath.Join(dir, "vmail", "example.com", "ada")
	one := filepath.Join(root, "cur", "1700000001.M1P1.host:2,S")
	writeFile(t, one, "Subject: one\n\nwith LF\n")
	writeFile(t, filepath.Join(root, ".Old", "cur", "1400000001.M1P1.host:2,F"), "Subject: old\r\n\r\nwith CRLF\r\n")
	var out bytes.Buffer
	if err := importMaildir(ctx, s, spooler, "ada@example.com", root, true, &out); err != nil {
		t.Fatal(err, out.String())
	}

	// MISIV_MAIL_STORE=segments from now on.
	segments, err := segstore.New(database, filepath.Join(dir, "store"), "test", slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	defer segments.Close()
	segments.SetOld(disk)
	s = store.New(database, segments, changes.NewHub())
	read := func() map[string]string {
		t.Helper()
		rows, err := database.QueryContext(ctx, "SELECT id FROM messages WHERE account_id = ?", account)
		if err != nil {
			t.Fatal(err)
		}
		var messages []uint64
		for rows.Next() {
			var id uint64
			if err := rows.Scan(&id); err != nil {
				t.Fatal(err)
			}
			messages = append(messages, id)
		}
		rows.Close()
		got := map[string]string{}
		for _, id := range messages {
			f, err := s.OpenMessage(ctx, account, id)
			if err != nil {
				t.Fatal(err)
			}
			data, err := io.ReadAll(f)
			f.Close()
			if err != nil {
				t.Fatal(err)
			}
			got[strings.SplitN(string(data), "\r\n", 2)[0]] = string(data)
		}
		return got
	}
	before := read()
	if len(before) != 2 || before["Subject: one"] != "Subject: one\r\n\r\nwith LF\r\n" {
		t.Fatalf("before moving: %q", before)
	}

	out.Reset()
	if err := moveIntoSegments(ctx, segments, &out); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(out.String(), "all mail is in segments now") {
		t.Errorf("said: %s", out.String())
	}
	if after := read(); len(after) != 2 || after["Subject: one"] != before["Subject: one"] || after["Subject: old"] != before["Subject: old"] {
		t.Errorf("after moving: %q", after)
	}
	if _, err := os.Stat(filepath.Join(dir, "blobs")); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("the files are still there: %v", err)
	}
	if data, err := os.ReadFile(one); err != nil || string(data) != "Subject: one\n\nwith LF\n" {
		t.Errorf("the maildir changed: %q, %v", data, err)
	}
	out.Reset()
	if err := moveIntoSegments(ctx, segments, &out); err != nil || !strings.HasPrefix(out.String(), "no mail is kept as files") {
		t.Errorf("again: %q, %v", out.String(), err)
	}
}

// TestExportMaildir: what account:backup --format maildir writes, import:maildir reads back as it
// was, with the UIDs.
func TestExportMaildir(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	database := testdb.New(t)
	blobs := testblobs.New(t, database, filepath.Join(dir, "blobs"))
	spooler, err := blob.NewSpooler(filepath.Join(dir, "spool"))
	if err != nil {
		t.Fatal(err)
	}
	s := store.New(database, blobs, changes.NewHub())
	if err := s.AddDomain(ctx, "example.com"); err != nil {
		t.Fatal(err)
	}
	ada := address.Address{Local: "ada", Domain: "example.com"}
	account, err := s.AddAccount(ctx, store.NewAccount{Address: ada})
	if err != nil {
		t.Fatal(err)
	}
	inbox, _ := s.MailboxByRole(ctx, account, store.RoleInbox)
	projects, _ := s.AddMailbox(ctx, account, store.NewMailbox{Name: "Projects"})
	year, _ := s.AddMailbox(ctx, account, store.NewMailbox{Parent: projects, Name: "Year 2026"})
	add := func(mailbox uint64, text string, flags store.Flags, keywords ...string) {
		t.Helper()
		spool := spooler.New(1 << 20)
		spool.Write([]byte(text))
		if err := spool.Flush(); err != nil {
			t.Fatal(err)
		}
		if _, err := s.AddMessage(ctx, account, store.NewMessage{Content: spool, Mailboxes: []uint64{mailbox},
			ReceivedAt: time.Date(2026, 3, 1, 12, 0, 0, 0, time.UTC), Flags: flags, Keywords: keywords}); err != nil {
			t.Fatal(err)
		}
	}
	add(inbox, "Subject: one\r\n\r\nhello\r\n", store.Seen, "$label1")
	add(inbox, "Subject: two\r\n\r\nhello\r\n", store.Flagged|store.Answered)
	add(year, "Subject: plan\r\n\r\nplan\r\n", store.Draft, "work", "$label1")
	if err := s.RaiseUIDNext(ctx, account, projects, 9); err != nil {
		t.Fatal(err)
	}
	add(projects, "Subject: late\r\n\r\nlate\r\n", 0)
	id, err := s.AddSieveScript(ctx, account, "main", []byte("keep;\n"))
	if err == nil {
		err = s.ActivateSieveScript(ctx, account, id)
	}
	if err != nil {
		t.Fatal(err)
	}

	out := filepath.Join(dir, "export")
	stats, err := backup.ExportMaildir(ctx, backup.Options{Store: s}, ada, out)
	if err != nil || stats.Messages != 4 {
		t.Fatalf("export: %+v, %v", stats, err)
	}
	if _, err := os.Stat(filepath.Join(out, ".Projects.Year 2026", "cur")); err != nil {
		t.Error(err)
	}
	if target, err := os.Readlink(filepath.Join(out, ".dovecot.sieve")); err != nil || target != "sieve/main.sieve" {
		t.Errorf("active script: %q, %v", target, err)
	}

	bob := address.Address{Local: "bob", Domain: "example.com"}
	other, err := s.AddAccount(ctx, store.NewAccount{Address: bob})
	if err != nil {
		t.Fatal(err)
	}
	var said bytes.Buffer
	if err := importMaildir(ctx, s, spooler, bob.String(), out, false, &said); err != nil {
		t.Fatal(err, said.String())
	}
	look := func(account uint64) []string {
		t.Helper()
		mailboxes, err := s.Mailboxes(ctx, account)
		if err != nil {
			t.Fatal(err)
		}
		var lines []string
		for _, m := range mailboxes {
			list, err := s.MailboxMessages(ctx, account, m.ID, store.AllUIDs, false, store.WithMessage, 100)
			if err != nil {
				t.Fatal(err)
			}
			if len(list) == 0 {
				continue
			}
			lines = append(lines, fmt.Sprintf("%s %d %d", m.Name, m.UIDValidity, m.UIDNext))
			for _, mm := range list {
				lines = append(lines, fmt.Sprintf("  %d %d %v %s %s", mm.UID, mm.Flags, mm.Keywords, mm.Blob.ID, mm.ReceivedAt.UTC().Format(time.RFC3339)))
			}
		}
		slices.Sort(lines)
		return lines
	}
	if want, got := look(account), look(other); !slices.Equal(want, got) {
		t.Errorf("imported:\n%s\nwant:\n%s\nsaid: %s", strings.Join(got, "\n"), strings.Join(want, "\n"), said.String())
	}
}
