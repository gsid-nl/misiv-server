// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"bytes"
	"context"
	"errors"
	"io"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/gsid-nl/misiv-server/internal/address"
	"github.com/gsid-nl/misiv-server/internal/blob"
	"github.com/gsid-nl/misiv-server/internal/changes"
	"github.com/gsid-nl/misiv-server/internal/segstore"
	"github.com/gsid-nl/misiv-server/internal/store"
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
