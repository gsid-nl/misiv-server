// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

package worker

import (
	"context"
	"io"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/gsid-nl/misiv-server/internal/address"
	"github.com/gsid-nl/misiv-server/internal/blob"
	"github.com/gsid-nl/misiv-server/internal/changes"
	"github.com/gsid-nl/misiv-server/internal/store"
	"github.com/gsid-nl/misiv-server/internal/testblobs"
	"github.com/gsid-nl/misiv-server/internal/testdb"
)

func TestQuotaWarnings(t *testing.T) {
	ctx := context.Background()
	database := testdb.New(t)
	spooler, err := blob.NewSpooler(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	s := store.New(database, testblobs.New(t, database, t.TempDir()), changes.NewHub())
	if err := s.AddDomain(ctx, "example.com"); err != nil {
		t.Fatal(err)
	}
	add := func(addr string, quota int64) uint64 {
		t.Helper()
		a, err := address.Parse(addr)
		if err != nil {
			t.Fatal(err)
		}
		id, err := s.AddAccount(ctx, store.NewAccount{Address: a, Quota: quota})
		if err != nil {
			t.Fatal(err)
		}
		return id
	}
	const mb = 1 << 20
	ada, bob := add("ada@example.com", 100*mb), add("bob@example.com", 0)
	if _, err := database.Exec("UPDATE accounts SET used_bytes = ? WHERE id = ?", 500*mb, bob); err != nil {
		t.Fatal(err)
	}
	q := quotaWarner{s, spooler, "mail.example.com", slog.New(slog.DiscardHandler), func() time.Time {
		return time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)
	}}
	inbox := func() []string {
		t.Helper()
		mailbox, err := s.MailboxByRole(ctx, ada, store.RoleInbox)
		if err != nil {
			t.Fatal(err)
		}
		list, err := s.MailboxMessages(ctx, ada, mailbox, store.AllUIDs, false, store.WithMessage, 100)
		if err != nil {
			t.Fatal(err)
		}
		var contents []string
		for _, m := range list {
			file, err := s.OpenMessage(ctx, ada, m.ID)
			if err != nil {
				t.Fatal(err)
			}
			b, _ := io.ReadAll(file)
			file.Close()
			contents = append(contents, string(b))
		}
		return contents
	}
	for _, test := range []struct {
		used  int64
		count int
		last  string
	}{
		{50, 0, ""},
		{81, 1, "Subject: Your mailbox is 80% full"},
		{82, 1, ""},
		{96, 2, "Subject: Your mailbox is 95% full"},
		{120, 2, ""},
		// Once it is emptier, it is told again when it fills up.
		{10, 2, ""},
		{85, 3, "Your mailbox ada@example.com is 80% full: it has 85 MB of 100 MB."},
	} {
		if _, err := database.Exec("UPDATE accounts SET used_bytes = ? WHERE id = ?", test.used*mb, ada); err != nil {
			t.Fatal(err)
		}
		if err := q.run(ctx); err != nil {
			t.Fatal(err)
		}
		got := inbox()
		if len(got) != test.count {
			t.Fatalf("at %d MB: %d messages", test.used, len(got))
		}
		if test.last != "" && !strings.Contains(got[len(got)-1], test.last) {
			t.Errorf("at %d MB it says %q", test.used, got[len(got)-1])
		}
	}
	first := inbox()[0]
	for _, want := range []string{"From: Mail server <postmaster@mail.example.com>\r\n", "To: <ada@example.com>\r\n", "Date: Fri, 18 Dec 2026 12:00:00 +0000\r\n", "Auto-Submitted: auto-generated\r\n"} {
		if !strings.Contains(first, want) {
			t.Errorf("the message has no %q: %q", want, first)
		}
	}
}

func TestMegabytes(t *testing.T) {
	for n, want := range map[int64]string{0: "0 MB", 700 << 10: "1 MB", 99 << 20: "99 MB", 3 << 29: "1.5 GB", 25 << 30: "25 GB"} {
		if got := megabytes(n); got != want {
			t.Errorf("%d: %s", n, got)
		}
	}
}
