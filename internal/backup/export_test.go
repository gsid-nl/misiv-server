// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

package backup

import (
	"bytes"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/gsid-nl/misiv-server/internal/address"
	"github.com/gsid-nl/misiv-server/internal/store"
	"github.com/gsid-nl/misiv-server/internal/uidset"
)

// contents gives the messages of the mailboxes of an account by path, without UIDs.
func (s *server) contents(account uint64) []string {
	s.t.Helper()
	mailboxes, err := exportMailboxes(s.ctx, s.store, account)
	if err != nil {
		s.t.Fatal(err)
	}
	var lines []string
	for _, m := range mailboxes {
		if err := eachMessage(s.ctx, s.store, account, m.ID, func(msg store.MailboxMessage, content io.Reader) error {
			data, err := io.ReadAll(content)
			lines = append(lines, fmt.Sprintf("%s flags=%d keywords=%v deleted=%v at=%s %q", strings.Join(m.path, "/"), msg.Flags, msg.Keywords, msg.Deleted,
				msg.ReceivedAt.UTC().Format("2006-01-02 15:04:05"), data))
			return err
		}); err != nil {
			s.t.Fatal(err)
		}
	}
	slices.Sort(lines)
	return lines
}

func TestExportMbox(t *testing.T) {
	s := newServer(t)
	ctx := s.ctx
	ada, err := s.store.AddAccount(ctx, store.NewAccount{Address: address.Address{Local: "ada", Domain: "example.com"}})
	if err != nil {
		t.Fatal(err)
	}
	inbox, _ := s.store.MailboxByRole(ctx, ada, store.RoleInbox)
	projects, _ := s.store.AddMailbox(ctx, ada, store.NewMailbox{Name: "Projects"})
	year, _ := s.store.AddMailbox(ctx, ada, store.NewMailbox{Parent: projects, Name: "2026"})
	s.add(ada, inbox, "Subject: one\r\nStatus: RO\r\n\r\nFrom the start\r\n>From quoted\r\n\r\n", store.Seen|store.Flagged, "$label1", "work")
	s.add(ada, inbox, "Subject: no body\r\n\r\n", store.Answered)
	s.add(ada, inbox, "Subject: no end\r\n\r\nlast line", store.Draft)
	s.add(ada, year, "Subject: long\r\n\r\n"+strings.Repeat("x", 200<<10)+"\r\nFrom after\r\n", 0)
	s.add(ada, projects, "Subject: deleted\r\n\r\ngone soon\r\n", store.Seen)
	if _, err := s.store.ChangeMailboxFlags(ctx, ada, projects, uidset.Set{{First: 1, Last: 1}}, store.MailboxFlags{AddDeleted: true}); err != nil {
		t.Fatal(err)
	}

	dir := t.TempDir()
	stats, err := ExportMbox(ctx, s.options(), address.Address{Local: "ada", Domain: "example.com"}, dir)
	if err != nil || stats.Messages != 5 {
		t.Fatalf("export: %+v, %v", stats, err)
	}
	data, err := os.ReadFile(filepath.Join(dir, "INBOX.mbox"))
	if err != nil {
		t.Fatal(err)
	}
	text := string(data)
	if !strings.Contains(text, "\n>From the start\n>>From quoted\n") || !strings.Contains(text, "Status: RO\nX-Status: F\nX-Keywords: $label1 work\n\n") ||
		strings.Count(text, "Status: RO") != 1 || strings.Contains(text, "\r") || !strings.HasPrefix(text, "From MAILER-DAEMON Sun Mar  1 12:00:00 2026\n") {
		t.Errorf("INBOX.mbox:\n%s", text)
	}
	if _, err := os.Stat(filepath.Join(dir, "Projects", "2026.mbox")); err != nil {
		t.Error(err)
	}

	// Back into another account.
	bob, err := s.store.AddAccount(ctx, store.NewAccount{Address: address.Address{Local: "bob", Domain: "example.com"}})
	if err != nil {
		t.Fatal(err)
	}
	var said bytes.Buffer
	if err := ImportMbox(ctx, RestoreOptions{Store: s.store, Spooler: s.spooler, Out: &said}, address.Address{Local: "bob", Domain: "example.com"}, dir); err != nil {
		t.Fatal(err)
	}
	// What mbox does not keep: a Status header of the message itself, and a last line without its
	// end.
	want := s.contents(ada)
	for i := range want {
		want[i] = strings.NewReplacer(`Status: RO\r\n`, "", `last line"`, `last line\r\n"`).Replace(want[i])
	}
	slices.Sort(want)
	if got := s.contents(bob); !slices.Equal(want, got) {
		t.Errorf("imported:\n%s\nwant:\n%s\nsaid: %s", strings.Join(got, "\n"), strings.Join(want, "\n"), said.String())
	}
}
