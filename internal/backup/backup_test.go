// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

package backup

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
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

// server is a mail server with the store that MISIV_TEST_MAIL_STORE asks for.
type server struct {
	t       *testing.T
	ctx     context.Context
	store   *store.Store
	spooler *blob.Spooler
	records Records
}

func newServer(t *testing.T) *server {
	t.Helper()
	dir := t.TempDir()
	database := testdb.New(t)
	blobs := testblobs.New(t, database, filepath.Join(dir, "blobs"))
	spooler, err := blob.NewSpooler(filepath.Join(dir, "spool"))
	if err != nil {
		t.Fatal(err)
	}
	s := &server{t: t, ctx: context.Background(), store: store.New(database, blobs, changes.NewHub()), spooler: spooler}
	s.records, _ = blobs.(Records)
	if err := s.store.AddDomain(s.ctx, "example.com"); err != nil {
		t.Fatal(err)
	}
	return s
}

func (s *server) options() Options {
	return Options{Store: s.store, Records: s.records, WrittenBy: "misiv-server test"}
}

func (s *server) add(account, mailbox uint64, text string, flags store.Flags, keywords ...string) {
	s.t.Helper()
	spool := s.spooler.New(1 << 30)
	if _, err := spool.Write([]byte(text)); err != nil {
		s.t.Fatal(err)
	}
	if err := spool.Flush(); err != nil {
		s.t.Fatal(err)
	}
	if _, err := s.store.AddMessage(s.ctx, account, store.NewMessage{Content: spool, Mailboxes: []uint64{mailbox},
		ReceivedAt: time.Date(2026, 3, 1, 12, 0, 0, 0, time.UTC), Flags: flags, Keywords: keywords}); err != nil {
		s.t.Fatal(err)
	}
}

// look gives an account as a list of lines, to compare two of them.
func (s *server) look(account uint64) []string {
	s.t.Helper()
	var lines []string
	mailboxes, err := s.store.Mailboxes(s.ctx, account)
	if err != nil {
		s.t.Fatal(err)
	}
	parents := map[uint64]string{}
	for _, m := range mailboxes {
		parents[m.ID] = m.Name
	}
	for _, m := range mailboxes {
		lines = append(lines, fmt.Sprintf("mailbox %s/%s role=%s uidvalidity=%d uidnext=%d subscribed=%v", parents[m.Parent], m.Name, m.Role, m.UIDValidity, m.UIDNext, m.IsSubscribed))
		list, err := s.store.MailboxMessages(s.ctx, account, m.ID, store.AllUIDs, false, store.WithMessage, 1000)
		if err != nil {
			s.t.Fatal(err)
		}
		for _, mm := range list {
			f, err := s.store.OpenMessage(s.ctx, account, mm.ID)
			if err != nil {
				s.t.Fatal(err)
			}
			data, _ := io.ReadAll(f)
			f.Close()
			lines = append(lines, fmt.Sprintf("  %d flags=%d keywords=%v at=%s %q", mm.UID, mm.Flags, mm.Keywords, mm.ReceivedAt.UTC().Format(time.RFC3339Nano), data))
		}
	}
	scripts, _ := s.store.SieveScripts(s.ctx, account)
	for _, sc := range scripts {
		lines = append(lines, fmt.Sprintf("sieve %s active=%v", sc.Name, sc.Active))
	}
	identities, _ := s.store.Identities(s.ctx, account)
	for _, i := range identities {
		lines = append(lines, fmt.Sprintf("identity %s %s %q", i.Name, i.Email, i.TextSignature))
	}
	v, _ := s.store.Vacation(s.ctx, account)
	lines = append(lines, fmt.Sprintf("vacation %v %v", v.Enabled, *v.Subject))
	slices.Sort(lines)
	return lines
}

func TestBackupAndRestore(t *testing.T) {
	from := newServer(t)
	ctx := from.ctx
	ada := address.Address{Local: "ada", Domain: "example.com"}
	info := address.Address{Local: "info", Domain: "example.com"}
	account, err := from.store.AddAccount(ctx, store.NewAccount{Address: ada, Name: "Ada", PasswordHash: "$6$salt$hash", Quota: 1 << 30})
	if err != nil {
		t.Fatal(err)
	}
	if err := from.store.AddAddress(ctx, account, info); err != nil {
		t.Fatal(err)
	}
	inbox, _ := from.store.MailboxByRole(ctx, account, store.RoleInbox)
	projects, err := from.store.AddMailbox(ctx, account, store.NewMailbox{Name: "Projects"})
	if err != nil {
		t.Fatal(err)
	}
	year, err := from.store.AddMailbox(ctx, account, store.NewMailbox{Parent: projects, Name: "2026", NotSubscribed: true})
	if err != nil {
		t.Fatal(err)
	}
	for i := range 5 {
		from.add(account, inbox, fmt.Sprintf("Subject: %d\r\n\r\nhello %d\r\n", i, i), store.Flags(i%4), "$label1")
	}
	from.add(account, year, "Subject: plan\r\n\r\nthe plan\r\n", store.Seen|store.Flagged)
	// The same bytes twice, and a mailbox with a gap in its UIDs.
	from.add(account, projects, "Subject: 0\r\n\r\nhello 0\r\n", 0)
	if err := from.store.RaiseUIDNext(ctx, account, projects, 50); err != nil {
		t.Fatal(err)
	}
	from.add(account, projects, "Subject: late\r\n\r\nlate\r\n", store.Answered)
	// Larger than a spool keeps in memory: the restore reads it twice at the same time.
	var large strings.Builder
	large.WriteString("Subject: large\r\n\r\n")
	for i := 0; large.Len() < 3<<20; i++ {
		fmt.Fprintf(&large, "line %d of a large message, with some text to fill it up\r\n", i)
	}
	from.add(account, projects, large.String(), 0)
	script, err := from.store.AddSieveScript(ctx, account, "main", []byte("require \"fileinto\";\nif header :contains \"subject\" \"plan\" { fileinto \"Projects\"; }\n"))
	if err != nil {
		t.Fatal(err)
	}
	if err := from.store.ActivateSieveScript(ctx, account, script); err != nil {
		t.Fatal(err)
	}
	subject := "Away"
	if err := from.store.SetVacation(ctx, account, store.Vacation{Enabled: true, Subject: &subject}); err != nil {
		t.Fatal(err)
	}
	domains, limit := []string{"example.org"}, 5000
	if err := from.store.UpdateAccount(ctx, account, store.AccountUpdate{SendsAs: &domains, RecipientsPerHour: &limit}); err != nil {
		t.Fatal(err)
	}
	keep := true
	if err := from.store.SetForwards(ctx, info, []address.Address{{Local: "ada", Domain: "elsewhere.example"}}, &keep); err != nil {
		t.Fatal(err)
	}

	dir := filepath.Join(t.TempDir(), "ada")
	stats, err := Write(ctx, from.options(), ada, dir)
	if err != nil {
		t.Fatal(err)
	}
	if stats.Messages != 9 || stats.Blobs != 8 || stats.Gone != 0 || len(stats.Broken) != 0 {
		t.Errorf("first backup: %+v", stats)
	}
	// Again: nothing to add.
	if stats, err = Write(ctx, from.options(), ada, dir); err != nil || stats.Messages != 9 || stats.Blobs != 0 {
		t.Errorf("second backup: %+v, %v", stats, err)
	}
	from.add(account, inbox, "Subject: new\r\n\r\nnew\r\n", 0)
	if stats, err = Write(ctx, from.options(), ada, dir); err != nil || stats.Messages != 10 || stats.Blobs != 1 {
		t.Errorf("third backup: %+v, %v", stats, err)
	}
	packs, _ := filepath.Glob(filepath.Join(dir, "packs", "*"))
	if len(packs) != 2 || filepath.Base(packs[1]) != "000002.pack" {
		t.Errorf("packs: %q", packs)
	}
	if info, err := os.Stat(filepath.Join(dir, "account.json")); err != nil || info.Mode().Perm() != 0o600 {
		t.Errorf("account.json: %v", err)
	}
	about, err := Read(dir)
	if err != nil || about.PasswordHash == nil || *about.PasswordHash != "$6$salt$hash" || len(about.Forwards) != 1 {
		t.Fatalf("account.json: %+v, %v", about, err)
	}

	// Another server.
	to := newServer(t)
	var said bytes.Buffer
	done, err := Restore(ctx, RestoreOptions{Store: to.store, Spooler: to.spooler, Out: &said}, dir, address.Address{})
	if err != nil {
		t.Fatal(err, said.String())
	}
	restored := done.Account
	if done.Address != ada || done.Messages != 10 || done.Mailboxes != 8 {
		t.Errorf("restored: %+v", done)
	}
	if said.Len() != 0 {
		t.Errorf("said: %s", said.String())
	}
	want, got := from.look(account), to.look(restored)
	if !slices.Equal(want, got) {
		t.Errorf("restored:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	if a, err := to.store.Account(ctx, info); err != nil || a.ID != restored || a.Quota != 1<<30 || a.Name != "Ada" || !slices.Equal(a.SendsAs, domains) ||
		a.RecipientsPerHour == nil || *a.RecipientsPerHour != limit {
		t.Errorf("account: %+v, %v", a, err)
	}
	if f, err := to.store.Forwarding(ctx, info); err != nil || len(f.To) != 1 || !f.Keep {
		t.Errorf("forwards: %+v, %v", f, err)
	}
	if c, err := to.store.Login(ctx, "ada", "example.com"); err != nil || c.PasswordHash != "$6$salt$hash" {
		t.Errorf("password: %q, %v", c.PasswordHash, err)
	}

	// Not twice; under another address, without the alias that is taken.
	if _, err := Restore(ctx, RestoreOptions{Store: to.store, Spooler: to.spooler, Out: &said}, dir, address.Address{}); err == nil {
		t.Error("restored over an account")
	}
	said.Reset()
	other := address.Address{Local: "ada2", Domain: "example.com"}
	if _, err := Restore(ctx, RestoreOptions{Store: to.store, Spooler: to.spooler, Out: &said}, dir, other); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(said.String(), "ada@example.com is left out") || !strings.Contains(said.String(), "info@example.com is left out") ||
		!strings.Contains(said.String(), "forwards of info@example.com are left out") {
		t.Errorf("said: %s", said.String())
	}
}

// TestBackupFormat: a version that this server does not know is refused.
func TestBackupFormat(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "account.json"), []byte(`{"format": "misiv-backup", "version": 2}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Read(dir); err == nil || !strings.Contains(err.Error(), "version 2") {
		t.Errorf("version 2: %v", err)
	}
}
