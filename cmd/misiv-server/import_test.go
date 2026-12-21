// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"bytes"
	"context"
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
	"github.com/gsid-nl/misiv-server/internal/blob"
	"github.com/gsid-nl/misiv-server/internal/changes"
	"github.com/gsid-nl/misiv-server/internal/maildir"
	"github.com/gsid-nl/misiv-server/internal/maildirsync"
	"github.com/gsid-nl/misiv-server/internal/store"
	"github.com/gsid-nl/misiv-server/internal/testblobs"
	"github.com/gsid-nl/misiv-server/internal/testdb"
)

// writeFile makes a file and its folders.
func writeFile(t *testing.T, name, text string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(name), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(name, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
}

// A maildir of Dovecot, imported, used there for a while, and imported again.
func TestImportMaildir(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	database := testdb.New(t)
	disk := testblobs.New(t, database, filepath.Join(dir, "blobs"))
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

	root := filepath.Join(dir, "Maildir")
	message := func(n int) string {
		return fmt.Sprintf("Subject: message %d\nMessage-ID: <%d@example.com>\n\nhello\n", n, n)
	}
	writeFile(t, filepath.Join(root, "dovecot-uidlist"), "3 V1700000000 N12 G3085f01b7f11094c501100008c4a11c1\n"+
		"3 :1700000003.M3P3.host,S=10\n10 W40 :1700000010.M10P10.host:2,S\n11 :1700000011.M11P11.host\n")
	writeFile(t, filepath.Join(root, "dovecot-keywords"), "0 $Label1\n")
	writeFile(t, filepath.Join(root, "cur", "1700000003.M3P3.host,S=10:2,RSa"), message(3))
	writeFile(t, filepath.Join(root, "cur", "1700000010.M10P10.host:2,S"), message(10))
	writeFile(t, filepath.Join(root, "cur", "1700000011.M11P11.host:2,ST"), message(11))
	writeFile(t, filepath.Join(root, "new", "1700000012.M12P12.host"), message(12))
	writeFile(t, filepath.Join(root, ".Sent Messages", "dovecot-uidlist"), "3 V1600000000 N3\n2 :1600000002.M2P2.host\n")
	writeFile(t, filepath.Join(root, ".Sent Messages", "cur", "1600000002.M2P2.host:2,S"), message(2))
	writeFile(t, filepath.Join(root, ".Archive.2023", "dovecot-uidlist"), "3 V1500000000 N2\n1 :1500000001.M1P1.host\n")
	writeFile(t, filepath.Join(root, ".Archive.2023", "cur", "1500000001.M1P1.host:2,S"), message(1))
	writeFile(t, filepath.Join(root, ".Old", "cur", "1400000001.M1P1.host:2,F"), message(100))
	writeFile(t, filepath.Join(root, ".Junk", "cur", "1400000002.M2P2.host:2,S"), message(200))
	writeFile(t, filepath.Join(root, "subscriptions"), "V\t2\nSent Messages\nArchive\t2023\n")

	var out bytes.Buffer
	if err := importMaildir(ctx, s, spooler, "ada@example.com", root, false, &out); err != nil {
		t.Fatal(err, out.String())
	}
	if !strings.Contains(out.String(), "INBOX: 3 added, 0 changed, 0 removed, 1 without a UID yet") {
		t.Errorf("said: %s", out.String())
	}
	// The spam filter learns from what was in Junk.
	var lessons int
	if err := database.QueryRow("SELECT COUNT(*) FROM spam_lessons WHERE account_id = ? AND is_spam = 1", account).Scan(&lessons); err != nil || lessons != 1 ||
		!strings.Contains(out.String(), "Junk: the spam filter learns from 1 message,") {
		t.Errorf("%d lessons from Junk (%v), said: %s", lessons, err, out.String())
	}
	mailboxes, err := s.Mailboxes(ctx, account)
	if err != nil {
		t.Fatal(err)
	}
	byName := map[string]store.Mailbox{}
	for _, m := range mailboxes {
		byName[m.Name] = m
	}
	if m := byName["Inbox"]; m.Role != store.RoleInbox || m.UIDValidity != 1700000000 || m.UIDNext != 12 {
		t.Errorf("inbox: %+v", m)
	}
	// It is the Sent of Misiv now, with the name that mail programs know.
	if m := byName["Sent Messages"]; m.Role != store.RoleSent || m.UIDValidity != 1600000000 || m.UIDNext != 3 || !m.IsSubscribed || m.Total != 1 {
		t.Errorf("sent: %+v", m)
	}
	if _, ok := byName["Sent"]; ok {
		t.Error("Sent is there as well")
	}
	if m := byName["2023"]; m.UIDValidity != 1500000000 || m.Parent != byName["Archive"].ID || !m.IsSubscribed || m.Total != 1 {
		t.Errorf("archive/2023: %+v", m)
	}
	if m := byName["Old"]; m.IsSubscribed || m.Total != 1 || m.UIDNext != 2 {
		t.Errorf("old: %+v", m)
	}
	inbox := func() map[uint32]store.MailboxMessage {
		t.Helper()
		got := map[uint32]store.MailboxMessage{}
		for _, deleted := range []bool{false, true} {
			list, err := s.MailboxMessages(ctx, account, byName["Inbox"].ID, store.AllUIDs, deleted, store.WithMessage, 100)
			if err != nil {
				t.Fatal(err)
			}
			for _, m := range list {
				got[m.UID] = m
			}
		}
		return got
	}
	got := inbox()
	if len(got) != 3 || got[3].Flags != store.Seen|store.Answered || !slices.Equal(got[3].Keywords, []string{"$label1"}) ||
		got[10].Flags != store.Seen || !got[11].Deleted {
		t.Errorf("inbox: %+v", got)
	}
	f, err := s.OpenMessage(ctx, account, got[3].ID)
	if err != nil {
		t.Fatal(err)
	}
	if data, err := io.ReadAll(f); err != nil || string(data) != strings.ReplaceAll(message(3), "\n", "\r\n") {
		t.Errorf("message 3: %q, %v", data, err)
	}
	f.Close()

	// Dovecot gave 12 its UID, 3 was read and flagged, 10 was expunged, 13 came in.
	writeFile(t, filepath.Join(root, "dovecot-uidlist"), "3 V1700000000 N14 G3085f01b7f11094c501100008c4a11c1\n"+
		"3 :1700000003.M3P3.host,S=10\n11 :1700000011.M11P11.host\n12 :1700000012.M12P12.host\n13 :1700000013.M13P13.host\n")
	if err := os.Rename(filepath.Join(root, "cur", "1700000003.M3P3.host,S=10:2,RSa"), filepath.Join(root, "cur", "1700000003.M3P3.host,S=10:2,FRS")); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(root, "cur", "1700000010.M10P10.host:2,S")); err != nil {
		t.Fatal(err)
	}
	writeFile(t, filepath.Join(root, "new", "1700000013.M13P13.host"), message(13))
	out.Reset()
	err = importMaildir(ctx, s, spooler, "ada@example.com", root, false, &out)
	if err != nil || !strings.Contains(out.String(), "INBOX: 2 added, 1 changed, 1 removed\n") || !strings.Contains(out.String(), "Old: skipped: imported before") {
		t.Errorf("again: %v: %s", err, out.String())
	}
	got = inbox()
	if len(got) != 4 || got[3].Flags != store.Seen|store.Answered|store.Flagged || len(got[3].Keywords) != 0 || got[12].ID == 0 || got[13].ID == 0 {
		t.Errorf("inbox again: %+v", got)
	}
	if _, ok := got[10]; ok {
		t.Error("10 is still there")
	}

	// Mail came in here: the inbox is not the one of Dovecot any more.
	writeFile(t, filepath.Join(root, "dovecot-uidlist"), "3 V1800000000 N2\n1 :1700000003.M3P3.host,S=10\n")
	out.Reset()
	if err := importMaildir(ctx, s, spooler, "ada@example.com", root, false, &out); err == nil || !strings.Contains(out.String(), "INBOX: skipped") {
		t.Errorf("another UIDVALIDITY: %v: %s", err, out.String())
	}
}

// A message larger than a message can be here is left where it is, and the rest comes in.
func TestImportMaildirTooLarge(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	database := testdb.New(t)
	disk := testblobs.New(t, database, filepath.Join(dir, "blobs"))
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
	was := importLimit
	importLimit = 100
	t.Cleanup(func() { importLimit = was })
	root := filepath.Join(dir, "Maildir")
	writeFile(t, filepath.Join(root, "dovecot-uidlist"), "3 V1700000000 N3 G3085f01b7f11094c501100008c4a11c1\n1 :1700000001.M1P1.host\n2 :1700000002.M2P2.host\n")
	writeFile(t, filepath.Join(root, "cur", "1700000001.M1P1.host:2,S"), "Subject: small\n\nhello\n")
	large := filepath.Join(root, "cur", "1700000002.M2P2.host:2,S")
	writeFile(t, large, "Subject: large\n\n"+strings.Repeat("x", 200)+"\n")

	var out bytes.Buffer
	if err := importMaildir(ctx, s, spooler, "ada@example.com", root, false, &out); err != nil {
		t.Fatal(err, out.String())
	}
	if !strings.Contains(out.String(), large+": skipped: more than") || !strings.Contains(out.String(), "INBOX: 1 added") {
		t.Errorf("said: %s", out.String())
	}
	inbox, _ := s.MailboxByRole(ctx, account, store.RoleInbox)
	if messages, err := s.MailboxMessages(ctx, account, inbox, store.AllUIDs, false, store.FlagsOnly, 10); err != nil || len(messages) != 1 || messages[0].UID != 1 {
		t.Errorf("inbox: %+v, %v", messages, err)
	}
	if _, err := os.Stat(large); err != nil {
		t.Error(err)
	}
}

// A maildir of Dovecot taken over in place: its files are the blobs, and it stays the maildir of
// the account.
func TestImportMaildirInPlace(t *testing.T) {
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
	writeFile(t, filepath.Join(root, "dovecot-uidlist"), "3 V1700000000 N4 G3085f01b7f11094c501100008c4a11c1\n3 :1700000003.M3P3.host,S=40\n")
	three := filepath.Join(root, "cur", "1700000003.M3P3.host,S=40:2,S")
	writeFile(t, three, "Subject: three\nMessage-ID: <3@example.com>\n\nhello\n")
	// Dovecot did not see this one yet, and this one has CRLF already.
	writeFile(t, filepath.Join(root, "new", "1700000004.M4P4.host"), "Subject: four\n\nhello\n")
	writeFile(t, filepath.Join(root, ".Old", "cur", "1400000001.M1P1.host:2,F"), "Subject: old\r\n\r\nhello\r\n")
	// Dovecot takes a space at the end of a name, Misiv does not.
	writeFile(t, filepath.Join(root, ".Ali ", "cur", "1400000002.M2P2.host:2,S"), "Subject: ali\r\n\r\nhello\r\n")

	var out bytes.Buffer
	if err := importMaildir(ctx, s, spooler, "ada@example.com", root, true, &out); err != nil {
		t.Fatal(err, out.String())
	}
	if !strings.Contains(out.String(), "INBOX: 2 added") || !strings.Contains(out.String(), "Old: 1 added") || !strings.Contains(out.String(), "Ali: 1 added") {
		t.Errorf("said: %s", out.String())
	}
	if list, err := s.MaildirAccounts(ctx, 0, 10); err != nil || len(list) != 1 || list[0].Path != root {
		t.Fatalf("maildir of the account: %+v, %v", list, err)
	}
	inbox, _ := s.MailboxByRole(ctx, account, store.RoleInbox)
	messages, err := s.MailboxMessages(ctx, account, inbox, store.AllUIDs, false, store.WithMessage, 10)
	if err != nil || len(messages) != 2 || messages[0].UID != 3 || messages[1].UID != 4 {
		t.Fatalf("inbox: %+v, %v", messages, err)
	}
	// The file is the blob, read with CRLF.
	name, lf, err := disk.Path(messages[0].Blob.ID)
	if err != nil || !lf {
		t.Fatalf("blob of 3: %v, %v", lf, err)
	}
	a, _ := os.Stat(name)
	b, _ := os.Stat(three)
	if !os.SameFile(a, b) {
		t.Error("the blob of 3 is a copy")
	}
	f, err := s.OpenMessage(ctx, account, messages[0].ID)
	if err != nil {
		t.Fatal(err)
	}
	if data, _ := io.ReadAll(f); string(data) != "Subject: three\r\nMessage-ID: <3@example.com>\r\n\r\nhello\r\n" {
		t.Errorf("message 3: %q", data)
	}
	f.Close()
	if count, _ := os.ReadDir(filepath.Join(dir, "blobs", "tmp")); len(count) != 0 {
		t.Errorf("left in tmp: %d", len(count))
	}
	// The UID this server gave is in the maildir too, and the other folder has a list now.
	if uids, err := maildir.ReadUIDList(root); err != nil || len(uids.Entries) != 2 || uids.Entries[1] != (maildir.UIDEntry{UID: 4, Base: "1700000004.M4P4.host"}) {
		t.Errorf("uidlist: %+v, %v", uids, err)
	}
	if uids, err := maildir.ReadUIDList(filepath.Join(root, ".Old")); err != nil || len(uids.Entries) != 1 || uids.UIDValidity == 0 {
		t.Errorf("uidlist of Old: %+v, %v", uids, err)
	}

	// Dovecot gets a message and moves it out again before the server takes over: it leaves the
	// list of the maildir as well, and the import takes it out.
	five := filepath.Join(root, "cur", "1700000005.M5P5.host:2,")
	writeFile(t, five, "Subject: five\r\n\r\nhello\r\n")
	if err := maildir.AppendUIDList(root, []maildir.UIDEntry{{UID: 5, Base: "1700000005.M5P5.host"}}); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	if err := importMaildir(ctx, s, spooler, "ada@example.com", root, true, &out); err != nil || !strings.Contains(out.String(), "INBOX: 1 added") {
		t.Fatal(err, out.String())
	}
	os.Remove(five)
	list, err := maildir.ReadUIDList(root)
	if err != nil {
		t.Fatal(err)
	}
	list.Entries = slices.DeleteFunc(list.Entries, func(e maildir.UIDEntry) bool { return e.UID == 5 })
	if err := maildir.WriteUIDList(root, list); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	if err := importMaildir(ctx, s, spooler, "ada@example.com", root, true, &out); err != nil || !strings.Contains(out.String(), "INBOX: 0 added, 0 changed, 1 removed") {
		t.Fatal(err, out.String())
	}

	// The server takes over: no file twice, and the one in new/ goes to cur/.
	sync := &maildirsync.Sync{Store: s, Blobs: disk, Template: filepath.Join(dir, "vmail", "%d", "%n"), Host: "mx", Log: slog.New(slog.DiscardHandler)}
	if err := sync.Run(ctx); err != nil {
		t.Fatal(err)
	}
	var files []string
	filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err == nil && !d.IsDir() && (filepath.Base(filepath.Dir(path)) == "cur" || filepath.Base(filepath.Dir(path)) == "new") {
			rel, _ := filepath.Rel(root, path)
			files = append(files, rel)
		}
		return err
	})
	// The folder with the space has the directory of its name now.
	if !slices.Equal(files, []string{".Ali/cur/1400000002.M2P2.host:2,S", ".Old/cur/1400000001.M1P1.host:2,F", "cur/1700000003.M3P3.host,S=40:2,S", "cur/1700000004.M4P4.host:2,"}) {
		t.Errorf("files after the first sync: %q", files)
	}
	if list, _ := s.MaildirAccounts(ctx, 0, 10); len(list) != 0 {
		t.Errorf("still behind: %+v", list)
	}

	// From now on a message can be in the database before it is in the maildir, also when the list
	// there has a next UID past it: it stays.
	content := spooler.New(1 << 20)
	defer content.Close()
	io.WriteString(content, "Subject: six\r\n\r\nhello\r\n")
	if _, err := s.AddMessage(ctx, account, store.NewMessage{Content: content, Mailboxes: []uint64{inbox}, ReceivedAt: time.Now()}); err != nil {
		t.Fatal(err)
	}
	if list, err = maildir.ReadUIDList(root); err != nil {
		t.Fatal(err)
	}
	list.UIDNext = 7
	if err := maildir.WriteUIDList(root, list); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	if err := importMaildir(ctx, s, spooler, "ada@example.com", root, true, &out); err != nil || !strings.Contains(out.String(), "INBOX: 0 added, 0 changed, 0 removed") {
		t.Fatal(err, out.String())
	}
}

// The scripts of Pigeonhole, with the link to the active one in the home folder.
func TestImportSieve(t *testing.T) {
	ctx := context.Background()
	disk, err := blob.NewDisk(filepath.Join(t.TempDir(), "blobs"))
	if err != nil {
		t.Fatal(err)
	}
	s := store.New(testdb.New(t), disk, changes.NewHub())
	if err := s.AddDomain(ctx, "example.com"); err != nil {
		t.Fatal(err)
	}
	account, err := s.AddAccount(ctx, store.NewAccount{Address: address.Address{Local: "ada", Domain: "example.com"}})
	if err != nil {
		t.Fatal(err)
	}
	home := t.TempDir()
	dir := filepath.Join(home, "sieve")
	writeFile(t, filepath.Join(dir, "main.sieve"), "require \"fileinto\";\nif header :contains \"subject\" \"news\" { fileinto \"News\"; }\n")
	writeFile(t, filepath.Join(dir, "other.sieve"), "keep;\n")
	writeFile(t, filepath.Join(dir, "debug.sieve"), "require \"vnd.dovecot.debug\";\ndebug_log \"hi\";\n")
	writeFile(t, filepath.Join(dir, "main.svbin"), "compiled")
	if err := os.Symlink("sieve/main.sieve", filepath.Join(home, ".dovecot.sieve")); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if err := importSieve(ctx, s, "ada@example.com", dir, &out); err == nil || !strings.Contains(out.String(), "debug: skipped") {
		t.Errorf("%v: %s", err, out.String())
	}
	writeFile(t, filepath.Join(dir, "other.sieve"), "discard;\n")
	if err := importSieve(ctx, s, "ada@example.com", dir, &out); err == nil {
		t.Error("the script that is skipped is not said")
	}
	scripts, err := s.SieveScripts(ctx, account)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, sc := range scripts {
		names = append(names, fmt.Sprintf("%s %v", sc.Name, sc.Active))
	}
	slices.Sort(names)
	if !slices.Equal(names, []string{"main true", "other false"}) {
		t.Errorf("scripts: %v", names)
	}
	if other, err := s.SieveScriptNamed(ctx, account, "other"); err != nil || string(other.Content) != "discard;\n" {
		t.Errorf("other: %q, %v", other.Content, err)
	}
}
