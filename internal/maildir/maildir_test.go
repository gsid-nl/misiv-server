// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

package maildir

import (
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"
)

// write makes a file and its folders.
func write(t *testing.T, name, text string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(name), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(name, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
}

// folder makes the folders of Maildir.
func folder(t *testing.T, dir string) {
	t.Helper()
	for _, sub := range []string{"cur", "new", "tmp"} {
		if err := os.MkdirAll(filepath.Join(dir, sub), 0o700); err != nil {
			t.Fatal(err)
		}
	}
}

func TestDovecot(t *testing.T) {
	root := t.TempDir()
	folder(t, root)
	write(t, filepath.Join(root, "dovecot-uidlist"), "3 V1700000000 N5 G3085f01b7f11094c501100008c4a11c1\n"+
		"1 :1700000001.M1P1.host,S=10,W=12\n"+
		"2 W30 :1700000002.M2P2.host:2,S\n"+
		"4 :1700000004.M4P4.host\n")
	write(t, filepath.Join(root, "dovecot-keywords"), "0 $Junk\n1 NonJunk\n")
	write(t, filepath.Join(root, "cur", "1700000001.M1P1.host,S=10,W=12:2,FRSab"), "one\n")
	write(t, filepath.Join(root, "cur", "1700000002.M2P2.host:2,"), "two\n")
	write(t, filepath.Join(root, "new", "1700000004.M4P4.host"), "four\n")
	write(t, filepath.Join(root, "new", "1700000009.M9P9.host"), "not seen by Dovecot\n")
	for _, name := range []string{".Sent", ".Archief.2023", ".&AMk-t&AOk-", ".Junk", ".Ali ", ".Junk "} {
		folder(t, filepath.Join(root, name))
	}
	// What Dovecot keeps for duplicates is no folder, even with a cur in it.
	write(t, filepath.Join(root, ".dovecot.lda-dupes"), "dupes\n")
	folder(t, filepath.Join(root, ".dovecot.lda-dupes.locks"))
	write(t, filepath.Join(root, ".Sent", "dovecot-uidlist"), "1 1600000000 8\n3 1600000003.M3P3.host\n")
	write(t, filepath.Join(root, ".Sent", "cur", "1600000003.M3P3.host:2,ST"), "sent\n")
	write(t, filepath.Join(root, "subscriptions"), "V\t2\nSent\nArchief\t2023\nAli \n")

	folders, err := Folders(root)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, f := range folders {
		names = append(names, f.Name())
	}
	// Archief itself is not there: Dovecot can have that.
	if !slices.Equal(names, []string{"Ali", "INBOX", "Junk", "Junk (2)", "Sent", "Été", "Archief/2023"}) {
		t.Fatalf("folders: %q", names)
	}
	byName := map[string]Folder{}
	for _, f := range folders {
		byName[f.Name()] = f
	}
	if f := byName["INBOX"]; f.UIDValidity != 1700000000 || f.UIDNext != 5 || !f.Subscribed {
		t.Errorf("inbox: %+v", f)
	}
	if f := byName["Sent"]; f.UIDValidity != 1600000000 || f.UIDNext != 8 || !f.Subscribed {
		t.Errorf("sent: %+v", f)
	}
	if f := byName["Junk"]; f.UIDValidity != 0 || f.Subscribed {
		t.Errorf("junk: %+v", f)
	}
	if !byName["Archief/2023"].Subscribed || byName["Été"].Subscribed {
		t.Error("subscriptions")
	}
	// Without the space at the end, which Dovecot allows: where it is stays the same.
	if f := byName["Ali"]; !f.Subscribed || f.Dir != filepath.Join(root, ".Ali ") {
		t.Errorf("ali: %+v", f)
	}
	if f := byName["Junk (2)"]; f.Dir != filepath.Join(root, ".Junk ") || byName["Junk"].Dir != filepath.Join(root, ".Junk") {
		t.Errorf("junk (2): %+v", f)
	}

	messages, err := byName["INBOX"].Messages()
	if err != nil {
		t.Fatal(err)
	}
	type got struct {
		uid      uint32
		flags    string
		keywords []string
		size     int64
	}
	var list []got
	for _, m := range messages {
		list = append(list, got{m.UID, m.Flags, m.Keywords, m.Size})
		if m.Received.IsZero() || time.Since(m.Received) > time.Hour {
			t.Errorf("received at %v", m.Received)
		}
	}
	want := []got{{1, "FRS", []string{"$Junk", "NonJunk"}, 4}, {2, "", nil, 4}, {4, "", nil, 5}, {0, "", nil, 20}}
	if !slices.EqualFunc(list, want, func(a, b got) bool {
		return a.uid == b.uid && a.flags == b.flags && slices.Equal(a.keywords, b.keywords) && a.size == b.size
	}) {
		t.Errorf("messages: %+v", list)
	}
	sent, err := byName["Sent"].Messages()
	if err != nil || len(sent) != 1 || sent[0].UID != 3 || !sent[0].Has('T') || !sent[0].Has('S') {
		t.Errorf("sent: %+v, %v", sent, err)
	}
	if _, err := Folders(filepath.Join(root, "cur")); err == nil {
		t.Error("a folder without cur/ is a maildir")
	}
}
