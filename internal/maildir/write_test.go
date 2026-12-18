// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

package maildir

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"
)

func TestFolderDir(t *testing.T) {
	for _, c := range []struct {
		path []string
		want string
	}{
		{[]string{"INBOX"}, "/m"},
		{[]string{"Inbox"}, "/m"},
		{[]string{"INBOX", "Sub"}, "/m/.INBOX.Sub"},
		{[]string{"Archief", "2023"}, "/m/.Archief.2023"},
		{[]string{"Été"}, "/m/.&AMk-t&AOk-"},
		{[]string{"v1.2"}, "/m/.v1_2"},
	} {
		if got := FolderDir("/m", c.path); got != c.want {
			t.Errorf("%q: %s, want %s", c.path, got, c.want)
		}
	}
}

func TestFileName(t *testing.T) {
	if got := FileName("1.M2P0.host,S=3", "SaFRb"); got != "1.M2P0.host,S=3:2,FRSab" {
		t.Errorf("name %s", got)
	}
	if got := FileName("b", ""); got != "b:2," {
		t.Errorf("name %s", got)
	}
	if got := Base(time.Unix(1700000000, 0), 42, "mail/one:two", 100, 104); got != `1700000000.M42P0.mail\057one\072two,S=100,W=104` {
		t.Errorf("base %s", got)
	}
	if got := Base(time.Unix(1700000000, 0), 42, "mx", 100, 100); got != "1700000000.M42P0.mx,S=100" {
		t.Errorf("base %s", got)
	}
}

func TestUIDList(t *testing.T) {
	dir := t.TempDir()
	if list, err := ReadUIDList(dir); err != nil || list.UIDValidity != 0 || len(list.Entries) != 0 {
		t.Fatalf("without a list: %+v, %v", list, err)
	}
	guid := NewGUID()
	if len(guid) != 32 || guid == NewGUID() {
		t.Fatalf("guid %s", guid)
	}
	list := UIDList{UIDValidity: 1700000000, UIDNext: 3, GUID: guid, Entries: []UIDEntry{
		{UID: 1, Base: "1.M1P0.host,S=10"},
		{UID: 2, Fields: "W30", Base: "2.M2P0.host"},
	}}
	if err := WriteUIDList(dir, list); err != nil {
		t.Fatal(err)
	}
	if err := AppendUIDList(dir, []UIDEntry{{UID: 7, Base: "7.M7P0.host"}}); err != nil {
		t.Fatal(err)
	}
	got, err := ReadUIDList(dir)
	if err != nil {
		t.Fatal(err)
	}
	want := list
	want.UIDNext = 8
	want.Entries = append(slices.Clone(list.Entries), UIDEntry{UID: 7, Base: "7.M7P0.host"})
	if got.UIDValidity != want.UIDValidity || got.UIDNext != want.UIDNext || got.GUID != want.GUID || !slices.Equal(got.Entries, want.Entries) {
		t.Fatalf("read %+v\nwant %+v", got, want)
	}
	// The way the importer reads it, so after Dovecot added to the end.
	if v, n, err := readUIDHeader(dir); v != 1700000000 || n != 8 || err != nil {
		t.Errorf("header %d %d %v", v, n, err)
	}
	if uids, err := readUIDs(dir); err != nil || uids["2.M2P0.host"] != 2 || uids["7.M7P0.host"] != 7 {
		t.Errorf("uids %v %v", uids, err)
	}

	// Dovecot has it now; a lock left behind by a process that is gone is taken over.
	lockName := filepath.Join(dir, "dovecot-uidlist.lock")
	write(t, lockName, "")
	if err := AppendUIDList(dir, []UIDEntry{{UID: 8, Base: "8"}}); !errors.Is(err, ErrLocked) {
		t.Fatalf("while locked: %v", err)
	}
	old := time.Now().Add(-time.Hour)
	if err := os.Chtimes(lockName, old, old); err != nil {
		t.Fatal(err)
	}
	if err := WriteUIDList(dir, list); err != nil {
		t.Fatalf("an old lock: %v", err)
	}
	if _, err := os.Stat(lockName); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("lock left: %v", err)
	}
}

func TestWriteForFolders(t *testing.T) {
	root := t.TempDir()
	if err := MakeFolder(root, true); err != nil {
		t.Fatal(err)
	}
	sub := FolderDir(root, []string{"Archief", "Été"})
	for range 2 {
		if err := MakeFolder(sub, false); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := os.Stat(filepath.Join(sub, "maildirfolder")); err != nil {
		t.Error(err)
	}
	if _, err := os.Stat(filepath.Join(root, "maildirfolder")); err == nil {
		t.Error("the inbox is marked as a folder")
	}
	var keywords [26]string
	keywords[0], keywords[3] = "$Forwarded", "$junk"
	if err := WriteKeywords(sub, keywords); err != nil {
		t.Fatal(err)
	}
	if got, err := ReadKeywords(sub); err != nil || got != keywords {
		t.Errorf("keywords %q %v", got, err)
	}
	if err := WriteUIDList(sub, UIDList{UIDValidity: 5, UIDNext: 1, GUID: NewGUID()}); err != nil {
		t.Fatal(err)
	}
	if err := WriteSubscriptions(root, [][]string{{"Archief", "Été"}}); err != nil {
		t.Fatal(err)
	}
	folders, err := Folders(root)
	if err != nil {
		t.Fatal(err)
	}
	if len(folders) != 2 || folders[1].Name() != "Archief/Été" || !folders[1].Subscribed || folders[1].UIDValidity != 5 {
		t.Fatalf("folders %+v", folders)
	}
	entries, _ := os.ReadDir(root)
	for _, e := range entries {
		if e.Name() != "subscriptions" && !e.IsDir() {
			t.Errorf("left in the maildir: %s", e.Name())
		}
	}
}
