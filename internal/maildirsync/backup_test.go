// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

package maildirsync

import (
	"context"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"github.com/gsid-nl/misiv-server/internal/store"
)

// dovecotMaildir makes a maildir as Dovecot leaves it: folders, a file with two names, a symbolic link to
// the active Sieve script, and search indexes.
func dovecotMaildir(t *testing.T, root string) {
	t.Helper()
	at := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	for name, content := range map[string]string{
		"cur/1.M1P1.host,S=5:2,S":         "hello",
		".Sent/cur/2.M2P2.host,S=3:2,S":   "bye",
		"sieve/rules.sieve":               "keep;",
		"dovecot-uidlist":                 "3 V1 N3\n",
		"fts-flatcurve/index.1/postlist":  "0123456789",
		".Sent/fts-flatcurve/current.2/x": "01234",
	} {
		p := filepath.Join(root, name)
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chtimes(p, at, at); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Link(filepath.Join(root, "cur/1.M1P1.host,S=5:2,S"), filepath.Join(root, ".Sent/cur/3.M3P3.host,S=5:2,S")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("sieve/rules.sieve", filepath.Join(root, ".dovecot.sieve")); err != nil {
		t.Fatal(err)
	}
}

func TestBackup(t *testing.T) {
	for _, copies := range []bool{false, true} {
		t.Run(map[bool]string{false: "rename", true: "copy"}[copies], func(t *testing.T) {
			if copies {
				rename = func(string, string) error { return &os.LinkError{Op: "rename", Err: syscall.EXDEV} }
				t.Cleanup(func() { rename = os.Rename })
			}
			path := filepath.Join(t.TempDir(), "vmail", "example.com", "ada")
			to := filepath.Join(t.TempDir(), "mailbackup", "example.com", "ada")
			dovecotMaildir(t, path)
			// What a copy that stopped halfway left.
			if err := os.MkdirAll(to+".partial/cur", 0o700); err != nil {
				t.Fatal(err)
			}
			moved, err := Backup(context.Background(), path, to)
			if err != nil {
				t.Fatal(err)
			}
			// The file with two names counts once, the link with the length of where it goes.
			if want := (Moved{Files: 5, Dirs: 5, Bytes: 38, Index: 15}); moved != want {
				t.Errorf("moved %+v, want %+v", moved, want)
			}
			if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
				t.Errorf("the maildir is still there: %v", err)
			}
			for name, want := range map[string]string{"cur/1.M1P1.host,S=5:2,S": "hello", ".Sent/cur/3.M3P3.host,S=5:2,S": "hello", ".Sent/cur/2.M2P2.host,S=3:2,S": "bye", ".dovecot.sieve": "keep;"} {
				if got, err := os.ReadFile(filepath.Join(to, name)); err != nil || string(got) != want {
					t.Errorf("%s: %q, %v", name, got, err)
				}
			}
			one, _ := os.Stat(filepath.Join(to, "cur/1.M1P1.host,S=5:2,S"))
			two, _ := os.Stat(filepath.Join(to, ".Sent/cur/3.M3P3.host,S=5:2,S"))
			if !os.SameFile(one, two) {
				t.Error("a file with two names became two files")
			}
			if !one.ModTime().Equal(time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)) {
				t.Errorf("the time of a file is %v", one.ModTime())
			}
			if link, err := os.Readlink(filepath.Join(to, ".dovecot.sieve")); err != nil || link != "sieve/rules.sieve" {
				t.Errorf("the link is %q, %v", link, err)
			}
			for _, gone := range []string{"fts-flatcurve", ".Sent/fts-flatcurve"} {
				if _, err := os.Lstat(filepath.Join(to, gone)); !errors.Is(err, os.ErrNotExist) {
					t.Errorf("%s is in the backup: %v", gone, err)
				}
			}
			if _, err := os.Lstat(to + ".partial"); !errors.Is(err, os.ErrNotExist) {
				t.Errorf("the partial copy is still there: %v", err)
			}

			// Once more: there is nothing to move.
			if moved, err := Backup(context.Background(), path, to); err != nil || moved != (Moved{}) {
				t.Errorf("again: %+v, %v", moved, err)
			}
		})
	}
}

// A backup that is there already is not overwritten, and the maildir stays.
func TestBackupThere(t *testing.T) {
	path := filepath.Join(t.TempDir(), "ada")
	to := filepath.Join(t.TempDir(), "ada")
	dovecotMaildir(t, path)
	if err := os.Mkdir(to, 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := Backup(context.Background(), path, to); !errors.Is(err, ErrBackupThere) {
		t.Fatalf("%v, want %v", err, ErrBackupThere)
	}
	if got, err := os.ReadFile(filepath.Join(path, "cur/1.M1P1.host,S=5:2,S")); err != nil || string(got) != "hello" {
		t.Errorf("the maildir: %q, %v", got, err)
	}
	if _, err := Backup(context.Background(), "ada", to); err == nil {
		t.Error("a relative path is taken")
	}
}

// The maildir of an account goes by the template, and the account has none after it.
func TestBackupAccount(t *testing.T) {
	f := newFixture(t)
	f.run()
	if _, err := os.Stat(filepath.Join(f.root, "cur")); err != nil {
		t.Fatalf("no maildir to move: %v", err)
	}
	template := filepath.Join(t.TempDir(), "mailbackup", "%d", "%n")
	log := slog.New(slog.DiscardHandler)
	if err := BackupAccount(f.ctx, f.store, template, f.account, log); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(Path(template, "ada", "example.com"), "cur")); err != nil {
		t.Errorf("the backup: %v", err)
	}
	if _, err := os.Lstat(f.root); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("the maildir is still there: %v", err)
	}
	if path, err := f.store.MaildirPath(f.ctx, f.account); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("the account still has the maildir %q: %v", path, err)
	}
	// Once more, and for an account that never had one: nothing to do.
	if err := BackupAccount(f.ctx, f.store, template, f.account, log); err != nil {
		t.Error(err)
	}
}
