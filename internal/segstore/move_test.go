// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

package segstore

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/gsid-nl/misiv-server/internal/blob"
	"github.com/gsid-nl/misiv-server/internal/db"
)

// files is a store of a file per blob, as before segments.
type files struct {
	*fixture
	disk *blob.Disk
}

func (f *fixture) files() *files {
	f.t.Helper()
	disk, err := blob.NewDisk(filepath.Join(f.t.TempDir(), "blobs"))
	if err != nil {
		f.t.Fatal(err)
	}
	return &files{f, disk}
}

// put stores a blob as a file, and in the database.
func (o *files) put(data []byte) blob.ID {
	o.t.Helper()
	spool := o.spooler.New(int64(len(data)))
	if _, err := spool.Write(data); err != nil {
		o.t.Fatal(err)
	}
	if err := spool.Flush(); err != nil {
		o.t.Fatal(err)
	}
	if err := o.disk.Put(o.ctx, spool); err != nil {
		o.t.Fatal(err)
	}
	id := blob.ID(sha256.Sum256(data))
	o.exec(db.DialectOf(o.db).Ignore("INSERT IGNORE INTO blobs (hash, size) VALUES (?, ?)"), id[:], len(data))
	return id
}

func (f *fixture) exec(query string, args ...any) {
	f.t.Helper()
	if _, err := f.db.ExecContext(f.ctx, query, args...); err != nil {
		f.t.Fatal(err)
	}
}

func (f *fixture) account(id uint64) {
	f.exec("INSERT INTO accounts (id, created_at) VALUES (?, CURRENT_TIMESTAMP(3))", id)
}

func (f *fixture) message(account uint64, id blob.ID, size int, received time.Time) {
	f.exec("INSERT INTO messages (account_id, blob_hash, size, received_at, created_modseq, modseq) VALUES (?, ?, ?, ?, 1, 1)",
		account, id[:], size, received)
}

// accountOf gives the account of the segment a blob is in, and its generation.
func (f *fixture) accountOf(id blob.ID) (account uint64, generation int) {
	f.t.Helper()
	if err := f.db.QueryRowContext(f.ctx, "SELECT s.account_id, s.generation FROM blob_locations l JOIN segments s ON s.id = l.segment_id WHERE l.hash = ?", id[:]).
		Scan(&account, &generation); err != nil {
		f.t.Fatalf("blob %s: %v", id, err)
	}
	return account, generation
}

func TestMove(t *testing.T) {
	f := newFixture(t)
	f.maxSize = 40 << 10
	var logged bytes.Buffer
	f.log = slog.New(slog.NewTextHandler(&logged, nil))
	o := f.files()
	f.SetOld(o.disk)
	f.account(1)
	f.account(2)
	content := map[blob.ID][]byte{}
	keep := func(data []byte) blob.ID {
		id := o.put(data)
		content[id] = data
		return id
	}

	// Account 1: messages that came in the other way round than they were added.
	start := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	var first []blob.ID
	for i := range 30 {
		data := noise(2000+100*i, uint64(i))
		id := keep(data)
		f.message(1, id, len(data), start.Add(time.Duration(30-i)*time.Hour))
		first = append(first, id)
	}
	// One in both accounts, and one of account 1 that Dovecot keeps with LF.
	shared := keep(message(3000, 100))
	f.message(2, shared, 3000, start)
	f.message(1, shared, 3000, start)
	withLF := []byte("Subject: lf\n\nline one\nline two\n")
	crlf := bytes.ReplaceAll(withLF, []byte("\n"), []byte("\r\n"))
	lfID := blob.ID(sha256.Sum256(crlf))
	lfPath := filepath.Join(t.TempDir(), "1.M1P1.host,S=50:2,S")
	if err := os.WriteFile(lfPath, withLF, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := o.disk.AdoptLF(lfPath, lfID); err != nil {
		t.Fatal(err)
	}
	content[lfID] = crlf
	f.exec("INSERT INTO blobs (hash, size) VALUES (?, ?)", lfID[:], len(crlf))
	f.message(1, lfID, len(crlf), start.Add(100*time.Hour))

	// Account 2: an upload, a message that is in a segment already as well, and one whose file
	// does not have the bytes of its name.
	upload := keep(message(1500, 200))
	f.exec("INSERT INTO uploads (account_id, hash, created_at) VALUES (2, ?, CURRENT_TIMESTAMP(3))", upload[:])
	twice := keep(message(1700, 201))
	f.put(2, content[twice])
	f.message(2, twice, 1700, start)
	wrong := blob.ID(sha256.Sum256([]byte("what it should have been")))
	broken := []byte("Subject: broken\r\n\r\nnot what its name says\r\n")
	if err := os.WriteFile(filepath.Join(o.disk.Dir(), wrong.String()[:2], wrong.String()), broken, 0o600); err != nil {
		t.Fatal(err)
	}
	f.exec("INSERT INTO blobs (hash, size) VALUES (?, ?)", wrong[:], len(broken))
	f.message(2, wrong, len(broken), start)
	// Nobody's: a file the database does not know.
	orphan := keep(message(900, 300))
	f.exec("DELETE FROM blobs WHERE hash = ?", orphan[:])
	// Removed before it was moved.
	gone := keep(message(1200, 400))
	f.message(2, gone, 1200, start)

	// Before: read from the files, and removed there.
	for id, data := range content {
		if got := f.read(id); !bytes.Equal(got, data) {
			t.Fatalf("blob %s before moving: %d bytes, want %d", id, len(got), len(data))
		}
	}
	f.exec("DELETE FROM messages WHERE blob_hash = ?", gone[:])
	if err := f.Delete(f.ctx, gone); err != nil {
		t.Fatal(err)
	}
	delete(content, gone)
	if refs, err := f.List(f.ctx, upload[0]); err != nil || !containsRef(refs, upload) {
		t.Fatalf("List does not give a blob in the files: %v", err)
	}

	// Only for an account whose messages are all in segments: not 2, with the broken one.
	var after []uint64
	f.SetAfterMove(func(_ context.Context, account uint64) error {
		after = append(after, account)
		return nil
	})
	runs := 0
	for more := true; more; runs++ {
		var err error
		if more, err = f.Move(f.ctx); err != nil {
			t.Fatal(err)
		}
		if runs > 300 {
			t.Fatal("Move does not end")
		}
	}
	if !slices.Equal(after, []uint64{1}) || !strings.Contains(logged.String(), "1 of its messages are not in segments yet") {
		t.Errorf("after the move of %v:\n%s", after, logged.String())
	}
	// The broken one stays in the files, and is read from there.
	if f.Moved() {
		t.Error("all moved, with a broken file")
	}
	if got := f.read(wrong); !bytes.Equal(got, broken) {
		t.Errorf("the broken file reads %q", got)
	}
	if more, err := f.Move(f.ctx); more || err != nil {
		t.Errorf("moving again: %v, %v", more, err)
	}
	for id, data := range content {
		if got := f.read(id); !bytes.Equal(got, data) {
			t.Errorf("blob %s after moving: %d bytes, want %d", id, len(got), len(data))
		}
	}
	if _, err := f.Open(f.ctx, gone); !errors.Is(err, blob.ErrNotFound) {
		t.Errorf("a removed blob was moved: %v", err)
	}
	for id, want := range map[blob.ID]uint64{first[0]: 1, shared: 1, lfID: 1, upload: 2, twice: 2, orphan: 0} {
		account, generation := f.accountOf(id)
		if account != want {
			t.Errorf("blob %s is in a segment of account %d, want %d", id, account, want)
		}
		if id != twice && generation != moveGeneration {
			t.Errorf("blob %s is in a segment of generation %d", id, generation)
		}
	}
	if !strings.Contains(logged.String(), "not the bytes its name stands for") || !strings.Contains(logged.String(), wrong.String()) {
		t.Errorf("the broken file is not in the log:\n%s", logged.String())
	}

	// The messages of account 1 are in the order they came in, in sealed segments of their own.
	if n := f.count("SELECT COUNT(*) FROM segments WHERE account_id = 1 AND (sealed = 0 OR generation <> ?)", moveGeneration); n != 0 {
		t.Errorf("%d segments of account 1 that are not sealed, or not of moving", n)
	}
	if n := f.count("SELECT COUNT(*) FROM segments WHERE account_id = 1"); n < 2 {
		t.Errorf("account 1 has %d segments, want more", n)
	}
	rows, err := f.db.QueryContext(f.ctx, `SELECT l.hash FROM blob_locations l JOIN segments s ON s.id = l.segment_id
		WHERE s.account_id = 1 ORDER BY l.segment_id, l.position`)
	if err != nil {
		t.Fatal(err)
	}
	var order []blob.ID
	if err := scanRows(rows, func() error {
		var hash []byte
		err := rows.Scan(&hash)
		order = append(order, blob.ID(hash))
		return err
	}); err != nil {
		t.Fatal(err)
	}
	want := []blob.ID{shared}
	for i := range first {
		want = append(want, first[len(first)-1-i])
	}
	want = append(want, lfID)
	if len(order) != len(want) {
		t.Fatalf("account 1 has %d blobs in segments, want %d", len(order), len(want))
	}
	for i := range want {
		if order[i] != want[i] {
			t.Fatalf("blob %d of account 1 is %s, want %s", i, order[i], want[i])
		}
	}
	if n := f.count("SELECT COUNT(*) FROM segments WHERE generation = ? AND dead <> 0", moveGeneration); n != 0 {
		t.Errorf("%d segments of moving with dead bytes", n)
	}

	// Once the broken one is gone, a process that starts again removes the directory, and
	// another that still has the files finds out.
	other, err := New(f.db, f.dir, "test", slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	other.SetOld(o.disk)
	if err := o.disk.Delete(f.ctx, wrong); err != nil {
		t.Fatal(err)
	}
	again, err := New(f.db, f.dir, "test", slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	defer again.Close()
	again.SetOld(o.disk)
	for more := true; more; {
		if more, err = again.Move(f.ctx); err != nil {
			t.Fatal(err)
		}
	}
	if !again.Moved() {
		t.Error("not all moved")
	}
	if _, err := os.Stat(o.disk.Dir()); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("the directory of the files is still there: %v", err)
	}
	if more, err := other.Move(f.ctx); more || err != nil {
		t.Errorf("another process moves: %v, %v", more, err)
	}
	if !other.Moved() {
		t.Error("another process does not know that all was moved")
	}
}

// TestMoveLocked: one process moves at a time.
func TestMoveLocked(t *testing.T) {
	f := newFixture(t)
	o := f.files()
	f.SetOld(o.disk)
	dir, err := os.Open(o.disk.Dir())
	if err != nil {
		t.Fatal(err)
	}
	defer dir.Close()
	if err := lockDir(dir); err != nil {
		t.Fatal(err)
	}
	if more, err := f.Move(f.ctx); more || err != nil {
		t.Errorf("moved while another moves: %v, %v", more, err)
	}
	if f.Moved() {
		t.Error("done while another moves")
	}
}

// TestMoveWhileReading: a blob can be read all the time it is being moved.
func TestMoveWhileReading(t *testing.T) {
	f := newFixture(t)
	f.maxSize = 64 << 10
	o := f.files()
	f.SetOld(o.disk)
	f.account(1)
	content := map[blob.ID][]byte{}
	for i := range 300 {
		data := noise(1000+i, uint64(1000+i))
		id := o.put(data)
		f.message(1, id, len(data), time.Date(2026, 1, 1, 0, i, 0, 0, time.UTC))
		content[id] = data
	}
	stop := make(chan struct{})
	failed := make(chan error, 1)
	go func() {
		defer close(failed)
		for {
			for id, data := range content {
				select {
				case <-stop:
					return
				default:
				}
				r, err := f.Open(f.ctx, id)
				if err == nil {
					var got bytes.Buffer
					_, err = got.ReadFrom(r)
					r.Close()
					if err == nil && !bytes.Equal(got.Bytes(), data) {
						err = errors.New("other bytes")
					}
				}
				if err != nil {
					failed <- fmt.Errorf("blob %s: %w", id, err)
					return
				}
			}
		}
	}()
	for more := true; more; {
		var err error
		if more, err = f.Move(f.ctx); err != nil {
			t.Fatal(err)
		}
	}
	close(stop)
	if err := <-failed; err != nil {
		t.Error(err)
	}
	if !f.Moved() {
		t.Error("not all moved")
	}
}
