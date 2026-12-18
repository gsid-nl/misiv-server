// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

package queuedir

import (
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gsid-nl/misiv-server/internal/blob"
	"github.com/gsid-nl/misiv-server/internal/store"
)

func newLogFixture(t *testing.T) *fixture {
	t.Helper()
	f := newFixture(t)
	f.WriteLog(true)
	return f
}

func (f *fixture) putIn(text string) string {
	f.t.Helper()
	name, err := f.Put(Envelope{Kind: In, Route: &store.Route{Accounts: []uint64{3}}, Role: store.RoleInbox, Received: time.Now()}, f.spool([]byte(text)))
	if err != nil {
		f.t.Fatal(err)
	}
	return name
}

// found gives the names that a scan of the log finds now.
func (f *fixture) found() []string {
	f.t.Helper()
	var names []string
	if err := f.log.scan(func(name string) { names = append(names, name) }); err != nil {
		f.t.Fatal(err)
	}
	return names
}

func (f *fixture) waiting() int {
	f.t.Helper()
	n, err := f.LogWaiting()
	if err != nil {
		f.t.Fatal(err)
	}
	return n
}

func TestLog(t *testing.T) {
	f := newLogFixture(t)
	var names []string
	for i := range 3 {
		names = append(names, f.putIn(fmt.Sprintf("Subject: %d\r\n\r\nhello\r\n", i)))
	}
	if !InLog(names[0]) {
		t.Fatalf("not in the log: %s", names[0])
	}
	if messages, others := f.names(); len(messages)+len(others) != 0 {
		t.Fatalf("files %v and %v", messages, others)
	}
	if got := f.found(); !slices.Equal(got, names) {
		t.Fatalf("found %v, not %v", got, names)
	}
	if got := f.found(); len(got) != 0 {
		t.Fatalf("found again %v", got)
	}
	if n := f.waiting(); n != 3 {
		t.Errorf("%d waiting", n)
	}
	for i, name := range names {
		e, data := f.read(name)
		if want := fmt.Sprintf("Subject: %d\r\n\r\nhello\r\n", i); string(data) != want || e.Ref.Size != int64(len(want)) || e.Route.Accounts[0] != 3 {
			t.Errorf("%s: %+v and %q", name, e, data)
		}
	}
	// Taken in out of order: the mark only moves past those that are all done.
	if err := f.Remove(names[1]); err != nil {
		t.Fatal(err)
	}
	if n := f.waiting(); n != 3 {
		t.Errorf("%d waiting after the second", n)
	}
	if err := f.Remove(names[0]); err != nil {
		t.Fatal(err)
	}
	if n := f.waiting(); n != 1 {
		t.Errorf("%d waiting after the first two", n)
	}
	if err := f.Remove(names[2]); err != nil {
		t.Fatal(err)
	}
	if n := f.waiting(); n != 0 {
		t.Errorf("%d waiting", n)
	}
	// Another process finds nothing that is not done.
	again, err := Open(f.path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { again.Close() })
	var left []string
	again.log.scan(func(name string) { left = append(left, name) })
	if len(left) != 0 {
		t.Errorf("found again after a restart: %v", left)
	}
	// A large message is a file of its own.
	large := f.putIn("Subject: large\r\n\r\n" + strings.Repeat("x", logMax))
	if InLog(large) {
		t.Errorf("a large message in the log: %s", large)
	}
}

// Full log files are used again once all of their messages were taken in.
func TestLogFull(t *testing.T) {
	logSize = 16 << 10
	t.Cleanup(func() { logSize = 64 << 20 })
	f := newLogFixture(t)
	text := "Subject: some\r\n\r\n" + strings.Repeat("abcdefgh", 300) + "\r\n"
	for round := range 3 {
		var names []string
		for range 20 {
			names = append(names, f.putIn(text))
		}
		got := f.found()
		if !slices.Equal(got, names) {
			t.Fatalf("round %d: found %d of %d", round, len(got), len(names))
		}
		for _, name := range names {
			if err := f.Remove(name); err != nil {
				t.Fatal(err)
			}
		}
		if n := f.waiting(); n != 0 {
			t.Errorf("round %d: %d waiting", round, n)
		}
	}
	files, err := f.log.numbers()
	if err != nil {
		t.Fatal(err)
	}
	// 20 messages of 2.5 KB fill about four files of 16 KB; then they are used again.
	if len(files) < 3 || len(files) > 8 {
		t.Errorf("%d log files", len(files))
	}
}

// Many at the same time share syncs.
func TestLogTogether(t *testing.T) {
	f := newLogFixture(t)
	var wg sync.WaitGroup
	names := make([]string, 200)
	for i := range names {
		wg.Go(func() {
			name, err := f.Put(Envelope{Kind: In, Role: store.RoleInbox}, f.spool(fmt.Appendf(nil, "Subject: %d\r\n\r\nhi\r\n", i)))
			if err != nil {
				t.Error(err)
			}
			names[i] = name
		})
	}
	wg.Wait()
	slices.Sort(names)
	got := f.found()
	slices.Sort(got)
	if !slices.Equal(got, names) || len(slices.Compact(slices.Clone(got))) != 200 {
		t.Errorf("found %d of 200", len(got))
	}
}

// After the writer stopped without its end: a whole record after its last sync is taken in, a
// half one is not, and the file is done once those are.
func TestLogStopped(t *testing.T) {
	f := newLogFixture(t)
	first := f.putIn("Subject: first\r\n\r\nhello\r\n")
	l := f.log
	// A record written, but the writer stopped before it told: it is whole, so it comes in.
	text := "Subject: unsynced\r\n\r\nhello\r\n"
	envelope := []byte(`{"Kind":"in"}`)
	content := f.spool([]byte(text))
	unsynced, err := l.append(&logPut{envelope: envelope, content: content, size: int64(len(text))}, recordHeaderSize+int64(len(envelope)+len(text)))
	if err != nil {
		t.Fatal(err)
	}
	// And half of another one.
	half := make([]byte, recordHeaderSize)
	copy(half, recordMagic)
	binary.LittleEndian.PutUint32(half[4:], l.gen)
	half[8] = kindMessage
	binary.LittleEndian.PutUint32(half[16:], 100)
	if _, err := l.f.WriteAt(half, l.size); err != nil {
		t.Fatal(err)
	}
	path := l.f.Name()
	l.f.Close()
	l.f = nil

	again, err := Open(f.path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { again.Close() })
	var names []string
	if err := again.log.scan(func(name string) { names = append(names, name) }); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(names, []string{first, unsynced}) {
		t.Fatalf("found %v", names)
	}
	for _, name := range names {
		if err := again.Remove(name); err != nil {
			t.Fatal(err)
		}
	}
	file, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	if _, state, err := readLogHeader(file); err != nil || state != stateFree {
		t.Errorf("not free: %d, %v", state, err)
	}
	// It is used again, with the next generation; the old records are not found again.
	next := f.putIn("Subject: next\r\n\r\nhello\r\n")
	if n, ok := parseLogName(next); !ok || n.gen != 2 || n.offset != logHeaderSize {
		t.Errorf("next is %s", next)
	}
	names = nil
	again.log.scan(func(name string) { names = append(names, name) })
	if !slices.Equal(names, []string{next}) {
		t.Errorf("found %v", names)
	}
	if _, _, err := again.Read(first); err != ErrDone {
		t.Errorf("an old one: %v", err)
	}
}

// A message in the log that fails goes to the folder failed as a file, and comes back as one.
func TestLogFail(t *testing.T) {
	f := newLogFixture(t)
	name := f.putIn("Subject: fails\r\n\r\nhello\r\n")
	f.found()
	if err := f.Fail(name, "no good"); err != nil {
		t.Fatal(err)
	}
	if n := f.waiting(); n != 0 {
		t.Errorf("%d waiting", n)
	}
	list, err := f.Failed()
	if err != nil || len(list) != 1 {
		t.Fatalf("failed %v, %v", list, err)
	}
	m := list[0]
	if InLog(m.Name) || m.Reason != "no good" || m.Envelope.Route.Accounts[0] != 3 || m.Size != int64(len("Subject: fails\r\n\r\nhello\r\n")) {
		t.Errorf("failed %+v", m)
	}
	if err := f.Retry(m.Name); err != nil {
		t.Fatal(err)
	}
	if _, data := f.read(m.Name); string(data) != "Subject: fails\r\n\r\nhello\r\n" {
		t.Errorf("back with %q", data)
	}
}

// Watch finds what is written in the log, also by another process.
func TestLogWatch(t *testing.T) {
	f := newLogFixture(t)
	before := f.putIn("Subject: before\r\n\r\nhello\r\n")
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	found := make(chan string, 10)
	go f.Watch(ctx, func(name string, check bool) { found <- name })
	writer, err := Open(f.path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { writer.Close() })
	after, err := writer.Put(Envelope{Kind: In, Role: store.RoleInbox}, f.spool([]byte("Subject: after\r\n\r\nhello\r\n")))
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for len(got) < 2 {
		select {
		case name := <-found:
			got = append(got, name)
		case <-time.After(5 * time.Second):
			t.Fatalf("found only %v", got)
		}
	}
	slices.Sort(got)
	want := []string{before, after}
	slices.Sort(want)
	if !slices.Equal(got, want) {
		t.Errorf("found %v, not %v", got, want)
	}
	_, data := f.read(after)
	if !bytes.Equal(data, []byte("Subject: after\r\n\r\nhello\r\n")) {
		t.Errorf("read %q", data)
	}
}

// A message to send goes in the log too, and is found by its ID until it is taken in.
func TestLogOut(t *testing.T) {
	f := newLogFixture(t)
	ref, _ := f.spool([]byte("sent before")).Ref()
	before, err := f.Put(Envelope{Kind: Out, Out: &store.NewOutgoing{ID: 7, Account: 3, Blob: ref, Offset: 2}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	text := "Subject: out\r\n\r\nbye\r\n"
	name, err := f.Put(Envelope{Kind: Out, Out: &store.NewOutgoing{ID: 8, Account: 3}}, f.spool([]byte(text)))
	if err != nil {
		t.Fatal(err)
	}
	if !InLog(before) || !InLog(name) {
		t.Fatalf("not in the log: %s and %s", before, name)
	}
	if e, data := f.read(before); e.Kind != Out || e.Out.Blob != ref || e.Out.Offset != 2 || e.Ref != (blob.Ref{}) || len(data) != 0 || e.Received.IsZero() {
		t.Errorf("a blob already: %+v and %q", e, data)
	}
	if e, data := f.read(name); e.Out.ID != 8 || e.Ref.Size != int64(len(text)) || string(data) != text {
		t.Errorf("with its message: %+v and %q", e, data)
	}
	// Also for another process.
	other, err := Open(f.path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { other.Close() })
	for _, d := range []*Dir{f.Dir, other} {
		for _, id := range []uint64{7, 8} {
			if e, ok := d.Waiting(id); !ok || e.Out.ID != id {
				t.Errorf("%d not waiting: %+v", id, e)
			}
		}
		if _, ok := d.Waiting(9); ok {
			t.Error("9 is waiting")
		}
	}
	f.found()
	if err := f.Remove(before); err != nil {
		t.Fatal(err)
	}
	if _, ok := f.Waiting(7); ok {
		t.Error("7 is still waiting")
	}
	// One that fails is a file with the name of a message to send.
	if err := f.Fail(name, "no good"); err != nil {
		t.Fatal(err)
	}
	list, err := f.Failed()
	if err != nil || len(list) != 1 || list[0].Name != OutName(8) {
		t.Fatalf("failed %+v, %v", list, err)
	}
	if _, ok := f.Waiting(8); ok {
		t.Error("8 is still waiting")
	}
}
