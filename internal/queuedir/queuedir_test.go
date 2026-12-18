// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

package queuedir

import (
	"bytes"
	"context"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/gsid-nl/misiv-server/internal/blob"
	"github.com/gsid-nl/misiv-server/internal/store"
)

type fixture struct {
	*Dir
	t       *testing.T
	spooler *blob.Spooler
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	dir := t.TempDir()
	d, err := Open(filepath.Join(dir, "queue"))
	if errors.Is(err, ErrNoAttributes) {
		t.Skip(err)
	}
	if err != nil {
		t.Fatal(err)
	}
	// A file per message, as these tests look at them; log_test.go has the log.
	d.WriteLog(false)
	t.Cleanup(func() { d.Close() })
	spooler, err := blob.NewSpooler(filepath.Join(dir, "spool"))
	if err != nil {
		t.Fatal(err)
	}
	return &fixture{Dir: d, t: t, spooler: spooler}
}

func (f *fixture) spool(data []byte) *blob.Spool {
	f.t.Helper()
	s := f.spooler.New(64 << 20)
	f.t.Cleanup(func() { s.Close() })
	if _, err := s.Write(data); err != nil {
		f.t.Fatal(err)
	}
	return s
}

// names gives the messages in the folder, and the other files.
func (f *fixture) names() (messages, others []string) {
	f.t.Helper()
	entries, err := os.ReadDir(f.path)
	if err != nil {
		f.t.Fatal(err)
	}
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		if message(entry.Name()) {
			messages = append(messages, entry.Name())
		} else {
			others = append(others, entry.Name())
		}
	}
	return messages, others
}

// read gives the envelope and the bytes of a queue file.
func (f *fixture) read(name string) (Envelope, []byte) {
	f.t.Helper()
	e, file, err := f.Read(name)
	if err != nil {
		f.t.Fatal(err)
	}
	defer file.Close()
	data, err := io.ReadAll(io.NewSectionReader(file, 0, 1<<62))
	if err != nil {
		f.t.Fatal(err)
	}
	return e, data
}

func TestPut(t *testing.T) {
	f := newFixture(t)
	received := time.Date(2026, 12, 17, 12, 0, 0, 0, time.UTC)
	in := Envelope{Kind: In, Route: &store.Route{Accounts: []uint64{3, 4}}, Role: store.RoleInbox, Received: received, Junk: map[uint64]float64{4: 0.9}}
	if _, err := f.Put(in, f.spool([]byte("hello"))); err != nil {
		t.Fatal(err)
	}
	messages, others := f.names()
	if len(messages) != 1 || len(others) != 0 || !strings.HasPrefix(messages[0], "in-") {
		t.Fatalf("the folder has %v and %v", messages, others)
	}
	e, data := f.read(messages[0])
	if string(data) != "hello" || e.Ref.Size != 5 || e.Kind != In || e.Role != store.RoleInbox || !e.Received.Equal(received) || e.Junk[4] != 0.9 ||
		len(e.Route.Accounts) != 2 {
		t.Errorf("got %+v and %q", e, data)
	}
	if want, _ := f.spool([]byte("hello")).Ref(); e.Ref != want {
		t.Errorf("ref %v, not %v", e.Ref, want)
	}
	if err := f.Remove(messages[0]); err != nil {
		t.Fatal(err)
	}
	if messages, others := f.names(); len(messages)+len(others) != 0 {
		t.Errorf("left %v and %v", messages, others)
	}
}

// A message on the disk gets its name in the folder: it is not written again.
func TestPutFile(t *testing.T) {
	f := newFixture(t)
	data := bytes.Repeat([]byte("0123456789abcdef"), 1<<17)
	content := f.spool(data)
	file, err := content.File()
	if err != nil || file == nil {
		t.Fatalf("no file: %v", err)
	}
	if _, err := f.Put(Envelope{Kind: In, Role: store.RoleInbox}, content); err != nil {
		t.Fatal(err)
	}
	messages, _ := f.names()
	if len(messages) != 1 {
		t.Fatalf("the folder has %v", messages)
	}
	if _, got := f.read(messages[0]); !bytes.Equal(got, data) {
		t.Errorf("got %d bytes", len(got))
	}
	spooled, _ := file.Stat()
	queued, err := os.Stat(f.Path(messages[0]))
	if err != nil || !os.SameFile(spooled, queued) {
		t.Errorf("another file: %v", err)
	}
}

// A large envelope is a file next to the message, which goes first.
func TestLargeEnvelope(t *testing.T) {
	f := newFixture(t)
	var forwards []store.NewOutgoing
	for range 40 {
		forwards = append(forwards, store.NewOutgoing{Header: strings.Repeat("X-Long: header\r\n", 10), Sender: "ada@example.com"})
	}
	if _, err := f.Put(Envelope{Kind: In, Role: store.RoleInbox, Forwards: forwards}, f.spool([]byte("hello"))); err != nil {
		t.Fatal(err)
	}
	messages, others := f.names()
	if len(messages) != 1 || len(others) != 1 || others[0] != messages[0]+envelopeFile {
		t.Fatalf("the folder has %v and %v", messages, others)
	}
	if e, data := f.read(messages[0]); len(e.Forwards) != 40 || e.Forwards[39].Sender != "ada@example.com" || string(data) != "hello" {
		t.Errorf("got %d forwards and %q", len(e.Forwards), data)
	}
	// When the server stops while it is removed, it is done.
	if err := os.Remove(f.Path(others[0])); err != nil {
		t.Fatal(err)
	}
	if _, _, err := f.Read(messages[0]); !errors.Is(err, ErrDone) {
		t.Errorf("without its envelope: %v", err)
	}
	if err := f.Remove(messages[0]); err != nil {
		t.Fatal(err)
	}
	if _, _, err := f.Read(messages[0]); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("removed: %v", err)
	}

	// One that never got its name is left over, once it is old.
	if err := f.write("in-1"+envelopeFile, []byte("{}")); err != nil {
		t.Fatal(err)
	}
	if err := f.Leftovers(); err != nil {
		t.Fatal(err)
	}
	if _, others := f.names(); len(others) != 1 {
		t.Errorf("a new envelope is removed: %v", others)
	}
	f.old("in-1" + envelopeFile)
	if _, err := f.Put(Envelope{Kind: In, Role: store.RoleInbox, Forwards: forwards}, f.spool([]byte("stays"))); err != nil {
		t.Fatal(err)
	}
	messages, _ = f.names()
	f.old(messages[0] + envelopeFile)
	if err := f.Leftovers(); err != nil {
		t.Fatal(err)
	}
	if messages, others := f.names(); len(messages) != 1 || len(others) != 1 || others[0] != messages[0]+envelopeFile {
		t.Errorf("after Leftovers %v and %v", messages, others)
	}
}

// old makes a file look as if it was there for a while.
func (f *fixture) old(name string) {
	f.t.Helper()
	at := time.Now().Add(-2 * stale)
	if err := os.Chtimes(f.Path(name), at, at); err != nil {
		f.t.Fatal(err)
	}
}

func TestOut(t *testing.T) {
	f := newFixture(t)
	if _, err := f.Put(Envelope{Kind: Out, Out: &store.NewOutgoing{}}, nil); err == nil {
		t.Error("put without an ID")
	}
	ref, _ := f.spool([]byte("sent before")).Ref()
	out := &store.NewOutgoing{ID: 7, Account: 3, Blob: ref, Offset: 2}
	if _, err := f.Put(Envelope{Kind: Out, Out: out}, nil); err != nil {
		t.Fatal(err)
	}
	e, ok := f.Waiting(7)
	if !ok || e.Out.ID != 7 || e.Out.Blob != ref || e.Out.Offset != 2 || e.Ref != (blob.Ref{}) {
		t.Fatalf("got %+v, %v", e, ok)
	}
	if _, data := f.read(OutName(7)); len(data) != 0 {
		t.Errorf("the file has %q", data)
	}
	if err := f.Remove(OutName(7)); err != nil {
		t.Fatal(err)
	}
	if _, ok := f.Waiting(7); ok {
		t.Error("still waiting")
	}
	if _, err := f.Put(Envelope{Kind: Out, Out: out}, nil); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(f.Path(OutName(7)), f.Path(OutName(7)+newFile)); err != nil {
		t.Fatal(err)
	}
	if _, ok := f.Waiting(7); !ok {
		t.Error("a .new file is not waiting")
	}
	if err := f.Remove(OutName(7) + newFile); err != nil {
		t.Fatal(err)
	}
	// A file without its envelope is done.
	if _, err := f.Put(Envelope{Kind: Out, Out: out}, f.spool([]byte("x"))); err != nil {
		t.Fatal(err)
	}
	if err := unix.Removexattr(f.Path(OutName(7)), attribute); err != nil {
		t.Fatal(err)
	}
	if _, _, err := f.Read(OutName(7)); !errors.Is(err, ErrDone) {
		t.Errorf("without its envelope: %v", err)
	}
}

func TestWatch(t *testing.T) {
	f := newFixture(t)
	if _, err := f.Put(Envelope{Kind: In}, f.spool([]byte("there"))); err != nil {
		t.Fatal(err)
	}
	if err := f.write("in-2"+envelopeFile, []byte("{}")); err != nil {
		t.Fatal(err)
	}
	// The server stopped before it renamed this one.
	name, err := f.Put(Envelope{Kind: In}, f.spool([]byte("left")))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(f.Path(name), f.Path(name+newFile)); err != nil {
		t.Fatal(err)
	}
	f.old(name + newFile)
	type call struct {
		name  string
		check bool
	}
	calls := make(chan call, 10)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- f.Watch(ctx, func(name string, check bool) { calls <- call{name, check} }) }()
	next := func() call {
		t.Helper()
		select {
		case c := <-calls:
			return c
		case <-time.After(5 * time.Second):
			t.Fatal("nothing found")
			return call{}
		}
	}
	for range 2 {
		switch c := next(); {
		case c.name == name+newFile:
			if !c.check {
				t.Error("a .new file without a check")
			}
			if e, data := f.read(c.name); e.Kind != In || string(data) != "left" {
				t.Errorf("got %+v and %q", e, data)
			}
		case c.check || !strings.HasPrefix(c.name, "in-") || strings.HasSuffix(c.name, envelopeFile):
			t.Errorf("first %+v", c)
		}
	}
	if _, err := f.Put(Envelope{Kind: Out, Out: &store.NewOutgoing{ID: 9}}, nil); err != nil {
		t.Fatal(err)
	}
	if c := next(); c.check || c.name != OutName(9) {
		t.Errorf("then %+v", c)
	}
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Error(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Watch does not stop")
	}
	select {
	case c := <-calls:
		t.Errorf("also %+v", c)
	default:
	}
}

func TestRemoved(t *testing.T) {
	f := newFixture(t)
	name, err := f.Put(Envelope{Kind: In}, f.spool([]byte("x")))
	if err != nil {
		t.Fatal(err)
	}
	nudge := make(chan struct{}, 1)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- f.Removed(ctx, nudge) }()
	// Until it watches, a removal is not seen.
	for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(10 * time.Millisecond) {
		other, err := f.Put(Envelope{Kind: In}, f.spool([]byte("y")))
		if err != nil {
			t.Fatal(err)
		}
		if err := f.Remove(other); err != nil {
			t.Fatal(err)
		}
		select {
		case <-nudge:
		case <-time.After(50 * time.Millisecond):
			if time.Now().After(deadline) {
				t.Fatal("no nudge")
			}
			continue
		}
		break
	}
	if err := f.Remove(name); err != nil {
		t.Fatal(err)
	}
	select {
	case <-nudge:
	case <-time.After(5 * time.Second):
		t.Fatal("no nudge")
	}
	cancel()
	if err := <-done; err != nil {
		t.Error(err)
	}
}
