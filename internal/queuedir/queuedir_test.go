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
	data, err := io.ReadAll(file)
	if err != nil {
		f.t.Fatal(err)
	}
	return e, data
}

func TestPut(t *testing.T) {
	f := newFixture(t)
	received := time.Date(2026, 12, 17, 12, 0, 0, 0, time.UTC)
	in := Envelope{Kind: In, Route: &store.Route{Accounts: []uint64{3, 4}}, Role: store.RoleInbox, Received: received, Junk: map[uint64]float64{4: 0.9}}
	if err := f.Put(in, f.spool([]byte("hello"))); err != nil {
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
	if err := f.Put(Envelope{Kind: In, Role: store.RoleInbox}, content); err != nil {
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
	if err := f.Put(Envelope{Kind: In, Role: store.RoleInbox, Forwards: forwards}, f.spool([]byte("hello"))); err != nil {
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

	// One that never got its name is left over.
	if err := f.write("in-1"+envelopeFile, []byte("{}")); err != nil {
		t.Fatal(err)
	}
	if err := f.Put(Envelope{Kind: In, Role: store.RoleInbox, Forwards: forwards}, f.spool([]byte("stays"))); err != nil {
		t.Fatal(err)
	}
	if err := f.Leftovers(); err != nil {
		t.Fatal(err)
	}
	if messages, others := f.names(); len(messages) != 1 || len(others) != 1 || others[0] != messages[0]+envelopeFile {
		t.Errorf("after Leftovers %v and %v", messages, others)
	}
}

func TestOut(t *testing.T) {
	f := newFixture(t)
	if err := f.Put(Envelope{Kind: Out, Out: &store.NewOutgoing{}}, nil); err == nil {
		t.Error("put without an ID")
	}
	ref, _ := f.spool([]byte("sent before")).Ref()
	out := &store.NewOutgoing{ID: 7, Account: 3, Blob: ref, Offset: 2}
	if err := f.Put(Envelope{Kind: Out, Out: out}, nil); err != nil {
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
	// A file without its envelope is done.
	if err := f.Put(Envelope{Kind: Out, Out: out}, f.spool([]byte("x"))); err != nil {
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
	if err := f.Put(Envelope{Kind: In}, f.spool([]byte("there"))); err != nil {
		t.Fatal(err)
	}
	if err := f.write("in-2"+envelopeFile, []byte("{}")); err != nil {
		t.Fatal(err)
	}
	type call struct {
		name  string
		first bool
	}
	calls := make(chan call, 10)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- f.Watch(ctx, func(name string, first bool) { calls <- call{name, first} }) }()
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
	if c := next(); !c.first || !strings.HasPrefix(c.name, "in-") || strings.HasSuffix(c.name, envelopeFile) {
		t.Errorf("first %+v", c)
	}
	if err := f.Put(Envelope{Kind: Out, Out: &store.NewOutgoing{ID: 9}}, nil); err != nil {
		t.Fatal(err)
	}
	if c := next(); c.first || c.name != OutName(9) {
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
