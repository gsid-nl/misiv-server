// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

package worker

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gsid-nl/misiv-server/internal/address"
	"github.com/gsid-nl/misiv-server/internal/blob"
	"github.com/gsid-nl/misiv-server/internal/changes"
	"github.com/gsid-nl/misiv-server/internal/filter"
	"github.com/gsid-nl/misiv-server/internal/store"
	"github.com/gsid-nl/misiv-server/internal/testblobs"
	"github.com/gsid-nl/misiv-server/internal/testdb"
)

// A message that comes in while the worker runs gets to the disk, another filter hears that it is
// spam when somebody moves it to Junk, and Run stops when asked.
func TestRun(t *testing.T) {
	heard := make(chan string, 10)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		heard <- r.URL.Path + " " + r.Header.Get("Deliver-To") + " " + string(b)
	}))
	defer server.Close()
	other, err := filter.New(server.URL, "")
	if err != nil {
		t.Fatal(err)
	}
	ctx, stop := context.WithCancel(context.Background())
	defer stop()
	database := testdb.New(t)
	disk := testblobs.New(t, database, t.TempDir())
	spooler, err := blob.NewSpooler(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	s := store.New(database, disk, changes.NewHub())
	if err := s.AddDomain(ctx, "example.com"); err != nil {
		t.Fatal(err)
	}
	ada, _ := address.Parse("ada@example.com")
	account, err := s.AddAccount(ctx, store.NewAccount{Address: ada})
	if err != nil {
		t.Fatal(err)
	}
	stopped := make(chan error, 1)
	go func() { stopped <- Run(ctx, Options{Store: s, Filter: other, Log: slog.New(slog.DiscardHandler)}) }()

	message := spooler.New(1 << 20)
	defer message.Close()
	io.WriteString(message, "hello")
	if _, err := s.Deliver(ctx, store.Route{Accounts: []uint64{account}}, store.RoleInbox, message, time.Now(), nil); err != nil {
		t.Fatal(err)
	}
	ref, err := message.Ref()
	if err != nil {
		t.Fatal(err)
	}
	for deadline := time.Now().Add(10 * time.Second); ; time.Sleep(20 * time.Millisecond) {
		if f, err := disk.Open(ctx, ref.ID); err == nil {
			f.Close()
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the message is not on the disk")
		}
	}
	id := func(role string) uint64 {
		mailbox, err := s.MailboxByRole(ctx, account, role)
		if err != nil {
			t.Fatal(err)
		}
		return mailbox
	}
	if _, err := s.CopyMessages(ctx, account, id(store.RoleInbox), store.AllUIDs, id(store.RoleJunk), true); err != nil {
		t.Fatal(err)
	}
	select {
	case got := <-heard:
		if got != "/learnspam ada@example.com hello" {
			t.Errorf("the other filter heard %q", got)
		}
	case <-time.After(10 * time.Second):
		t.Error("the other filter did not hear of it")
	}

	// The mail of an account goes after the account.
	if err := s.RemoveAccount(ctx, account); err != nil {
		t.Fatal(err)
	}
	for deadline := time.Now().Add(30 * time.Second); ; time.Sleep(50 * time.Millisecond) {
		if _, _, _, err := s.Usage(ctx, account); errors.Is(err, store.ErrNotFound) {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the account that was removed is still in the database")
		}
	}
	stop()
	if err := <-stopped; err != nil {
		t.Error(err)
	}
}

// Another filter that is away hears of it later, but not for ever.
func TestTeach(t *testing.T) {
	code := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(code) }))
	defer server.Close()
	other, err := filter.New(server.URL, "")
	if err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		code  int
		ago   time.Duration
		again bool
	}{{200, 0, false}, {503, time.Hour, true}, {503, 25 * time.Hour, false}, {400, 0, false}} {
		code = test.code
		l := store.Lesson{Account: "ada@example.com", Content: strings.NewReader("hello"), Size: 5, At: time.Now().Add(-test.ago)}
		if err := teach(t.Context(), other, l, slog.New(slog.DiscardHandler)); (err != nil) != test.again {
			t.Errorf("%d after %v: %v", test.code, test.ago, err)
		}
	}
}

// A job that crashes is done again, and the others go on.
func TestCrash(t *testing.T) {
	ctx, stop := context.WithTimeout(t.Context(), 10*time.Second)
	defer stop()
	runs := 0
	var failures []string
	repeat(ctx, time.Millisecond, time.Millisecond, func() error {
		switch runs++; runs {
		case 2:
			panic("a bug")
		case 3:
			return errors.New("an error")
		case 5:
			stop()
		}
		return nil
	}, func(err error) { failures = append(failures, err.Error()) })
	if runs != 5 || len(failures) != 2 || !strings.HasPrefix(failures[0], "crash: a bug\n") || failures[1] != "an error" {
		t.Errorf("%d runs with %q", runs, failures)
	}
}
