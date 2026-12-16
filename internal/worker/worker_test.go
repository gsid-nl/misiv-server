// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

package worker

import (
	"context"
	"io"
	"log/slog"
	"testing"
	"time"

	"github.com/gsid-nl/misiv-server/internal/address"
	"github.com/gsid-nl/misiv-server/internal/blob"
	"github.com/gsid-nl/misiv-server/internal/changes"
	"github.com/gsid-nl/misiv-server/internal/store"
	"github.com/gsid-nl/misiv-server/internal/testdb"
)

// A message that comes in while the worker runs gets to the disk, and Run stops when asked.
func TestRun(t *testing.T) {
	ctx, stop := context.WithCancel(context.Background())
	defer stop()
	disk, err := blob.NewDisk(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	spooler, err := blob.NewSpooler(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	s := store.New(testdb.New(t), disk, changes.NewHub())
	if err := s.AddDomain(ctx, "example.com"); err != nil {
		t.Fatal(err)
	}
	ada, _ := address.Parse("ada@example.com")
	account, err := s.AddAccount(ctx, store.NewAccount{Address: ada})
	if err != nil {
		t.Fatal(err)
	}
	stopped := make(chan error, 1)
	go func() { stopped <- Run(ctx, s, slog.New(slog.DiscardHandler)) }()

	message := spooler.New(1 << 20)
	defer message.Close()
	io.WriteString(message, "hello")
	if _, err := s.Deliver(ctx, []uint64{account}, store.RoleInbox, message, time.Now(), nil); err != nil {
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
	stop()
	if err := <-stopped; err != nil {
		t.Error(err)
	}
}
