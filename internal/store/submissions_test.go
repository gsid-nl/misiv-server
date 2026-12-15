// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

package store

import (
	"errors"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/gsid-nl/misiv-server/internal/address"
)

func (f *fixture) submit(sendAt time.Time, recipients ...string) (id uint64, deliveries []uint64) {
	f.t.Helper()
	return f.send(NewOutgoing{
		Account: f.account, Content: f.spool("From: ada@example.com\r\n\r\nx\r\n"), SendAt: sendAt, Recipients: to(recipients...),
		Submission: &NewSubmission{Identity: 1, Message: 1, Thread: 1, Envelope: "{}"},
	})
}

// Every address has an identity, also one that is added later, and clients hear of it.
func TestIdentityOfAddress(t *testing.T) {
	f := newFixture(t)
	since, err := f.State(f.ctx, f.account)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.AddAddress(f.ctx, f.account, address.Address{Local: "info", Domain: "example.com"}); err != nil {
		t.Fatal(err)
	}
	list, err := f.Identities(f.ctx, f.account)
	if err != nil || len(list) != 2 || list[0].Email != "ada@example.com" || list[1].Email != "info@example.com" {
		t.Errorf("%+v %v", list, err)
	}
	if _, kinds, err := f.ChangedSince(f.ctx, f.account, since); err != nil || !slices.Equal(kinds, []Kind{KindIdentity}) {
		t.Errorf("changed: %v %v", kinds, err)
	}
}

// What is known of a message that was sent goes after a while, and a client hears that too.
func TestRemoveOldSubmission(t *testing.T) {
	f := newFixture(t)
	old, deliveries := f.submit(time.Time{}, "a@example.org")
	f.finish(all(f.deliveries(deliveries...)[0], Delivered, "250 ok"))
	waiting, _ := f.submit(time.Time{}, "b@example.org")
	since, err := f.State(f.ctx, f.account)
	if err != nil {
		t.Fatal(err)
	}
	if n, err := f.RemoveOldOutgoing(f.ctx, f.clock.Add(time.Second)); n != 1 || err != nil {
		t.Errorf("%d removed, %v", n, err)
	}
	changes, err := f.Changes(f.ctx, f.account, KindSubmission, since, 10)
	if err != nil || !slices.Equal(changes.Destroyed, []uint64{old}) || len(changes.Created)+len(changes.Updated) > 0 {
		t.Errorf("%+v %v", changes, err)
	}
	if ids, err := f.FindSubmissions(f.ctx, f.account, nil, nil); err != nil || !slices.Equal(ids, []uint64{waiting}) {
		t.Errorf("left: %v %v", ids, err)
	}
}

// A message is either taken back or sent. Both at the same time is possible when the clocks
// of two servers differ.
func TestCancelWhileFinishing(t *testing.T) {
	f := newFixture(t)
	for range 10 {
		id, ids := f.submit(f.clock.Add(time.Hour), "a@example.org", "b@example.net")
		deliveries := f.deliveries(ids...)
		var wg sync.WaitGroup
		var canceled error
		wg.Go(func() { canceled = f.CancelSubmission(f.ctx, f.account, id) })
		wg.Go(func() {
			if _, err := f.FinishAttempts(f.ctx, []Attempt{all(deliveries[0], Delivered, "250 ok"), all(deliveries[1], Delivered, "250 ok")}); err != nil {
				t.Error("finishing:", err)
			}
		})
		wg.Wait()
		list, err := f.Submissions(f.ctx, f.account, []uint64{id})
		if err != nil || len(list) != 1 || len(list[0].Recipients) != 2 {
			t.Fatalf("%+v %v", list, err)
		}
		states := []RecipientState{list[0].Recipients[0].State, list[0].Recipients[1].State}
		if list[0].Canceled != (canceled == nil) || canceled == nil && !slices.Equal(states, []RecipientState{Canceled, Canceled}) ||
			canceled != nil && !slices.Equal(states, []RecipientState{Delivered, Delivered}) {
			t.Errorf("canceled %v (%v), recipients %v", list[0].Canceled, canceled, states)
		}
		if err := f.CancelSubmission(f.ctx, f.account, id); !errors.Is(err, canceled) {
			t.Errorf("again: %v, and first %v", err, canceled)
		}
	}
	if err := f.CancelSubmission(f.ctx, f.addAccount("grace@example.com", 0), 1); !errors.Is(err, ErrNotFound) {
		t.Errorf("a submission of somebody else: %v", err)
	}
}
