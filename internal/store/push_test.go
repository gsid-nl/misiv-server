// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

package store

import (
	"bytes"
	"errors"
	"reflect"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/gsid-nl/misiv-server/internal/webpush"
)

// device adds a push subscription that works for a day.
func (f *fixture) device(account uint64) uint64 {
	f.t.Helper()
	id, err := f.AddPushSubscription(f.ctx, PushSubscription{
		Account: account, DeviceClientID: "telephone", URL: "https://push.example.com/a", Code: "code", ExpiresAt: f.clock.Add(24 * time.Hour),
	}, "hash")
	if err != nil {
		f.t.Fatal(err)
	}
	return id
}

// taken gives the devices that have to get something now.
func (f *fixture) taken() []uint64 {
	f.t.Helper()
	list, err := f.TakePushSubscriptions(f.ctx, 100, time.Minute)
	if err != nil {
		f.t.Fatal(err)
	}
	ids := []uint64{}
	for _, p := range list {
		ids = append(ids, p.ID)
	}
	slices.Sort(ids)
	return ids
}

func (f *fixture) setPassword(account uint64) {
	f.t.Helper()
	hash := "hash"
	if err := f.UpdateAccount(f.ctx, account, AccountUpdate{PasswordHash: &hash}); err != nil {
		f.t.Fatal(err)
	}
}

func TestPushSubscriptions(t *testing.T) {
	f := newFixture(t)
	bob := f.addAccount("bob@example.com", 0)
	p := PushSubscription{
		Account: f.account, DeviceClientID: "télephone", URL: "https://push.example.com/a", Code: "code", ExpiresAt: f.clock.Add(time.Hour),
		Keys: webpush.Keys{Public: bytes.Repeat([]byte{4}, 65), Secret: bytes.Repeat([]byte{5}, 16)}, Types: []string{"Email"},
	}
	if _, err := f.AddPushSubscription(f.ctx, p, "hash"); !errors.Is(err, ErrNotFound) {
		t.Errorf("for an account without this password: %v", err)
	}
	f.setPassword(f.account)
	f.setPassword(bob)
	var err error
	if p.ID, err = f.AddPushSubscription(f.ctx, p, "hash"); err != nil {
		t.Fatal(err)
	}
	// list gives what is there, without what only counts for sending.
	list := func(account uint64) []PushSubscription {
		t.Helper()
		list, err := f.PushSubscriptions(f.ctx, account)
		if err != nil {
			t.Fatal(err)
		}
		for i := range list {
			list[i].Told = 0
		}
		return list
	}
	if got := list(f.account); len(got) != 1 || !reflect.DeepEqual(got[0], p) {
		t.Errorf("got %+v, want %+v", got, p)
	}
	for _, types := range [][]string{nil, {}} {
		p.Types, p.Verified, p.ExpiresAt = types, true, p.ExpiresAt.Add(time.Hour)
		if err := f.UpdatePushSubscription(f.ctx, p); err != nil {
			t.Fatal(err)
		}
		if got := list(f.account); len(got) != 1 || !reflect.DeepEqual(got[0], p) {
			t.Errorf("got %+v, want %+v", got, p)
		}
	}
	// Once more the same is right too, and it stays verified.
	if err := f.UpdatePushSubscription(f.ctx, p); err != nil {
		t.Error(err)
	}
	p.Verified = false
	if err := f.UpdatePushSubscription(f.ctx, p); err != nil || !list(f.account)[0].Verified {
		t.Errorf("a change takes the verification away: %v", err)
	}

	other := p
	other.Account = bob
	if err := f.UpdatePushSubscription(f.ctx, other); !errors.Is(err, ErrNotFound) {
		t.Errorf("bob changes the device of ada: %v", err)
	}
	if err := f.DestroyPushSubscription(f.ctx, bob, p.ID); !errors.Is(err, ErrNotFound) {
		t.Errorf("bob removes the device of ada: %v", err)
	}
	if len(list(bob)) != 0 {
		t.Error("bob sees the device of ada")
	}
	if err := f.DestroyPushSubscription(f.ctx, f.account, p.ID); err != nil || len(list(f.account)) != 0 {
		t.Errorf("removing it: %v", err)
	}

	for range MaxPushSubscriptions {
		f.device(f.account)
	}
	if _, err := f.AddPushSubscription(f.ctx, p, "hash"); !errors.Is(err, ErrTooManyPushSubscriptions) {
		t.Errorf("one more than can be: %v", err)
	}
	f.device(bob)
	// They are over after a day.
	f.clock = f.clock.Add(24 * time.Hour)
	if len(list(f.account)) != 0 || len(f.taken()) != 0 {
		t.Error("they are not over")
	}
	p.ExpiresAt = f.clock.Add(time.Hour)
	if _, err := f.AddPushSubscription(f.ctx, p, "hash"); err != nil {
		t.Error(err)
	}
}

// A device is gone with the login that it was made with.
func TestPushSubscriptionsEnd(t *testing.T) {
	f := newFixture(t)
	count := func() (n int) {
		t.Helper()
		if err := f.db.QueryRow("SELECT COUNT(*) FROM push_subscriptions").Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	name, yes, no, hash := "Ada", true, false, "another"
	for _, test := range []struct {
		what   string
		change func() error
		left   int
	}{
		{"a new name", func() error { return f.UpdateAccount(f.ctx, f.account, AccountUpdate{Name: &name}) }, 1},
		{"not suspended", func() error { return f.UpdateAccount(f.ctx, f.account, AccountUpdate{Suspended: &no}) }, 1},
		{"a new password", func() error { return f.UpdateAccount(f.ctx, f.account, AccountUpdate{PasswordHash: &hash}) }, 0},
		{"suspended", func() error { return f.UpdateAccount(f.ctx, f.account, AccountUpdate{Suspended: &yes}) }, 0},
		{"not verified for a day", func() error { return f.RemoveOldPushSubscriptions(f.ctx) }, 1},
		{"not verified for longer", func() error {
			f.clock = f.clock.Add(verifyTime)
			return f.RemoveOldPushSubscriptions(f.ctx)
		}, 0},
		{"removed", func() error { return f.RemoveAccount(f.ctx, f.account) }, 0},
	} {
		if err := f.UpdateAccount(f.ctx, f.account, AccountUpdate{Suspended: &no}); err != nil {
			t.Fatal(err)
		}
		f.setPassword(f.account)
		f.device(f.account)
		if err := test.change(); err != nil || count() != test.left {
			t.Errorf("%s: %d are left, %v", test.what, count(), err)
		}
	}
	if _, err := f.AddPushSubscription(f.ctx, PushSubscription{Account: f.account, ExpiresAt: f.clock}, "hash"); !errors.Is(err, ErrNotFound) {
		t.Errorf("for an account that was removed: %v", err)
	}
}

func TestTakePushSubscriptions(t *testing.T) {
	f := newFixture(t)
	f.setPassword(f.account)
	is := func(what string, want ...uint64) {
		t.Helper()
		if got := f.taken(); !slices.Equal(got, want) {
			t.Errorf("%s: %d have to get something, want %d", what, got, want)
		}
	}
	later := func(d time.Duration) { f.clock = f.clock.Add(d) }
	ok := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	is("without devices")
	one := f.device(f.account)
	two := f.device(f.account)
	is("new", one, two)
	later(2 * time.Minute)
	is("new ones get the code only once")

	verify := func(id uint64) {
		t.Helper()
		ok(f.UpdatePushSubscription(f.ctx, PushSubscription{ID: id, Account: f.account, Verified: true, ExpiresAt: f.clock.Add(24 * time.Hour)}))
	}
	f.deliver("Subject: one\n\n")
	is("not verified")
	verify(one)
	is("what came before it was verified", one)
	is("another server has it")
	later(2 * time.Minute)
	is("that server stopped", one)
	state, err := f.State(f.ctx, f.account)
	ok(err)
	ok(f.PushSent(f.ctx, one, state.ModSeq, time.Second))
	later(2 * time.Minute)
	is("it knows everything")
	f.deliver("Subject: two\n\n")
	is("one more", one)
	ok(f.PushSent(f.ctx, one, state.ModSeq, time.Minute))
	is("it just got something")
	later(time.Minute)
	is("after the pause", one)
	ok(f.PushFailed(f.ctx, one, time.Minute))
	ok(f.PushFailed(f.ctx, one, time.Minute))
	is("it failed")
	if list, err := f.PushSubscriptions(f.ctx, f.account); err != nil || list[0].Failures != 2 || list[0].Told != state.ModSeq {
		t.Errorf("it is %+v, %v", list, err)
	}
	later(time.Minute)
	is("again after an error", one)

	// Every device goes to one server only.
	for range 20 {
		verify(f.device(f.account))
	}
	f.deliver("Subject: three\n\n")
	later(time.Minute)
	var mu sync.Mutex
	var group sync.WaitGroup
	seen := map[uint64]int{}
	for range 4 {
		group.Go(func() {
			for range 10 {
				list, err := f.TakePushSubscriptions(f.ctx, 3, time.Minute)
				mu.Lock()
				if err != nil {
					t.Error(err)
				}
				for _, p := range list {
					seen[p.ID]++
				}
				mu.Unlock()
			}
		})
	}
	group.Wait()
	for id, times := range seen {
		if times != 1 {
			t.Errorf("%d was taken %d times", id, times)
		}
	}
	if rest := f.taken(); len(seen)+len(rest) != 21 {
		t.Errorf("%d were taken and then %d", len(seen), len(rest))
	}
}

func TestSecret(t *testing.T) {
	f := newFixture(t)
	first, err := f.PushKey(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := webpush.ParseKey(first); err != nil {
		t.Error(err)
	}
	// Another server has the same one, and other secrets are others.
	second := New(f.db, f.blobs, f.hub)
	if again, err := second.PushKey(f.ctx); err != nil || !bytes.Equal(first, again) {
		t.Errorf("another server has %x, %v", again, err)
	}
	if srs, err := second.srsKey(f.ctx); err != nil || bytes.Equal(srs, first) {
		t.Errorf("the key of forwards is %x, %v", srs, err)
	}
}
