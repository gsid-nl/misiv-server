// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

package delivery

import (
	"strings"
	"testing"
	"time"

	"github.com/gsid-nl/misiv-server/internal/queue"
	"github.com/gsid-nl/misiv-server/internal/store"
)

func (f *fixture) retry() int {
	f.t.Helper()
	n, err := f.RetryWaiting(f.t.Context(), store.WaitingFilter{}, func(due []store.Due) error { return f.queue.AddEarly(f.t.Context(), due) })
	if err != nil {
		f.t.Fatal(err)
	}
	return n
}

func (f *fixture) attempts(want int) {
	f.t.Helper()
	f.eventually("the attempt", func() bool {
		var attempts int
		f.db.QueryRow("SELECT MAX(attempts) FROM deliveries").Scan(&attempts)
		_, out := f.queue.size()
		return attempts == want && out == 0
	})
}

// An attempt that the administrator asks for comes between the others, and does not replace them.
func TestRetry(t *testing.T) {
	f := newFixture(t)
	f.start()
	f.send("later@example.org")
	f.attempts(1)
	if n := f.retry(); n != 1 {
		t.Fatalf("%d messages", n)
	}
	f.attempts(2)
	if waiting, _ := f.queue.size(); waiting != 1 {
		t.Errorf("it is in the queue %d times", waiting)
	}
	// The time it had before comes: it is too early then, and the attempt after that is the third.
	f.queue.mu.Lock()
	for p := range f.queue.due {
		f.queue.due[p] = time.Time{}
	}
	f.queue.signal()
	f.queue.mu.Unlock()
	f.eventually("it is put off", func() bool {
		f.queue.mu.Lock()
		defer f.queue.mu.Unlock()
		for _, at := range f.queue.due {
			return len(f.queue.out) == 0 && time.Until(at) > time.Minute
		}
		return false
	})
	f.attempts(2)
	f.hurry()
	f.attempts(3)
}

// Two servers get the same delivery at the same time: one through the administrator, and one
// because its time came.
func TestRetryTwice(t *testing.T) {
	f := newFixture(t)
	f.remote.hold = make(chan struct{})
	due := f.store(store.NotifyFailure, "bob@example.org")
	f.exec("UPDATE deliveries SET attempts = 1")
	f.queue.AddEarly(t.Context(), due)
	f.start()
	f.eventually("the message is on its way", func() bool { return f.remote.open.Load() == 1 })
	f.queue.Add(t.Context(), due)
	f.eventually("the other is put off", func() bool { waiting, out := f.queue.size(); return waiting == 1 && out == 0 })
	close(f.remote.hold)
	f.eventually("it is delivered", f.finished)
	f.hurry()
	f.eventually("the queue is empty", func() bool { waiting, out := f.queue.size(); return waiting+out == 0 })
	if n := len(f.remote.received()); n != 1 {
		t.Errorf("it arrived %d times", n)
	}
}

// What is claimed but not tried is free again at the time that it comes back.
func TestRetryNotNow(t *testing.T) {
	f := newFixture(t)
	f.remote.hold, f.options.PerDestination = make(chan struct{}), 1
	for range 3 {
		f.queue.AddEarly(t.Context(), f.store(store.NotifyFailure, "bob@example.org"))
	}
	f.start()
	f.eventually("the first message", func() bool { waiting, out := f.queue.size(); return f.remote.open.Load() == 1 && waiting+out == 0 })
	time.AfterFunc(200*time.Millisecond, func() { close(f.remote.hold) })
	f.stop()
	var free int
	if err := f.db.QueryRow("SELECT COUNT(*) FROM deliveries WHERE next_attempt_at <= ?", time.Now().UTC()).Scan(&free); err != nil || free != 2 {
		t.Errorf("%d are free, %v", free, err)
	}
	f.start()
	f.eventually("everything is done", f.finished)
	if n := len(f.remote.received()); n != 3 {
		t.Errorf("%d messages arrived", n)
	}
}

// What is taken out of the queue while it waits for its turn does not go any more.
func TestRemovedInHand(t *testing.T) {
	f := newFixture(t)
	d := &deliverer{Options: f.options, ctx: t.Context(), inHand: map[*item]struct{}{}, slots: make(chan struct{}, 3)}
	kept, gone := f.store(store.NotifyFailure, "bob@example.org")[0].Delivery, f.store(store.NotifyFailure, "bob@example.org")[0].Delivery
	hold := func(id uint64, since time.Duration) *item {
		w := &item{Delivery: store.Delivery{ID: id}, job: job{Job: queue.Job{Delivery: id}, direct: true}, since: time.Now().Add(-since)}
		d.slots <- struct{}{}
		d.hold(w)
		return w
	}
	if n, err := f.RemoveWaiting(t.Context(), store.WaitingFilter{ID: 2}); n != 1 || err != nil {
		t.Fatal(n, err)
	}
	for _, c := range []struct {
		w    *item
		want bool
	}{{hold(kept, time.Minute), false}, {hold(gone, time.Minute), true}, {hold(gone, 0), false}} {
		if got := d.removed(c.w); got != c.want {
			t.Errorf("delivery %d of %v ago: removed %v", c.w.ID, time.Since(c.w.since).Round(time.Second), got)
		}
	}
	if len(d.inHand) != 2 || len(d.slots) != 2 {
		t.Errorf("%d in hand with %d slots", len(d.inHand), len(d.slots))
	}
	if states := f.states(); !strings.HasPrefix(states[1], "bob@example.org 2 550 5.7.1 Removed") {
		t.Errorf("got %q", states)
	}
}
