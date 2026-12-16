// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

package delivery

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gsid-nl/misiv-server/internal/queue"
	"github.com/gsid-nl/misiv-server/internal/store"
)

// startDirect starts the role with a Direct, and returns when that is open.
func (f *fixture) startDirect() {
	f.options.Direct = NewDirect()
	f.start()
	f.eventually("it is open", func() bool {
		f.options.Direct.mu.RLock()
		defer f.options.Direct.mu.RUnlock()
		return f.options.Direct.open
	})
}

// offer makes a message and offers it.
func (f *fixture) offer(to ...string) {
	f.t.Helper()
	for _, due := range f.store(store.NotifyFailure, to...) {
		if !f.options.Direct.Offer(due) {
			f.t.Fatal("it does not take a delivery")
		}
	}
}

// watched is a queue that knows what was put in it.
type watched struct {
	*memory
	added []store.Due
}

func (w *watched) Add(ctx context.Context, due []store.Due) error {
	w.mu.Lock()
	w.added = append(w.added, due...)
	w.mu.Unlock()
	return w.memory.Add(ctx, due)
}

func (w *watched) all() []store.Due {
	w.mu.Lock()
	defer w.mu.Unlock()
	return slices.Clone(w.added)
}

func TestDirect(t *testing.T) {
	f := newFixture(t)
	w := &watched{memory: f.queue}
	f.options.Queue = w
	f.startDirect()
	f.offer("bob@example.org", "grace@example.com")
	f.eventually("everything is done", f.finished)
	if added := w.all(); len(added) != 0 {
		t.Errorf("these went through the queue: %v", added)
	}
	if len(f.remote.received()) != 1 || len(f.inbox("grace@example.com")) != 1 {
		t.Error("it did not arrive")
	}

	// The second attempt comes from the queue, at its own time.
	f.offer("later@example.net")
	f.eventually("the first attempt", func() bool { return len(w.all()) == 1 })
	if wait := time.Until(w.all()[0].At); wait < time.Minute || wait > 3*time.Minute {
		t.Errorf("the next attempt is in %v", wait)
	}
	f.eventually("it is out of hand", func() bool { waiting, out := f.queue.size(); return waiting == 1 && out == 0 })
	f.hurry()
	f.eventually("the second attempt", func() bool {
		var attempts int
		f.db.QueryRow("SELECT MAX(attempts) FROM deliveries").Scan(&attempts)
		return attempts == 2
	})

	f.stop()
	if f.options.Direct.Offer(store.Due{Delivery: 1}) {
		t.Error("it takes a delivery after the role stopped")
	}
}

// Many at the same time, with few slots: each arrives once, some directly and some through the
// queue.
func TestDirectMany(t *testing.T) {
	f := newFixture(t)
	w := &watched{memory: f.queue}
	f.options.Queue, f.options.AtOnce = w, 5
	f.startDirect()
	var direct atomic.Int32
	var senders sync.WaitGroup
	for n := range 8 {
		var due []store.Due
		for i := range 30 {
			due = append(due, f.store(store.NotifyFailure, fmt.Sprintf("bob%d@d%d.example", i, n*30+i), "grace@example.com")...)
		}
		senders.Go(func() {
			for i, one := range due {
				if i%3 != 0 && f.options.Direct.Offer(one) {
					direct.Add(1)
				} else {
					f.options.Queue.Add(t.Context(), []store.Due{one})
				}
			}
		})
	}
	senders.Wait()
	f.eventually("everything is done", f.finished)
	var in int
	if err := f.db.QueryRow("SELECT COUNT(*) FROM messages").Scan(&in); err != nil {
		t.Fatal(err)
	}
	if out := len(f.remote.received()); out != 240 || in != 240 {
		t.Errorf("%d messages arrived elsewhere and %d here", out, in)
	}
	if direct.Load() == 0 {
		t.Error("nothing went directly")
	}
}

// Every slot is given back: after many messages there is still room for as many as before.
func TestDirectSlots(t *testing.T) {
	f := newFixture(t)
	f.remote.hold, f.options.AtOnce = make(chan struct{}), 5
	f.startDirect()
	for range 20 {
		f.offer("grace@example.com")
		f.eventually("the next one", f.finished)
	}
	// The queue and the direct ones each keep one for what comes next.
	f.offer("bob@one.example", "bob@two.example", "bob@three.example")
	f.eventually("three at the same time", func() bool { return f.remote.open.Load() == 3 })
	close(f.remote.hold)
	f.eventually("everything is done", f.finished)
}

func TestDirectClosed(t *testing.T) {
	d := NewDirect()
	if d.Offer(store.Due{Delivery: 1}) {
		t.Error("it takes a delivery before the role runs")
	}
	d.set(true)
	for range directWaiting {
		if !d.Offer(store.Due{Delivery: 1}) {
			t.Fatal("it has no room")
		}
	}
	if d.Offer(store.Due{Delivery: 1}) {
		t.Error("it takes more than it has room for")
	}
}

// What a stopping server did not begin with goes to the queue, also what waits for a slot.
func TestDirectStop(t *testing.T) {
	f := newFixture(t)
	f.remote.hold, f.options.PerDestination, f.options.AtOnce = make(chan struct{}), 1, 4
	f.startDirect()
	for _, name := range strings.Fields("a b c d e f g h") {
		f.offer("bob@" + name + ".example")
	}
	f.eventually("the first messages", func() bool { return f.remote.open.Load() > 0 })
	time.AfterFunc(300*time.Millisecond, func() { close(f.remote.hold) })
	f.stop()
	sent := len(f.remote.received())
	if waiting, out := f.queue.size(); sent == 0 || sent > 4 || waiting != 8-sent || out != 0 {
		t.Errorf("%d sent, %d in the queue, %d lost", sent, waiting, out)
	}

	// Another server goes on with them.
	f.start()
	f.eventually("everything is done", f.finished)
	if got := len(f.remote.received()); got != 8 {
		t.Errorf("%d messages arrived", got)
	}
}

// What waited long for a slot goes to the queue, with everything behind it.
func TestDirectLate(t *testing.T) {
	f := newFixture(t)
	w := &watched{memory: f.queue}
	f.options.Queue, f.options.Direct = w, NewDirect()
	for i := range 3 {
		due := f.store(store.NotifyFailure, "bob@example.org")[0]
		f.options.Direct.waiting <- offered{due, time.Now().Add(-directFor - time.Duration(2-i)*time.Second)}
	}
	f.start()
	f.eventually("everything is done", f.finished)
	if added, sent := len(w.all()), len(f.remote.received()); added != 3 || sent != 3 {
		t.Errorf("%d went through the queue and %d arrived", added, sent)
	}
}

// A server that is busy with a delivery for a long time says so, where the others look.
func TestDirectKeep(t *testing.T) {
	f := newFixture(t)
	d := &deliverer{Options: f.options, ctx: t.Context(), inHand: map[*item]struct{}{}}
	for i, w := range []*item{
		{job: job{direct: true}, since: time.Now().Add(-2 * directFor)},
		{job: job{direct: true}, since: time.Now()},
		{job: job{Job: queue.Job{Delivery: 3}}, since: time.Now().Add(-2 * directFor)},
	} {
		w.ID = f.store(store.NotifyFailure, "bob@example.org")[0].Delivery
		d.inHand[w] = struct{}{}
		if w.ID != uint64(i+1) {
			t.Fatalf("delivery %d has the number %d", i, w.ID)
		}
	}
	f.exec("UPDATE deliveries SET check_at = next_attempt_at")
	d.keep()
	lost, err := f.LostDeliveries(t.Context(), 10)
	if err != nil || len(lost) != 2 || lost[0].Delivery == 1 || lost[1].Delivery == 1 {
		t.Errorf("got %v and %v", lost, err)
	}
}
