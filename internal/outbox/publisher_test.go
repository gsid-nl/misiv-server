// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

package outbox

import (
	"context"
	"log/slog"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/gsid-nl/misiv-server/internal/store"
)

// taker keeps the numbers of the deliveries it gets.
type taker struct {
	mu  sync.Mutex
	got []uint64
	// room is for how many Offer has room.
	room int
}

func (t *taker) Add(_ context.Context, due []store.Due) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	for _, d := range due {
		t.got = append(t.got, d.Delivery)
	}
	return nil
}

func (t *taker) Offer(due store.Due) bool {
	if len(t.got) == t.room {
		return false
	}
	t.got = append(t.got, due.Delivery)
	return true
}

// What is due now goes to the role delivery in this process as long as it has room, and the
// rest to the queue.
func TestDirectFirst(t *testing.T) {
	queue, direct := &taker{}, &taker{room: 2}
	var p publisher
	p.start(queue, direct, slog.New(slog.DiscardHandler))
	now := time.Now()
	p.publish([]store.Due{{Delivery: 1, At: now.Add(time.Hour)}, {Delivery: 2, At: now}, {Delivery: 3, At: now}, {Delivery: 4, At: now}})
	p.Close()
	slices.Sort(queue.got)
	if !slices.Equal(direct.got, []uint64{2, 3}) || !slices.Equal(queue.got, []uint64{1, 4}) {
		t.Errorf("%v went directly and %v to the queue", direct.got, queue.got)
	}
}
