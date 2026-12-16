// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

// Package changes tells open connections that something changed in an account: IDLE in
// IMAP, push in JMAP. It works within one process; what changed is read from the
// database, so a missed signal is only a late one.
package changes

import (
	"maps"
	"slices"
	"sync"
)

// Hub passes signals from the store to the connections.
type Hub struct {
	mu       sync.Mutex
	watchers map[uint64]map[*watcher]struct{}
}

type watcher struct{ call func() }

// NewHub makes a hub that nobody watches.
func NewHub() *Hub { return &Hub{watchers: map[uint64]map[*watcher]struct{}{}} }

// Watch has call called after every change in the account, by whoever made the change: it
// must not wait for anything, or use the hub. Call stop when done.
func (h *Hub) Watch(account uint64, call func()) (stop func()) {
	w := &watcher{call}
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.watchers[account] == nil {
		h.watchers[account] = map[*watcher]struct{}{}
	}
	h.watchers[account][w] = struct{}{}
	return func() {
		h.mu.Lock()
		defer h.mu.Unlock()
		delete(h.watchers[account], w)
		if len(h.watchers[account]) == 0 {
			delete(h.watchers, account)
		}
	}
}

// Subscribe gives a channel that receives after every change in the account. Changes that
// come faster than they are read are one signal. Call stop when done.
func (h *Hub) Subscribe(account uint64) (signal <-chan struct{}, stop func()) {
	c := make(chan struct{}, 1)
	return c, h.Watch(account, func() {
		select {
		case c <- struct{}{}:
		default:
		}
	})
}

// Changed signals everybody who watches an account. It never waits for them.
func (h *Hub) Changed(account uint64) {
	h.mu.Lock()
	defer h.mu.Unlock()
	for w := range h.watchers[account] {
		w.call()
	}
}

// Watched gives the accounts that somebody watches.
func (h *Hub) Watched() []uint64 {
	h.mu.Lock()
	defer h.mu.Unlock()
	return slices.Collect(maps.Keys(h.watchers))
}
