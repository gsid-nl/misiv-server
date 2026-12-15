// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

// Package changes tells open connections that something changed in an account: IDLE in
// IMAP, push in JMAP. It works within one process; what changed is read from the
// database, so a missed signal is only a late one.
package changes

import "sync"

// Hub passes signals from the store to the connections.
type Hub struct {
	mu          sync.Mutex
	subscribers map[uint64]map[chan struct{}]struct{}
}

// NewHub makes a hub without subscribers.
func NewHub() *Hub {
	return &Hub{subscribers: map[uint64]map[chan struct{}]struct{}{}}
}

// Subscribe gives a channel that receives after every change in the account. Changes that
// come faster than they are read are one signal. Call stop when done.
func (h *Hub) Subscribe(account uint64) (signal <-chan struct{}, stop func()) {
	c := make(chan struct{}, 1)
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.subscribers[account] == nil {
		h.subscribers[account] = map[chan struct{}]struct{}{}
	}
	h.subscribers[account][c] = struct{}{}
	return c, func() {
		h.mu.Lock()
		defer h.mu.Unlock()
		delete(h.subscribers[account], c)
		if len(h.subscribers[account]) == 0 {
			delete(h.subscribers, account)
		}
	}
}

// Changed signals the subscribers of an account. It never waits for them.
func (h *Hub) Changed(account uint64) {
	h.mu.Lock()
	defer h.mu.Unlock()
	for c := range h.subscribers[account] {
		select {
		case c <- struct{}{}:
		default:
		}
	}
}
