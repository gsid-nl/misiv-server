// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

// Package spamhistory keeps what smtp-in judged of each message that came in, and of the servers
// that it refused for a blocklist before a message came: the spam history of the admin API. Code
// notes it with Note; every few seconds Run writes what was noted to the database (see
// store.AddSpamHistory), as package blocked does with its numbers.
package spamhistory

import (
	"context"
	"log/slog"
	"sync"
	"time"

	"github.com/gsid-nl/misiv-server/internal/store"
)

// maxNoted is how many messages wait at most when the database is away: the rest is lost.
const maxNoted = 10_000

// every is how often what was noted is written.
const every = 5 * time.Second

var (
	mu    sync.Mutex
	noted []store.SpamHistory
)

// Note keeps what was judged of a message, to write it.
func Note(h store.SpamHistory) {
	mu.Lock()
	defer mu.Unlock()
	if len(noted) < maxNoted {
		noted = append(noted, h)
	}
}

// Take gives what was noted since the last time, and starts again from nothing.
func Take() []store.SpamHistory {
	mu.Lock()
	defer mu.Unlock()
	list := noted
	noted = nil
	return list
}

// putBack notes again what could not be written, before what came since.
func putBack(list []store.SpamHistory) {
	mu.Lock()
	defer mu.Unlock()
	noted = append(list, noted...)
	if len(noted) > maxNoted {
		noted = noted[len(noted)-maxNoted:]
	}
}

// Store is where it goes.
type Store interface {
	AddSpamHistory(ctx context.Context, list []store.SpamHistory) error
}

// Run writes what was noted every few seconds, until ctx ends. Call Write once more when
// everything else has stopped.
func Run(ctx context.Context, s Store, log *slog.Logger) {
	ticker := time.NewTicker(every)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
		Write(ctx, s, log)
	}
}

// Write writes what was noted. When that fails it is written the next time.
func Write(ctx context.Context, s Store, log *slog.Logger) {
	list := Take()
	if len(list) == 0 {
		return
	}
	err := s.AddSpamHistory(ctx, list)
	if err == nil {
		return
	}
	// One that the database does not take must not keep the others out.
	var failed []store.SpamHistory
	for _, h := range list {
		if s.AddSpamHistory(ctx, []store.SpamHistory{h}) != nil {
			failed = append(failed, h)
		}
	}
	switch {
	case len(failed) == 0:
	case len(failed) < len(list):
		log.Error("a message could not be written to the spam history, and is left out", "error", err, "count", len(failed))
	default:
		log.Error("writing the spam history failed", "error", err)
		putBack(failed)
	}
}
