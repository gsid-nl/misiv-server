// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

// Package blocked keeps the mail that the server refused, or put in Junk for everybody, as spam:
// per day, for which domain here, why, from which server and from which sender domain, so that
// mail that should have come in can be found. Code notes it with Note; every minute Run writes
// what that minute brought to the database (see store.AddBlocked), as package stats does with its
// numbers.
//
// A reason says what happened and why: refused blocklist zen.spamhaus.org, refused policy (the
// recipient does not take mail from the sender), refused dmarc, refused spam, deferred spam,
// refused virus, refused attachment, junk dmarc, junk blocklist bl.mailspike.net, junk filter or
// junk attachment.
package blocked

import (
	"context"
	"log/slog"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/gsid-nl/misiv-server/internal/store"
)

// maxNoted is how many rows wait at most when the database is away: the rest is lost.
const maxNoted = 100_000

// maxReason is the longest reason that is kept.
const maxReason = 64

var (
	mu    sync.Mutex
	noted = map[store.Blocked]int64{}
)

// Note counts a message from the server at ip with envelope sender from, for each of the
// domains of its recipients here. The same domain twice counts once.
func Note(ip netip.Addr, from, reason string, domains ...string) {
	reason = strings.ToLower(reason)
	if len(reason) > maxReason {
		reason = reason[:maxReason]
	}
	b := store.Blocked{Reason: reason, IP: ip.Unmap().String(), FromDomain: domainOf(from)}
	if len(domains) == 0 {
		domains = []string{""}
	}
	mu.Lock()
	defer mu.Unlock()
	seen := map[string]bool{}
	for _, d := range domains {
		b.ToDomain = strings.ToLower(d)
		if seen[b.ToDomain] {
			continue
		}
		seen[b.ToDomain] = true
		if len(noted) < maxNoted || noted[b] != 0 {
			noted[b]++
		}
	}
}

// domainOf gives the domain of an address in lower case, or "".
func domainOf(address string) string {
	at := strings.LastIndexByte(address, '@')
	if at < 0 {
		return ""
	}
	domain := strings.ToLower(strings.TrimSuffix(address[at+1:], "."))
	if len(domain) > 253 {
		return ""
	}
	return domain
}

// Take gives what was noted since the last time, and starts again from nothing.
func Take() []store.Blocked {
	mu.Lock()
	defer mu.Unlock()
	list := make([]store.Blocked, 0, len(noted))
	for b, n := range noted {
		b.Count = n
		list = append(list, b)
	}
	clear(noted)
	return list
}

// putBack notes again what could not be written.
func putBack(list []store.Blocked) {
	mu.Lock()
	defer mu.Unlock()
	for _, b := range list {
		n := b.Count
		b.Count = 0
		if len(noted) < maxNoted || noted[b] != 0 {
			noted[b] += n
		}
	}
}

// Store is where it goes.
type Store interface {
	AddBlocked(ctx context.Context, day time.Time, list []store.Blocked) error
}

// Run writes what was noted at the end of every minute, until ctx ends. Call Write once more when
// everything else has stopped.
func Run(ctx context.Context, s Store, log *slog.Logger) {
	for {
		now := time.Now()
		timer := time.NewTimer(now.Truncate(time.Minute).Add(time.Minute).Sub(now))
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
		}
		Write(ctx, s, log)
	}
}

// Write writes what was noted, for the day of the minute that is just over. When that fails it is
// written the next time.
func Write(ctx context.Context, s Store, log *slog.Logger) {
	list := Take()
	if len(list) == 0 {
		return
	}
	if err := s.AddBlocked(ctx, time.Now().Add(-time.Second), list); err != nil {
		log.Error("writing the blocked mail failed", "error", err)
		putBack(list)
	}
}
