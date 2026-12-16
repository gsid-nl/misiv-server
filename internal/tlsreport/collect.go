// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

// Package tlsreport tells other domains once a day how the encryption went of the mail that this
// server sent them, when they ask for that in DNS (RFC 8460). Then they hear it when somebody is
// between, or when their certificate is wrong.
package tlsreport

import (
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"log/slog"
	"maps"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	"golang.org/x/sync/errgroup"

	"github.com/gsid-nl/misiv-server/internal/group"
	"github.com/gsid-nl/misiv-server/internal/mx"
	"github.com/gsid-nl/misiv-server/internal/store"
)

const (
	// flushPause is how long a result is only in memory.
	flushPause = time.Minute
	// maxResults is how many different ones there can be in memory. More are not counted: a report
	// is a help, and not worth all memory.
	maxResults = 10_000
	// maxRules is how many bytes of a policy go in a report.
	maxRules = 16 << 10
	// askAgain is how long it is remembered whether a domain wants reports, and askAtOnce how many
	// domains are looked up at one time.
	askAgain  = time.Hour
	askAtOnce = 20
	// firstReport is when the reports of a day begin to go, after midnight in UTC, and spread how
	// long that takes: everybody sends them at that time.
	firstReport = 10 * time.Minute
	spread      = 4 * time.Hour

	day = 24 * time.Hour
)

// TXT is what is asked of DNS. A name that does not exist gives mx.ErrNoName.
type TXT interface {
	TXT(ctx context.Context, name string) ([]string, error)
}

// Results keeps the results until the report is sent.
type Results interface {
	AddTLSResults(ctx context.Context, list []store.TLSResult) error
}

// Collector counts how the encryption of connections went. It is safe for use by many at once.
type Collector struct {
	hostname string
	dns      TXT
	results  Results
	log      *slog.Logger
	now      func() time.Time

	mu     sync.Mutex
	counts map[result]uint32

	// wants is only used by flush.
	wants map[string]wish
}

// result is what is the same for a number of connections.
type result struct {
	// day is the number of days since 1970, in UTC.
	day            int64
	domain, detail string
}

// wish tells whether a domain wants reports.
type wish struct {
	yes   bool
	until time.Time
}

// NewCollector makes a Collector for the server with a hostname.
func NewCollector(hostname string, dns TXT, results Results, log *slog.Logger) *Collector {
	return &Collector{hostname: hostname, dns: dns, results: results, log: log, now: time.Now, counts: map[result]uint32{}, wants: map[string]wish{}}
}

// Add counts a connection.
func (c *Collector) Add(r mx.Result) {
	size := 0
	for i, rule := range r.Rules {
		if size += len(rule); size > maxRules {
			r.Rules = r.Rules[:i]
			break
		}
	}
	detail, err := json.Marshal(r)
	if err != nil || len(detail) >= 64<<10 {
		return
	}
	c.put(result{c.now().Unix() / int64(day/time.Second), r.Domain, string(detail)}, 1)
}

func (c *Collector) put(r result, count uint32) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if _, known := c.counts[r]; known || len(c.counts) < maxResults {
		c.counts[r] += count
	}
}

// Run stores what was counted every minute, and once more when the context is done.
func (c *Collector) Run(ctx context.Context) {
	flush := func(ctx context.Context, ask bool) {
		if err := group.Try(func() error { c.flush(ctx, ask); return nil }); err != nil {
			c.log.Error("counting how the encryption of outgoing mail went failed", "error", err)
		}
	}
	ticker := time.NewTicker(flushPause)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			last, stop := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
			defer stop()
			flush(last, false)
			return
		case <-ticker.C:
			flush(ctx, true)
		}
	}
}

// flush stores what was counted. Without ask it does not ask DNS which domains want a report, and
// stores what it does not know of: that comes out when the report goes.
func (c *Collector) flush(ctx context.Context, ask bool) {
	c.mu.Lock()
	counts := c.counts
	c.counts = map[result]uint32{}
	c.mu.Unlock()
	if len(counts) == 0 {
		return
	}
	if ask {
		c.ask(ctx, counts)
	}
	var list []store.TLSResult
	for r, count := range counts {
		if w, known := c.wants[r.domain]; known && !w.yes {
			delete(counts, r)
			continue
		}
		at := time.Unix(r.day*int64(day/time.Second), 0).UTC()
		list = append(list, store.TLSResult{Day: at, Domain: r.domain, Detail: []byte(r.detail), Sessions: count, SendAt: at.Add(day + firstReport + c.after(r.domain))})
	}
	// Servers that store the same ones in the same order do not wait for each other in a circle.
	slices.SortFunc(list, func(a, b store.TLSResult) int {
		return cmp.Or(a.Day.Compare(b.Day), strings.Compare(a.Domain, b.Domain), slices.Compare(a.Detail, b.Detail))
	})
	if err := c.results.AddTLSResults(ctx, list); err != nil {
		c.log.Error("storing how the encryption of outgoing mail went failed", "error", err)
		for r, count := range counts {
			c.put(r, count)
		}
	}
}

// ask finds out which of the domains want a report. One that DNS does not answer for stays unknown.
func (c *Collector) ask(ctx context.Context, counts map[result]uint32) {
	now := c.now()
	maps.DeleteFunc(c.wants, func(_ string, w wish) bool { return !now.Before(w.until) })
	asked := map[string]bool{}
	var mu sync.Mutex
	var asking errgroup.Group
	asking.SetLimit(askAtOnce)
	for r := range counts {
		if _, known := c.wants[r.domain]; known || asked[r.domain] {
			continue
		}
		asked[r.domain] = true
	}
	for domain := range asked {
		asking.Go(func() error {
			to, err := destinations(ctx, c.dns, domain)
			if err != nil {
				return nil
			}
			mu.Lock()
			defer mu.Unlock()
			c.wants[domain] = wish{len(to) > 0, now.Add(askAgain)}
			return nil
		})
	}
	asking.Wait()
}

// after gives how long after the first report the one to a domain goes: each day the same.
func (c *Collector) after(domain string) time.Duration {
	sum := sha256.Sum256([]byte(c.hostname + " " + domain))
	return (time.Duration(binary.BigEndian.Uint32(sum[:])) * time.Millisecond) % spread
}

// maxDestinations is how many places a report goes to.
const maxDestinations = 5

// destinations gives where a domain wants its reports: URLs of https and mailto. Without any it
// wants none.
func destinations(ctx context.Context, dns TXT, domain string) ([]*url.URL, error) {
	records, err := dns.TXT(ctx, "_smtp._tls."+domain)
	if errors.Is(err, mx.ErrNoName) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return parseRecords(records), nil
}

// parseRecords reads the TXT records of a domain (RFC 8460, 3).
func parseRecords(records []string) (list []*url.URL) {
	found := ""
	for _, record := range records {
		version, rest, ok := strings.Cut(record, ";")
		if !ok || strings.TrimSpace(version) != "v=TLSRPTv1" {
			continue
		}
		if found != "" {
			return nil
		}
		found = rest
	}
	for field := range strings.SplitSeq(found, ";") {
		name, value, _ := strings.Cut(field, "=")
		if strings.TrimSpace(name) != "rua" {
			continue
		}
		for text := range strings.SplitSeq(value, ",") {
			u, err := url.Parse(strings.TrimSpace(text))
			if err == nil && (u.Scheme == "mailto" && u.Opaque != "" || u.Scheme == "https" && u.Host != "") && len(list) < maxDestinations {
				list = append(list, u)
			}
		}
	}
	return list
}
