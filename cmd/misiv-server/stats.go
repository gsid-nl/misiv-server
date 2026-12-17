// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"context"
	"fmt"
	"io"
	"maps"
	"slices"
	"time"

	"github.com/gsid-nl/misiv-server/internal/address"
	"github.com/gsid-nl/misiv-server/internal/store"
)

// showStats writes what was counted today, in the last 7 days and in the last 30, for all domains
// or for one.
func showStats(ctx context.Context, s *store.Store, domain string, out io.Writer) error {
	if domain != "" {
		var err error
		if domain, err = address.Domain(domain); err != nil {
			return err
		}
		if _, err := s.Domain(ctx, domain); err != nil {
			return err
		}
	}
	today := time.Now().UTC().Truncate(24 * time.Hour)
	days, err := s.StatDays(ctx, domain, today.AddDate(0, 0, -29), today)
	if err != nil {
		return err
	}
	return writeStats(days, today, out)
}

func writeStats(days []store.StatDay, today time.Time, out io.Writer) error {
	totals := map[string]*[3]int64{}
	for _, d := range days {
		for name, n := range d.Counts {
			t := totals[name]
			if t == nil {
				t = &[3]int64{}
				totals[name] = t
			}
			for i, since := range []time.Time{today, today.AddDate(0, 0, -6), today.AddDate(0, 0, -29)} {
				if !d.Day.Before(since) {
					t[i] += n
				}
			}
		}
	}
	if len(totals) == 0 {
		_, err := fmt.Fprintln(out, "Nothing was counted in the last 30 days.")
		return err
	}
	names := slices.Sorted(maps.Keys(totals))
	width := len(slices.MaxFunc(names, func(a, b string) int { return len(a) - len(b) }))
	if _, err := fmt.Fprintf(out, "%-*s %12s %12s %12s\n", width, "", "today", "7 days", "30 days"); err != nil {
		return err
	}
	for _, name := range names {
		t := totals[name]
		if _, err := fmt.Fprintf(out, "%-*s %12d %12d %12d\n", width, name, t[0], t[1], t[2]); err != nil {
			return err
		}
	}
	return nil
}
