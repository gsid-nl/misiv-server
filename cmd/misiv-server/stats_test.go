// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"strings"
	"testing"
	"time"

	"github.com/gsid-nl/misiv-server/internal/store"
)

func TestWriteStats(t *testing.T) {
	today := time.Date(2026, 12, 17, 0, 0, 0, 0, time.UTC)
	var out strings.Builder
	if err := writeStats(nil, today, &out); err != nil || out.String() != "Nothing was counted in the last 30 days.\n" {
		t.Errorf("%q, %v", out.String(), err)
	}
	out.Reset()
	days := []store.StatDay{
		{Day: today.AddDate(0, 0, -29), Counts: map[string]int64{"in.messages": 100, "delivery.bounced": 1}},
		{Day: today.AddDate(0, 0, -7), Counts: map[string]int64{"in.messages": 20}},
		{Day: today.AddDate(0, 0, -6), Counts: map[string]int64{"in.messages": 3}},
		{Day: today, Counts: map[string]int64{"in.messages": 4}},
	}
	want := "" +
		"                        today       7 days      30 days\n" +
		"delivery.bounced            0            0            1\n" +
		"in.messages                 4            7          127\n"
	if err := writeStats(days, today, &out); err != nil || out.String() != want {
		t.Errorf("got\n%s\nexpected\n%s", out.String(), want)
	}
}
