// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

package spamhistory

import (
	"context"
	"errors"
	"log/slog"
	"slices"
	"testing"

	"github.com/gsid-nl/misiv-server/internal/store"
)

// fake takes what it is given, but no message with a log id in refuse, and nothing when away.
type fake struct {
	written []string
	refuse  string
	away    bool
}

func (f *fake) AddSpamHistory(_ context.Context, list []store.SpamHistory) error {
	if f.away || slices.ContainsFunc(list, func(h store.SpamHistory) bool { return h.LogID == f.refuse }) {
		return errors.New("no")
	}
	for _, h := range list {
		f.written = append(f.written, h.LogID)
	}
	return nil
}

func TestWrite(t *testing.T) {
	Take()
	log := slog.New(slog.DiscardHandler)
	f := &fake{refuse: "b"}
	for _, id := range []string{"a", "b", "c"} {
		Note(store.SpamHistory{LogID: id})
	}
	Write(t.Context(), f, log)
	if !slices.Equal(f.written, []string{"a", "c"}) || len(Take()) != 0 {
		t.Errorf("written %q", f.written)
	}

	// When the database is away, it all waits for the next time.
	f = &fake{away: true}
	Note(store.SpamHistory{LogID: "d"})
	Write(t.Context(), f, log)
	Note(store.SpamHistory{LogID: "e"})
	f.away = false
	Write(t.Context(), f, log)
	if !slices.Equal(f.written, []string{"d", "e"}) {
		t.Errorf("written %q", f.written)
	}
}
