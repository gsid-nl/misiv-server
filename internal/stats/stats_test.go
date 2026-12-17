// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

package stats

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/gsid-nl/misiv-server/internal/store"
)

func sorted(list []store.Stat) string {
	lines := make([]string, len(list))
	for i, st := range list {
		lines[i] = fmt.Sprintf("%s/%s=%d", st.Name, st.Domain, st.Count)
	}
	slices.Sort(lines)
	return strings.Join(lines, " ")
}

type fakeStore struct {
	fail  bool
	added []store.Stat
	at    time.Time
}

func (f *fakeStore) AddStats(_ context.Context, minute time.Time, list []store.Stat) error {
	if f.fail {
		return errors.New("away")
	}
	f.added, f.at = append(f.added, list...), minute
	return nil
}

func TestCount(t *testing.T) {
	Take()
	Count(InMessages, "example.com", "Example.NET", "Example.com", "")
	Count(InMessages)
	Add(InBytes, 300, "example.com")
	Add(InBytes, 0, "example.org")
	Because(InRefused, "dmarc", "example.com")
	if got, want := sorted(Take()), "in.bytes/=300 in.bytes/example.com=300 in.messages/=2 in.messages/example.com=1 in.messages/example.net=1 "+
		"in.refused.dmarc/=1 in.refused.dmarc/example.com=1 in.refused/=1 in.refused/example.com=1"; got != want {
		t.Errorf("got %s\nexpected %s", got, want)
	}
	if list := Take(); len(list) != 0 {
		t.Errorf("counted again: %v", list)
	}
	if DomainOf("ada@example.com") != "example.com" || DomainOf("") != "" || DomainOf("a@b@example.org") != "example.org" {
		t.Error("DomainOf")
	}
}

func TestWrite(t *testing.T) {
	Take()
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	s := &fakeStore{fail: true}
	Write(t.Context(), s, log)
	if s.added != nil {
		t.Error("written without anything")
	}
	Count(OutMessages, "example.com")
	Write(t.Context(), s, log)
	Count(OutMessages)
	s.fail = false
	Write(t.Context(), s, log)
	if got := sorted(s.added); got != "out.messages/=2 out.messages/example.com=1" {
		t.Errorf("after the database was away: %s", got)
	}
	if time.Since(s.at) > 2*time.Second {
		t.Errorf("written for %s", s.at)
	}
	Write(t.Context(), s, log)
	if len(s.added) != 2 {
		t.Errorf("written twice: %v", s.added)
	}
}

func TestPutBackLimit(t *testing.T) {
	Take()
	defer Take()
	var list []store.Stat
	for i := range maxCounted + 10 {
		list = append(list, store.Stat{Name: "x", Domain: fmt.Sprint(i), Count: 1})
	}
	putBack(list)
	if n := len(Take()); n != maxCounted {
		t.Errorf("%d wait", n)
	}
}
