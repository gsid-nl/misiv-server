// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

package store

import (
	"fmt"
	"testing"

	"github.com/gsid-nl/misiv-server/internal/bayes"
	"github.com/gsid-nl/misiv-server/internal/blob"
)

func TestTeachShared(t *testing.T) {
	f := newFixture(t)
	spooler, err := blob.NewSpooler(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	spool := func(text string) *blob.Spool {
		t.Helper()
		s := spooler.Passing(1 << 20)
		t.Cleanup(func() { s.Close() })
		if _, err := s.Write([]byte(text)); err != nil {
			t.Fatal(err)
		}
		return s
	}
	spam := func(i int) string {
		return fmt.Sprintf("From: shop@pills.example\r\nSubject: cheap pills %d\r\n\r\nBuy cheap pills now, best price %d\r\n", i, i)
	}
	ham := func(i int) string {
		return fmt.Sprintf("From: grace@example.org\r\nSubject: meeting %d\r\n\r\nThe agenda of the meeting on Monday, part %d\r\n", i, i)
	}
	teach := func(text string, isSpam, want bool) {
		t.Helper()
		learned, err := f.TeachShared(f.ctx, spool(text), isSpam)
		if err != nil || learned != want {
			t.Fatalf("learned %v, %v", learned, err)
		}
	}
	teach(spam(0), true, true)
	teach(spam(0), true, false)
	// Taught the other way, it unlearns what it learned before.
	teach(spam(0), false, true)
	score, err := f.SharedScore(f.ctx, spool(spam(1)), false)
	if err != nil || score.Judged || score.Spam != 0 || score.Ham != 1 || score.Limit != bayes.Sure {
		t.Fatalf("with one: %+v, %v", score, err)
	}
	teach(spam(0), true, true)
	for i := 1; i < bayes.FewestSpam; i++ {
		teach(spam(i), true, true)
	}
	for i := range bayes.FewestHam {
		teach(ham(i), false, true)
	}
	for _, c := range []struct {
		text  string
		young bool
		spam  bool
		limit float64
	}{
		{spam(1000), false, true, bayes.Sure},
		{ham(1000), true, false, bayes.Sure - bayes.Young},
	} {
		score, err := f.SharedScore(f.ctx, spool(c.text), c.young)
		if err != nil || !score.Judged || (score.Score >= score.Limit) != c.spam || score.Limit != c.limit ||
			score.Spam != bayes.FewestSpam || score.Ham != bayes.FewestHam {
			t.Errorf("%q: %+v, %v", c.text, score, err)
		}
	}
}

func TestSpamFilters(t *testing.T) {
	f := newFixture(t)
	got := func(want SpamFilters) {
		t.Helper()
		if s, err := f.SpamFilters(f.ctx); err != nil || s != want {
			t.Errorf("got %+v, %v, want %+v", s, err, want)
		}
	}
	got(SpamFilters{Most: mostShared, Accounts: 1})
	bob := f.addAccount("bob@example.com", 0)
	f.addAccount("eve@example.com", 0)
	tch := &teacher{fixture: f, n: 100}
	tch.teach(f.account, 10, 20)
	tch.teach(bob, 1, 0)
	got(SpamFilters{Shared: tch.shared(), Sharing: 2, Most: mostShared, Accounts: 3, Taught: 2, Enough: 1})
}
