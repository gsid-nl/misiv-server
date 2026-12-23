// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

package store

import (
	"context"
	"database/sql"
	"errors"
	"slices"

	"github.com/gsid-nl/misiv-server/internal/bayes"
	"github.com/gsid-nl/misiv-server/internal/blob"
	"github.com/gsid-nl/misiv-server/internal/message"
)

// FilterScore is what a filter says of a message.
type FilterScore struct {
	// Judged is false when the filter did not learn enough to say anything.
	Judged bool
	// Score is how sure it is that the message is spam, from 0 to 1, and Limit the score from
	// which it is.
	Score, Limit float64
	// Spam, Ham are how many of each it learned from.
	Spam, Ham uint32
}

// wordsOf gives the words of a message that the filters look at, with 0 for the totals.
func wordsOf(content *blob.Spool) ([]uint64, error) {
	m, err := message.Parse(content.Reader())
	if err != nil {
		return nil, err
	}
	words, err := bayes.Words(m, content.Reader())
	if err != nil {
		return nil, err
	}
	words = append(words, 0)
	slices.Sort(words)
	return slices.Compact(words), nil
}

// SharedScore gives what the filter of everybody says of a message, as it does for somebody who did
// not teach their own filter enough. young is for mail from a domain that was registered a short
// while ago (bayes.Young).
func (s *Store) SharedScore(ctx context.Context, content *blob.Spool, young bool) (FilterScore, error) {
	words, err := wordsOf(content)
	if err != nil {
		return FilterScore{}, err
	}
	counts := map[uint64]bayes.Counts{}
	for part := range slices.Chunk(words, chunk) {
		rows, err := s.db.QueryContext(ctx, "SELECT word, spam, ham FROM spam_words WHERE account_id = ? AND word IN ("+marks(len(part), "?")+")",
			append([]any{everybody}, values(part)...)...)
		if err != nil {
			return FilterScore{}, err
		}
		if err := scanAll(rows, func() error {
			var word uint64
			var c bayes.Counts
			err := rows.Scan(&word, &c.Spam, &c.Ham)
			counts[word] = c
			return err
		}); err != nil {
			return FilterScore{}, err
		}
	}
	total := counts[0]
	f := FilterScore{Spam: total.Spam, Ham: total.Ham, Limit: (*spamRules)(nil).limit(false)}
	if young {
		f.Limit -= bayes.Young
	}
	if !total.EnoughOfOthers() {
		return f, nil
	}
	known := make([]bayes.Seen, 0, len(counts))
	for _, word := range words {
		if c, ok := counts[word]; ok && word != 0 {
			known = append(known, bayes.Seen{Others: c})
		}
	}
	f.Judged, f.Score = true, bayes.Score(bayes.Seen{Others: total}, known)
	return f, nil
}

// TeachShared has the filter of everybody learn that a message is spam, or not. learned is false
// when it knew that already. What it learned before of the same message, the other way, it
// unlearns.
func (s *Store) TeachShared(ctx context.Context, content *blob.Spool, spam bool) (learned bool, err error) {
	ref, err := content.Ref()
	if err != nil {
		return false, err
	}
	words, err := wordsOf(content)
	if err != nil {
		return false, err
	}
	kind := "ham"
	if spam {
		kind = "spam"
	}
	err = s.transaction(ctx, func(tx *sql.Tx) error {
		l := lesson{account: everybody, hash: ref.ID, spam: spam, created: s.now(), read: true, words: words}
		var all uint32
		if err := tx.QueryRowContext(ctx, "SELECT "+kind+" FROM spam_words WHERE account_id = ? AND word = 0", everybody).Scan(&all); err != nil && !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		if _, learned, err = s.count(ctx, tx, everybody, &l); err != nil || !learned || all+1 < mostShared {
			return err
		}
		return s.halveShared(ctx, tx, kind)
	})
	if err == nil && learned {
		// The next message knows at once whether it learned enough now.
		s.mu.Lock()
		s.sharedUntil = s.now()
		s.mu.Unlock()
	}
	return learned, err
}

// SpamFilters is what the filters learned.
type SpamFilters struct {
	// Shared are the messages that the filter of everybody learned from, Judges whether that is
	// enough for it to judge, and Sharing how many accounts taught it.
	Shared  bayes.Counts
	Judges  bool
	Sharing int
	// Most is how many of a kind it remembers: after that they count for half.
	Most int
	// Accounts is how many accounts there are, Taught how many of them taught their own filter
	// and Enough of how many that learned enough to judge.
	Accounts, Taught, Enough int
}

// SpamFilters tells what the filters learned.
func (s *Store) SpamFilters(ctx context.Context) (SpamFilters, error) {
	f := SpamFilters{Most: mostShared}
	err := s.db.QueryRowContext(ctx, "SELECT spam, ham FROM spam_words WHERE account_id = ? AND word = 0", everybody).Scan(&f.Shared.Spam, &f.Shared.Ham)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return f, err
	}
	f.Judges = f.Shared.EnoughOfOthers()
	if err := s.db.QueryRowContext(ctx, "SELECT COUNT(*) FROM spam_shares WHERE spam + ham > 0").Scan(&f.Sharing); err != nil {
		return f, err
	}
	// An account has filters_spam once its filter learned enough.
	if err := s.db.QueryRowContext(ctx, "SELECT COUNT(*), COALESCE(SUM(filters_spam), 0) FROM accounts WHERE removed_at IS NULL").Scan(&f.Accounts, &f.Enough); err != nil {
		return f, err
	}
	err = s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM accounts a `+s.dialect.StraightJoin()+` spam_words w ON w.account_id = a.id AND w.word = 0
		WHERE a.removed_at IS NULL AND w.spam + w.ham > 0`).Scan(&f.Taught)
	return f, err
}
