// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"maps"
	"slices"
	"time"

	"github.com/gsid-nl/misiv-server/internal/bayes"
	"github.com/gsid-nl/misiv-server/internal/blob"
	"github.com/gsid-nl/misiv-server/internal/group"
	"github.com/gsid-nl/misiv-server/internal/message"
)

const (
	// Examples of mail that is no spam: at least fewestExamples, and examplesPerSpam for every
	// spam that was learned. At most examplesAtOnce are added at a time.
	fewestExamples  = 50
	examplesPerSpam = 2
	examplesAtOnce  = 100
	// forgetEvery is after how many messages words are forgotten that were in one message only,
	// longer ago than forgetAfter. Most words are never seen again.
	forgetEvery = 100
	forgetAfter = 180 * 24 * time.Hour
	// giveUpAfter is how long a message is tried that cannot be read.
	giveUpAfter = 24 * time.Hour
)

// learnFromMoves remembers which messages came in Junk or left it, for the worker. changed are the
// mailboxes that got or lost messages.
func (s *Store) learnFromMoves(ctx context.Context, tx *sql.Tx, account uint64, old map[uint64]*row, updates map[uint64]state, changed []uint64) error {
	if len(changed) == 0 {
		return nil
	}
	var junk, trash uint64
	for part := range slices.Chunk(changed, chunk) {
		rows, err := tx.QueryContext(ctx, "SELECT id, role = ? FROM mailboxes WHERE id IN ("+marks(len(part), "?")+") AND role IN (?, ?)",
			append(append([]any{RoleJunk}, values(part)...), RoleJunk, RoleTrash)...)
		if err != nil {
			return err
		}
		if err := scanAll(rows, func() error {
			var id uint64
			var isJunk bool
			err := rows.Scan(&id, &isJunk)
			if isJunk {
				junk = id
			} else {
				trash = id
			}
			return err
		}); err != nil {
			return err
		}
	}
	if junk == 0 {
		return nil
	}
	var lessons []any
	for _, id := range slices.Sorted(maps.Keys(updates)) {
		_, was := old[id].mailboxes[junk]
		_, is := updates[id].mailboxes[junk]
		// What goes from Junk to the trash, or is gone, says nothing.
		kept := false
		for mailbox := range updates[id].mailboxes {
			kept = kept || mailbox != trash
		}
		if was != is && (is || kept) {
			lessons = append(lessons, account, old[id].hash, is, s.now())
		}
	}
	for part := range slices.Chunk(lessons, 4*chunk) {
		if _, err := tx.ExecContext(ctx, "INSERT INTO spam_lessons (account_id, blob_hash, is_spam, created_at) VALUES "+
			marks(len(part)/4, "(?, ?, ?, ?)"), part...); err != nil {
			return err
		}
	}
	return nil
}

// lesson is a message that is spam, or not.
type lesson struct {
	id, account   uint64
	hash          blob.ID
	spam, example bool
	created       time.Time
	// crash is why nothing could be learned from it, or nil.
	crash *group.Crash
}

// nextLesson gives the first one and locks it, so the next worker waits: they go in the order in
// which people moved them. ErrNotFound is for none.
func nextLesson(ctx context.Context, tx *sql.Tx, learned bool) (lesson, error) {
	var l lesson
	var hash []byte
	err := tx.QueryRowContext(ctx, "SELECT id, account_id, blob_hash, is_spam, is_example, created_at FROM spam_lessons WHERE is_learned = ? ORDER BY id LIMIT 1 FOR UPDATE",
		learned).Scan(&l.id, &l.account, &hash, &l.spam, &l.example, &l.created)
	copy(l.hash[:], hash)
	return l, notFound(err)
}

func (l lesson) done(ctx context.Context, tx *sql.Tx) error {
	_, err := tx.ExecContext(ctx, "DELETE FROM spam_lessons WHERE id = ?", l.id)
	return err
}

// Learn has the filter of an account learn from one message that was moved, and tells whether
// there was one. With tell the lesson stays, for TellLesson.
func (s *Store) Learn(ctx context.Context, tell bool) (learned bool, err error) {
	var l lesson
	var total bayes.Counts
	err = s.transaction(ctx, func(tx *sql.Tx) error {
		learned = false
		l, err = nextLesson(ctx, tx, false)
		if errors.Is(err, ErrNotFound) {
			return nil
		}
		if err != nil {
			return err
		}
		learned = true
		if total, err = s.learn(ctx, tx, &l); err != nil {
			return fmt.Errorf("message %s: %w", l.hash, err)
		}
		if tell && !l.example {
			_, err := tx.ExecContext(ctx, "UPDATE spam_lessons SET is_learned = 1 WHERE id = ?", l.id)
			return err
		}
		return l.done(ctx, tx)
	})
	if err != nil || !learned {
		return false, err
	}
	if l.crash != nil {
		return true, fmt.Errorf("the filter skips message %s: %w", l.hash, l.crash)
	}
	// Not in the transaction, because this waits for whoever changes the account.
	if total.Enough() {
		if _, err := s.exec(ctx, "UPDATE accounts SET filters_spam = 1 WHERE id = ? AND filters_spam = 0", l.account); err != nil {
			return true, err
		}
	}
	if l.example {
		return true, nil
	}
	return true, s.addExamples(ctx, l.account, total)
}

// learn counts the words of a message, and gives the totals after that.
func (s *Store) learn(ctx context.Context, tx *sql.Tx, l *lesson) (total bayes.Counts, err error) {
	totals := func() (bayes.Counts, error) {
		var c bayes.Counts
		err := tx.QueryRowContext(ctx, "SELECT spam, ham FROM spam_words WHERE account_id = ? AND word = 0", l.account).Scan(&c.Spam, &c.Ham)
		if errors.Is(err, sql.ErrNoRows) {
			err = nil
		}
		return c, err
	}
	var before sql.NullBool
	err = tx.QueryRowContext(ctx, "SELECT is_spam FROM spam_learned WHERE account_id = ? AND blob_hash = ?", l.account, l.hash[:]).Scan(&before)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return total, err
	}
	// An example is only that as long as nobody says something else of it.
	if before.Valid && (before.Bool == l.spam || l.example) {
		return totals()
	}
	words, err := s.words(ctx, l.hash)
	if crash := (*group.Crash)(nil); errors.As(err, &crash) {
		// It would do so again.
		l.crash = crash
		return totals()
	}
	// It was removed in the meantime, or it cannot be read. The others wait for this one, but not
	// for ever.
	if errors.Is(err, blob.ErrNotFound) || err != nil && s.now().Sub(l.created) > giveUpAfter {
		return totals()
	}
	if err != nil {
		return total, err
	}
	words = append(words, 0)
	slices.Sort(words)
	for part := range slices.Chunk(words, chunk) {
		if before.Valid {
			column := "ham"
			if before.Bool {
				column = "spam"
			}
			if _, err := tx.ExecContext(ctx, "UPDATE spam_words SET "+column+" = "+column+" - 1 WHERE account_id = ? AND word IN ("+marks(len(part), "?")+") AND "+column+" > 0",
				append([]any{l.account}, values(part)...)...); err != nil {
				return total, err
			}
		}
		var args []any
		for _, word := range part {
			args = append(args, l.account, word, l.spam, !l.spam, s.now())
		}
		if _, err := tx.ExecContext(ctx, "INSERT INTO spam_words (account_id, word, spam, ham, learned_on) VALUES "+marks(len(part), "(?, ?, ?, ?, ?)")+
			" ON DUPLICATE KEY UPDATE spam = spam + VALUES(spam), ham = ham + VALUES(ham), learned_on = VALUES(learned_on)", args...); err != nil {
			return total, err
		}
	}
	if _, err := tx.ExecContext(ctx, "INSERT INTO spam_learned (account_id, blob_hash, is_spam) VALUES (?, ?, ?) ON DUPLICATE KEY UPDATE is_spam = VALUES(is_spam)",
		l.account, l.hash[:], l.spam); err != nil {
		return total, err
	}
	if total, err = totals(); err != nil || (total.Spam+total.Ham)%forgetEvery != 0 {
		return total, err
	}
	_, err = tx.ExecContext(ctx, "DELETE FROM spam_words WHERE account_id = ? AND word <> 0 AND spam + ham <= 1 AND learned_on < ?", l.account, s.now().Add(-forgetAfter))
	return total, err
}

// words gives what the filter looks at in a message that is stored.
func (s *Store) words(ctx context.Context, hash blob.ID) ([]uint64, error) {
	file, err := s.OpenKnownBlob(ctx, hash)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	var words []uint64
	err = group.Try(func() error {
		m, err := message.Parse(io.NewSectionReader(file, 0, 1<<62))
		if err == nil {
			words, err = bayes.Words(m, file)
		}
		return err
	})
	return words, err
}

// addExamples adds mail that is no spam to the lessons of an account that learned spam. People
// only move what is wrong, so without this a filter would never know what is right: the mail
// that somebody read and did not move to Junk.
func (s *Store) addExamples(ctx context.Context, account uint64, total bayes.Counts) error {
	var waiting int
	if err := s.db.QueryRowContext(ctx, "SELECT COUNT(*) FROM spam_lessons WHERE account_id = ? AND is_spam = 0 AND is_learned = 0", account).Scan(&waiting); err != nil {
		return err
	}
	missing := min(max(fewestExamples, examplesPerSpam*int(total.Spam))-int(total.Ham)-waiting, examplesAtOnce)
	if missing <= 0 {
		return nil
	}
	rows, err := s.db.QueryContext(ctx, `SELECT DISTINCT e.blob_hash FROM (SELECT m.blob_hash FROM messages m WHERE m.account_id = ? AND m.flags & ? = ?
		AND NOT EXISTS (SELECT 1 FROM mailbox_messages mm JOIN mailboxes b ON b.id = mm.mailbox_id WHERE mm.message_id = m.id AND b.role IN (?, ?, ?, ?))
		AND NOT EXISTS (SELECT 1 FROM spam_learned l WHERE l.account_id = m.account_id AND l.blob_hash = m.blob_hash)
		AND NOT EXISTS (SELECT 1 FROM spam_lessons l WHERE l.account_id = m.account_id AND l.blob_hash = m.blob_hash)
		ORDER BY m.received_at DESC LIMIT ?) e`, account, Seen|Draft, Seen, RoleJunk, RoleTrash, RoleSent, RoleDrafts, missing)
	if err != nil {
		return err
	}
	var args []any
	if err := scanAll(rows, func() error {
		var hash []byte
		err := rows.Scan(&hash)
		args = append(args, account, hash, s.now())
		return err
	}); err != nil || len(args) == 0 {
		return err
	}
	_, err = s.exec(ctx, "INSERT INTO spam_lessons (account_id, blob_hash, created_at, is_spam, is_example) VALUES "+marks(len(args)/3, "(?, ?, ?, 0, 1)"), args...)
	return err
}

// Lesson is a message that somebody said is spam, or that it is not.
type Lesson struct {
	// Account is the main address of whoever said so.
	Account string
	Spam    bool
	Blob    blob.ID
	// Content has the bytes.
	Content io.Reader
	Size    int64
	// At is when it was said.
	At time.Time
}

// TellLesson passes on one lesson that Learn kept, and tells whether there was one. When tell
// fails it stays for later.
func (s *Store) TellLesson(ctx context.Context, tell func(Lesson) error) (told bool, err error) {
	// Not again after a deadlock: tell was called.
	err = s.try(ctx, func(tx *sql.Tx) error {
		l, err := nextLesson(ctx, tx, true)
		if errors.Is(err, ErrNotFound) {
			return nil
		}
		if err != nil {
			return err
		}
		out := Lesson{Spam: l.spam, Blob: l.hash, At: l.created}
		if err := tx.QueryRowContext(ctx, "SELECT CONCAT(a.local_part, '@', d.name) FROM addresses a JOIN domains d ON d.id = a.domain_id WHERE a.account_id = ? ORDER BY a.is_primary DESC LIMIT 1",
			l.account).Scan(&out.Account); err != nil && !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		file, err := s.OpenKnownBlob(ctx, l.hash)
		switch {
		case errors.Is(err, blob.ErrNotFound):
		case err != nil:
			return err
		default:
			defer file.Close()
			if err := s.db.QueryRowContext(ctx, "SELECT size FROM blobs WHERE hash = ?", l.hash[:]).Scan(&out.Size); err != nil {
				return err
			}
			out.Content = io.NewSectionReader(file, 0, out.Size)
			if err := tell(out); err != nil {
				return err
			}
		}
		told = true
		return l.done(ctx, tx)
	})
	return told && err == nil, err
}

// scores gives how sure the filters of accounts are that a message is spam.
func (s *Store) scores(ctx context.Context, accounts []uint64, m *incoming) (map[uint64]float64, error) {
	if len(accounts) == 0 {
		return nil, nil
	}
	words, err := bayes.Words(m.parsed, m.content.Reader())
	if err != nil {
		return nil, err
	}
	scores := map[uint64]float64{}
	words = append(words, 0)
	for _, account := range accounts {
		var total bayes.Counts
		known := make([]bayes.Counts, 0, len(words))
		rows, err := s.db.QueryContext(ctx, "SELECT word, spam, ham FROM spam_words WHERE account_id = ? AND word IN ("+marks(len(words), "?")+")",
			append([]any{account}, values(words)...)...)
		if err != nil {
			return nil, err
		}
		if err := scanAll(rows, func() error {
			var word uint64
			var c bayes.Counts
			err := rows.Scan(&word, &c.Spam, &c.Ham)
			if word == 0 {
				total = c
			} else {
				known = append(known, c)
			}
			return err
		}); err != nil {
			return nil, err
		}
		if total.Enough() {
			scores[account] = bayes.Score(total, known)
		}
	}
	return scores, nil
}
