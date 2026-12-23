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

	"github.com/gsid-nl/misiv-server/internal/address"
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

	// everybody is the account of the filter that learns from all of them.
	everybody = 0
	// people is how many it has to learn from before it is used. With fewer it finds less spam, and it
	// takes the mail of somebody else for spam: from one, up to a quarter of it.
	people = 5
	// mostShared is how many messages of a kind it remembers. After that they count for half, so what
	// is new counts more and the words that nobody uses any more go.
	mostShared = 5000
	// sharedFor is how long it stays known whether it learned enough.
	sharedFor = time.Minute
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
	// words and author are what is in it, once it is read.
	read   bool
	words  []uint64
	author address.Address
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

// Learned tells what Learn learned from.
type Learned int

const (
	// LearnedNothing: there was nothing to learn from.
	LearnedNothing Learned = iota
	// LearnedSpam and LearnedHam: somebody put a message in Junk, or took it out.
	LearnedSpam
	LearnedHam
	// LearnedExample: a message of somebody else, for the filter of everybody.
	LearnedExample
)

// Learn has the filter of an account learn from one message that was moved, and tells from what.
// With tell the lesson stays, for TellLesson.
func (s *Store) Learn(ctx context.Context, tell bool) (learned Learned, err error) {
	var l lesson
	var total bayes.Counts
	err = s.transaction(ctx, func(tx *sql.Tx) error {
		learned = LearnedNothing
		l, err = nextLesson(ctx, tx, false)
		if errors.Is(err, ErrNotFound) {
			return nil
		}
		if err != nil {
			return err
		}
		switch {
		case l.example:
			learned = LearnedExample
		case l.spam:
			learned = LearnedSpam
		default:
			learned = LearnedHam
		}
		if total, err = s.learn(ctx, tx, &l); err != nil {
			return fmt.Errorf("message %s: %w", l.hash, err)
		}
		if tell && !l.example {
			_, err := tx.ExecContext(ctx, "UPDATE spam_lessons SET is_learned = 1 WHERE id = ?", l.id)
			return err
		}
		return l.done(ctx, tx)
	})
	if err != nil || learned == LearnedNothing {
		return LearnedNothing, err
	}
	if l.crash != nil {
		return learned, fmt.Errorf("the filter skips message %s: %w", l.hash, l.crash)
	}
	// Not in the transaction, because this waits for whoever changes the account.
	if total.Enough() {
		if _, err := s.exec(ctx, "UPDATE accounts SET filters_spam = 1 WHERE id = ? AND filters_spam = 0", l.account); err != nil {
			return learned, err
		}
	}
	if l.example {
		return learned, nil
	}
	return learned, s.addExamples(ctx, l.account, total)
}

// learn has the filter of an account learn from a message, and the one of everybody. It gives the
// totals of the first after that.
func (s *Store) learn(ctx context.Context, tx *sql.Tx, l *lesson) (total bayes.Counts, err error) {
	total, learned, err := s.count(ctx, tx, l.account, l)
	if err != nil || !learned {
		return total, err
	}
	if !l.example {
		if err := s.trust(ctx, tx, l.account, l.author, !l.spam); err != nil {
			return total, err
		}
	}
	return total, s.learnForEverybody(ctx, tx, l)
}

// learnForEverybody has the filter of everybody learn from a message of one of them. At most one in
// people-1 of what it knows is from the same account, and so it has enough only with more of them.
func (s *Store) learnForEverybody(ctx context.Context, tx *sql.Tx, l *lesson) error {
	kind, fewest := "ham", uint32(bayes.FewestHam)
	if l.spam {
		kind, fewest = "spam", bayes.FewestSpam
	}
	var given, all uint32
	if err := tx.QueryRowContext(ctx, "SELECT COALESCE((SELECT "+kind+" FROM spam_shares WHERE account_id = ?), 0), COALESCE((SELECT "+kind+" FROM spam_words WHERE account_id = ? AND word = 0), 0)",
		l.account, everybody).Scan(&given, &all); err != nil {
		return err
	}
	if given >= max(all, fewest*(people-1)/people)/(people-1) {
		return nil
	}
	if _, learned, err := s.count(ctx, tx, everybody, l); err != nil || !learned {
		return err
	}
	if _, err := tx.ExecContext(ctx, "INSERT INTO spam_shares (account_id, "+kind+") VALUES (?, 1)"+s.dialect.OnDuplicate("account_id", kind+" = spam_shares."+kind+" + 1"), l.account); err != nil {
		return err
	}
	if all+1 < mostShared {
		return nil
	}
	return s.halveShared(ctx, tx, kind)
}

// halveShared has the filter of everybody count what it knows of a kind (spam or ham) for half,
// once it knows mostShared of them: so what is new counts more, and the words that nobody uses any
// more go.
func (s *Store) halveShared(ctx context.Context, tx *sql.Tx, kind string) error {
	for _, query := range []string{
		"UPDATE spam_words SET " + kind + " = FLOOR(" + kind + " / 2) WHERE account_id = ? AND " + kind + " > 0",
		"DELETE FROM spam_words WHERE account_id = ? AND spam = 0 AND ham = 0",
		// What is not exact any more cannot be taken back exactly either.
		"DELETE FROM spam_learned WHERE account_id = ?",
	} {
		if _, err := tx.ExecContext(ctx, query, everybody); err != nil {
			return err
		}
	}
	_, err := tx.ExecContext(ctx, "UPDATE spam_shares SET "+kind+" = FLOOR("+kind+" / 2)")
	return err
}

// count counts the words of a message for one filter, and gives its totals after that. learned is
// false when there was nothing to learn.
func (s *Store) count(ctx context.Context, tx *sql.Tx, account uint64, l *lesson) (total bayes.Counts, learned bool, err error) {
	totals := func() (bayes.Counts, error) {
		var c bayes.Counts
		err := tx.QueryRowContext(ctx, "SELECT spam, ham FROM spam_words WHERE account_id = ? AND word = 0", account).Scan(&c.Spam, &c.Ham)
		if errors.Is(err, sql.ErrNoRows) {
			err = nil
		}
		return c, err
	}
	var before sql.NullBool
	err = tx.QueryRowContext(ctx, "SELECT is_spam FROM spam_learned WHERE account_id = ? AND blob_hash = ?", account, l.hash[:]).Scan(&before)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return total, false, err
	}
	// An example is only that as long as nobody says something else of it.
	if before.Valid && (before.Bool == l.spam || l.example) {
		total, err = totals()
		return total, false, err
	}
	if err := s.readLesson(ctx, l); err != nil {
		return total, false, err
	}
	if !l.read {
		total, err = totals()
		return total, false, err
	}
	for part := range slices.Chunk(l.words, chunk) {
		if before.Valid {
			column := "ham"
			if before.Bool {
				column = "spam"
			}
			if _, err := tx.ExecContext(ctx, "UPDATE spam_words SET "+column+" = "+column+" - 1 WHERE account_id = ? AND word IN ("+marks(len(part), "?")+") AND "+column+" > 0",
				append([]any{account}, values(part)...)...); err != nil {
				return total, false, err
			}
		}
		var args []any
		for _, word := range part {
			args = append(args, account, word, l.spam, !l.spam, s.now())
		}
		if _, err := tx.ExecContext(ctx, "INSERT INTO spam_words (account_id, word, spam, ham, learned_on) VALUES "+marks(len(part), "(?, ?, ?, ?, ?)")+
			s.dialect.OnDuplicate("account_id, word", "spam = spam_words.spam + VALUES(spam), ham = spam_words.ham + VALUES(ham), learned_on = VALUES(learned_on)"), args...); err != nil {
			return total, false, err
		}
	}
	if _, err := tx.ExecContext(ctx, "INSERT INTO spam_learned (account_id, blob_hash, is_spam) VALUES (?, ?, ?)"+s.dialect.OnDuplicate("account_id, blob_hash", "is_spam = VALUES(is_spam)"),
		account, l.hash[:], l.spam); err != nil {
		return total, false, err
	}
	// The one of everybody forgets in its own way.
	if total, err = totals(); err != nil || account == everybody || (total.Spam+total.Ham)%forgetEvery != 0 {
		return total, true, err
	}
	_, err = tx.ExecContext(ctx, "DELETE FROM spam_words WHERE account_id = ? AND word <> 0 AND spam + ham <= 1 AND learned_on < ?", account, s.now().Add(-forgetAfter))
	return total, true, err
}

// readLesson reads what the filters look at in the message of a lesson, with 0 for the totals. When
// that can never be done, read stays false.
func (s *Store) readLesson(ctx context.Context, l *lesson) error {
	if l.read {
		return nil
	}
	file, err := s.OpenKnownBlob(ctx, l.hash)
	if err == nil {
		defer file.Close()
		err = group.Try(func() error {
			m, err := message.Parse(io.NewSectionReader(file, 0, 1<<62))
			if err != nil {
				return err
			}
			if l.words, err = bayes.Words(m, file); err != nil {
				return err
			}
			if len(m.From) == 1 {
				// Without an address there is nobody to trust.
				l.author, _ = address.ParseRemote(m.From[0].Email)
			}
			return nil
		})
	}
	if crash := (*group.Crash)(nil); errors.As(err, &crash) {
		// It would do so again.
		l.crash = crash
		return nil
	}
	// It was removed in the meantime, or it cannot be read. The others wait for this one, but not
	// for ever.
	if errors.Is(err, blob.ErrNotFound) || err != nil && s.now().Sub(l.created) > giveUpAfter {
		return nil
	}
	if err != nil {
		return err
	}
	l.words = append(l.words, 0)
	slices.Sort(l.words)
	l.read = true
	return nil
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

// LearnFromJunk has the filter of an account learn from the messages that are in its Junk mailbox
// already, such as after it came from another mail server: the newest, at most most of them, that
// it did not learn from yet. For each the worker adds two messages that were read elsewhere as
// examples of mail that is no spam, as it does when somebody moves one. It gives how many it took.
func (s *Store) LearnFromJunk(ctx context.Context, account uint64, most int) (int, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT DISTINCT e.blob_hash FROM (SELECT m.blob_hash FROM messages m
		JOIN mailbox_messages mm ON mm.message_id = m.id JOIN mailboxes b ON b.id = mm.mailbox_id
		WHERE m.account_id = ? AND b.role = ?
		AND NOT EXISTS (SELECT 1 FROM spam_learned l WHERE l.account_id = m.account_id AND l.blob_hash = m.blob_hash)
		AND NOT EXISTS (SELECT 1 FROM spam_lessons l WHERE l.account_id = m.account_id AND l.blob_hash = m.blob_hash)
		ORDER BY m.received_at DESC LIMIT ?) e`, account, RoleJunk, most)
	if err != nil {
		return 0, err
	}
	var args []any
	if err := scanAll(rows, func() error {
		var hash []byte
		err := rows.Scan(&hash)
		args = append(args, account, hash, s.now())
		return err
	}); err != nil || len(args) == 0 {
		return 0, err
	}
	for part := range slices.Chunk(args, 3*chunk) {
		if _, err := s.exec(ctx, "INSERT INTO spam_lessons (account_id, blob_hash, created_at, is_spam) VALUES "+marks(len(part)/3, "(?, ?, ?, 1)"), part...); err != nil {
			return 0, err
		}
	}
	return len(args) / 3, nil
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

// sharedFilter tells whether the filter of everybody learned enough. That is asked for every message,
// so it looks once in a while.
func (s *Store) sharedFilter(ctx context.Context) (bool, error) {
	s.mu.Lock()
	shared, until := s.shared, s.sharedUntil
	s.mu.Unlock()
	if s.now().Before(until) {
		return shared, nil
	}
	var total bayes.Counts
	if err := s.db.QueryRowContext(ctx, "SELECT spam, ham FROM spam_words WHERE account_id = ? AND word = 0", everybody).Scan(&total.Spam, &total.Ham); err != nil && !errors.Is(err, sql.ErrNoRows) {
		return false, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.shared, s.sharedUntil = total.EnoughOfOthers(), s.now().Add(sharedFor)
	return s.shared, nil
}

// judge gives which of the accounts that a message is for take it for spam, with how sure that is.
// scores is how sure the filter of each account that looked at it is, also when that is not enough.
func (s *Store) judge(ctx context.Context, to Route, accounts []uint64, m *incoming) (junk, scores map[uint64]float64, err error) {
	if to.Trusted || len(accounts) == 0 {
		return nil, nil, nil
	}
	shared, err := s.sharedFilter(ctx)
	if err != nil {
		return nil, nil, err
	}
	if !shared {
		accounts = to.Taught
	}
	if len(accounts) == 0 {
		return nil, nil, nil
	}
	words, err := bayes.Words(m.parsed, m.content.Reader())
	if err != nil {
		return nil, nil, err
	}
	words = append(words, 0)
	for _, account := range accounts {
		rules := to.rules[account]
		if allow, _ := rules.says(to.Author); allow {
			continue
		}
		spam, judged, score, err := s.score(ctx, account, shared, words, rules, to.Young)
		if err != nil {
			return nil, nil, err
		}
		if !judged {
			continue
		}
		if scores == nil {
			scores = map[uint64]float64{}
		}
		scores[account] = score
		if !spam {
			continue
		}
		if to.Author.Domain != "" {
			if known, err := s.trusts(ctx, account, to.Author); err != nil {
				return nil, nil, err
			} else if known {
				continue
			}
		}
		if junk == nil {
			junk = map[uint64]float64{}
		}
		junk[account] = score
	}
	return junk, scores, nil
}

// score tells whether a message with these words is spam for an account, and how sure that is.
// rules says how sure that has to be, or is nil for the default, and young makes that less
// (bayes.Young). judged is false when the filter of the account did not learn enough to say anything.
func (s *Store) score(ctx context.Context, account uint64, shared bool, words []uint64, rules *spamRules, young bool) (spam, judged bool, score float64, err error) {
	filters := []any{account}
	if shared {
		filters = append(filters, everybody)
	}
	rows, err := s.db.QueryContext(ctx, "SELECT account_id = ?, word, spam, ham FROM spam_words WHERE account_id IN ("+marks(len(filters), "?")+") AND word IN ("+marks(len(words), "?")+")",
		slices.Concat([]any{account}, filters, values(words))...)
	if err != nil {
		return false, false, 0, err
	}
	counts := make(map[uint64]bayes.Seen, len(words))
	if err := scanAll(rows, func() error {
		var own bool
		var word uint64
		var c bayes.Counts
		err := rows.Scan(&own, &word, &c.Spam, &c.Ham)
		seen := counts[word]
		if own {
			seen.Own = c
		} else {
			seen.Others = c
		}
		counts[word] = seen
		return err
	}); err != nil {
		return false, false, 0, err
	}
	total := counts[0]
	if !total.Own.Enough() && !total.Others.EnoughOfOthers() {
		return false, false, 0, nil
	}
	limit := rules.limit(total.Own.Enough())
	if young {
		limit -= bayes.Young
	}
	known := make([]bayes.Seen, 0, len(counts))
	for _, word := range words {
		if seen, ok := counts[word]; ok && word != 0 {
			known = append(known, seen)
		}
	}
	score = bayes.Score(total, known)
	return score >= limit, true, score, nil
}
