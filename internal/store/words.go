// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

package store

import (
	"context"
	"database/sql"
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/gsid-nl/misiv-server/internal/blob"
	"github.com/gsid-nl/misiv-server/internal/db"
	"github.com/gsid-nl/misiv-server/internal/group"
	"github.com/gsid-nl/misiv-server/internal/words"
)

// The index of words of an account is in a few segments, each for the messages with an ID in a
// range, one after the other. IDs only go up within an account, so what came after the last segment
// are the messages with a higher ID than its last_message. A search reads those itself.
//
// A message never changes, so a segment is always right, also when some of its messages are gone:
// nobody asks for those.

// foundWords is what the index knows of a Term.
type foundWords struct {
	// ids are the messages that can fit, in order, of those up to last. All of them do when exact.
	ids   []uint64
	last  uint64
	exact bool
}

// maxFound is how many messages go in a statement: the newest of them. It is about 10 MB, and
// databases take 16 at least.
const maxFound = 1_000_000

// where is SQL for the messages that can fit.
func (f *foundWords) where(column string) string {
	if f == nil {
		return "TRUE"
	}
	ids := f.ids[max(0, len(f.ids)-maxFound):]
	if len(ids) == 0 && f.last == math.MaxUint64 {
		return "FALSE"
	}
	b := make([]byte, 0, 100+12*len(ids))
	b = append(b, '(')
	if f.last < math.MaxUint64 {
		b = strconv.AppendUint(append(append(b, column...), " > "...), f.last, 10)
		if len(ids) > 0 {
			b = append(b, " OR "...)
		}
	}
	if len(ids) > 0 {
		b = append(append(b, column...), " IN ("...)
		for i, id := range ids {
			if i > 0 {
				b = append(b, ',')
			}
			b = strconv.AppendUint(b, id, 10)
		}
		b = append(b, ')')
	}
	return string(append(b, ')'))
}

// texts adds the terms that look for a text to a list.
func (t *Term) texts(list []*Term) []*Term {
	if t.Test >= InSubject {
		list = append(list, t)
	}
	for i := range t.Terms {
		list = t.Terms[i].texts(list)
	}
	return list
}

// asks gives what to look for in the index: a message that fits has all of it. It is nil when the
// index does not help.
func (t *Term) asks() (asks []words.Ask) {
	add := func(text string, kinds ...words.Kind) {
		asks = append(asks, words.Ask{Query: words.Look(foldText(text)), Kinds: kinds})
	}
	switch t.Test {
	case InSubject, InFrom, InTo, InCc, InBcc:
		add(t.Text, words.People)
	case InBody, InText, InMessage:
		add(t.Text, kindsOf[t.Test]...)
	case InHeader:
		switch field := strings.ToLower(t.Field); field {
		case "subject", "from", "to", "cc", "bcc":
			if t.Text != "" {
				add(t.Text, words.People)
				break
			}
			add(field+":", words.Header)
		case "sender", "reply-to":
			// What is looked in is not how it is in the header.
			add(field+":", words.Header)
		default:
			if add(field+":", words.Header); t.Text != "" && !isForPrograms(field) && !isOwnField(field) {
				add(t.Text, words.Header)
			}
		}
	}
	return slices.DeleteFunc(asks, func(a words.Ask) bool { return a.Empty() })
}

// segment is a row of word_segments.
type segment struct {
	id, last uint64
	messages int
	ids      []byte
}

// findWords asks the index of an account for terms.
func (s *Store) findWords(ctx context.Context, account uint64, terms []*Term) error {
	var asks []words.Ask
	var of []*Term
	for _, t := range terms {
		for _, ask := range t.asks() {
			asks, of = append(asks, ask), append(of, t)
		}
	}
	if len(asks) == 0 {
		return nil
	}
	// All of it as it is at one moment: the worker can merge segments meanwhile.
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelRepeatableRead, ReadOnly: true})
	if err != nil {
		return err
	}
	defer tx.Rollback()
	segments, err := segmentsOf(ctx, tx, account)
	if err != nil || len(segments) == 0 {
		return err
	}
	found := make([][]uint64, len(asks))
	for _, segment := range segments {
		if err := findIn(ctx, tx, segment, asks, found); err != nil {
			return fmt.Errorf("index of words %d: %w", segment.id, err)
		}
	}
	last := segments[len(segments)-1].last
	for i, t := range of {
		if t.found == nil {
			exact := asks[i].Exact() && (t.Test == InBody || t.Test == InText || t.Test == InMessage)
			t.found = &foundWords{ids: found[i], last: last, exact: exact}
		} else {
			t.found.ids = both(t.found.ids, found[i])
		}
	}
	return nil
}

// both gives what is in two lists that are in order.
func both(a, b []uint64) []uint64 {
	var list []uint64
	for len(a) > 0 && len(b) > 0 {
		switch {
		case a[0] < b[0]:
			a = a[1:]
		case a[0] > b[0]:
			b = b[1:]
		default:
			list = append(list, a[0])
			a, b = a[1:], b[1:]
		}
	}
	return list
}

type querier interface {
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
}

// segmentsOf gives the segments of an account that are ready, in the order of their messages.
func segmentsOf(ctx context.Context, from querier, account uint64) ([]segment, error) {
	rows, err := from.QueryContext(ctx, "SELECT id, last_message, messages, message_ids FROM word_segments WHERE account_id = ? AND version = ? AND making IS NULL ORDER BY after_message",
		account, words.Version)
	if err != nil {
		return nil, err
	}
	var list []segment
	return list, scanAll(rows, func() error {
		var g segment
		err := rows.Scan(&g.id, &g.last, &g.messages, &g.ids)
		list = append(list, g)
		return err
	})
}

// messageIDs gives the IDs of the messages of a segment.
func (g *segment) messageIDs() ([]uint64, error) {
	ids := make([]uint64, 0, g.messages)
	last := uint64(0)
	for rest := g.ids; len(rest) > 0; {
		step, n := binary.Uvarint(rest)
		if n <= 0 {
			return nil, errors.New("the list of messages is broken")
		}
		last, rest = last+step, rest[n:]
		ids = append(ids, last)
	}
	if len(ids) != g.messages {
		return nil, fmt.Errorf("%d messages instead of %d", len(ids), g.messages)
	}
	return ids, nil
}

// findIn adds the messages of one segment to what is found for each question.
func findIn(ctx context.Context, tx *sql.Tx, g segment, asks []words.Ask, found [][]uint64) error {
	ids, err := g.messageIDs()
	if err != nil {
		return err
	}
	kinds := map[words.Kind]bool{}
	for _, ask := range asks {
		for _, kind := range ask.Kinds {
			kinds[kind] = true
		}
	}
	args := []any{g.id}
	for kind := range kinds {
		args = append(args, kind)
	}
	rows, err := tx.QueryContext(ctx, "SELECT page, kind, words FROM word_pages WHERE segment_id = ? AND kind IN ("+marks(len(kinds), "?")+") ORDER BY page", args...)
	if err != nil {
		return err
	}
	var pages []words.Page
	var numbers []int
	if err := scanAll(rows, func() error {
		var p words.Page
		var number int
		err := rows.Scan(&number, &p.Kind, &p.Words)
		pages, numbers = append(pages, p), append(numbers, number)
		return err
	}); err != nil {
		return err
	}
	sets, err := words.Find(len(ids), pages, func(need []int) error {
		for part := range slices.Chunk(need, chunk) {
			args := []any{g.id}
			for _, i := range part {
				args = append(args, numbers[i])
			}
			rows, err := tx.QueryContext(ctx, "SELECT page, lists FROM word_pages WHERE segment_id = ? AND page IN ("+marks(len(part), "?")+")", args...)
			if err != nil {
				return err
			}
			if err := scanAll(rows, func() error {
				var number int
				var lists []byte
				if err := rows.Scan(&number, &lists); err != nil {
					return err
				}
				if i, ok := slices.BinarySearch(numbers, number); ok {
					pages[i].Lists = lists
				}
				return nil
			}); err != nil {
				return err
			}
		}
		return nil
	}, asks)
	if err != nil {
		return err
	}
	for i, set := range sets {
		set.Each(func(n int) { found[i] = append(found[i], ids[n]) })
	}
	return nil
}

// readTexts finds out for certain which messages fit each term, for a search that cannot do that
// itself: it reads the messages that are not in the index yet, and those of which the index does
// not know it. With a mailbox it looks only at the messages in there.
func (s *Store) readTexts(ctx context.Context, account, mailbox uint64, terms []*Term) error {
	if len(terms) == 0 {
		return nil
	}
	known := uint64(math.MaxUint64) // what the index has for all terms
	var unsure []uint64
	certain := make([][]uint64, len(terms))
	for i, t := range terms {
		if t.found == nil {
			t.found = &foundWords{}
		}
		known = min(known, t.found.last)
		if t.found.exact {
			certain[i] = t.found.ids
		} else {
			unsure = append(unsure, t.found.ids...)
		}
	}
	slices.Sort(unsure)
	unsure = slices.Compact(unsure)
	if n, _ := slices.BinarySearch(unsure, known+1); known < math.MaxUint64 {
		unsure = unsure[:n]
	}
	look := func(condition string, args ...any) (last uint64, count int, err error) {
		query := "SELECT m.id, m.size, m.blob_hash, b.content_version, b.content FROM messages m JOIN blobs b ON b.hash = m.blob_hash WHERE m.account_id = ? AND " + condition
		args = append([]any{account}, args...)
		if mailbox != 0 {
			query += " AND EXISTS (SELECT 1 FROM mailbox_messages i WHERE i.message_id = m.id AND i.mailbox_id = ?)"
			args = append(args, mailbox)
		}
		list, err := s.candidates(ctx, query+" ORDER BY m.id LIMIT "+strconv.Itoa(searchAtOnce), args...)
		if err != nil || len(list) == 0 {
			return 0, 0, err
		}
		fits := make([][]bool, len(list))
		if err := readAll(list, readAtOnce, func(i int, c *candidate) error {
			fits[i] = make([]bool, len(terms))
			for j, t := range terms {
				if t.found.exact && c.ID <= t.found.last {
					continue
				}
				var err error
				if fits[i][j], err = c.fits(t); err != nil {
					return err
				}
			}
			return nil
		}); err != nil {
			return 0, 0, err
		}
		for i, c := range list {
			for j, fit := range fits[i] {
				if fit {
					certain[j] = append(certain[j], c.ID)
				}
			}
		}
		return list[len(list)-1].ID, len(list), nil
	}
	for part := range slices.Chunk(unsure, searchAtOnce) {
		if _, _, err := look("m.id IN ("+marks(len(part), "?")+")", values(part)...); err != nil {
			return err
		}
	}
	for after, count := known, searchAtOnce; count == searchAtOnce && after < math.MaxUint64; {
		last, n, err := look("m.id > ?", after)
		if err != nil {
			return err
		}
		after, count = last, n
	}
	for i, t := range terms {
		slices.Sort(certain[i])
		t.found = &foundWords{ids: certain[i], last: math.MaxUint64, exact: true}
	}
	return nil
}

// candidates reads messages with a query for their ID, size and hash, and what the database has of
// their content.
func (s *Store) candidates(ctx context.Context, query string, args ...any) ([]*candidate, error) {
	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	var list []*candidate
	return list, scanAll(rows, func() error {
		c := &candidate{s: s, ctx: ctx, read: true}
		var hash sql.RawBytes
		err := rows.Scan(&c.ID, &c.Blob.Size, &hash, &c.version, &c.content)
		copy(c.Blob.ID[:], hash)
		list = append(list, c)
		return err
	})
}

const (
	// indexFrom is how many messages have to be new before they get a segment. Until then a search
	// reads them, which takes a few milliseconds.
	indexFrom = 200
	// indexAtOnce is how many go in a new segment at most, and indexMemory is about how much memory
	// that takes.
	indexAtOnce, indexMemory = 5000, 64 << 20
	// makingMax is how long a segment can be not touched before its server is thought to be gone.
	makingMax = 15 * time.Minute
)

// Indexer keeps the index of words of all accounts up to date. Several servers can have one.
type Indexer struct {
	s *Store
	// seen is the state of each account when there was nothing to do for it.
	seen map[uint64]uint64
	// failed hears of a message that cannot be read, which is then found by nothing in it.
	failed func(err error)
	// from and atOnce are indexFrom and indexAtOnce, less in a test.
	from, atOnce int
}

// NewIndexer makes an Indexer. failed hears of a message that cannot be read.
func (s *Store) NewIndexer(failed func(err error)) *Indexer {
	return &Indexer{s: s, seen: map[uint64]uint64{}, failed: failed, from: indexFrom, atOnce: indexAtOnce}
}

// Run does all the work there is. An error is of some account: the others go on.
func (x *Indexer) Run(ctx context.Context) error {
	// What an older server made, or one that stopped halfway. Nearly always there is none, and then
	// this waits for nobody.
	rows, err := x.s.db.QueryContext(ctx, "SELECT id FROM word_segments WHERE version < ? OR making IS NOT NULL AND touched_at < ?", words.Version, x.s.now().Add(-makingMax))
	if err != nil {
		return err
	}
	var old []uint64
	if err := scanAll(rows, func() error {
		var id uint64
		err := rows.Scan(&id)
		old = append(old, id)
		return err
	}); err != nil {
		return err
	}
	for _, id := range old {
		if _, err := x.s.exec(ctx, "DELETE FROM word_segments WHERE id = ? AND (making IS NULL OR touched_at < ?)", id, x.s.now().Add(-makingMax)); err != nil && !db.IsConflict(err) {
			return err
		}
	}
	if rows, err = x.s.db.QueryContext(ctx, "SELECT id, modseq FROM accounts WHERE removed_at IS NULL"); err != nil {
		return err
	}
	now := map[uint64]uint64{}
	if err := scanAll(rows, func() error {
		var id, modseq uint64
		err := rows.Scan(&id, &modseq)
		now[id] = modseq
		return err
	}); err != nil {
		return err
	}
	var failed error
	for account, modseq := range now {
		if x.seen[account] == modseq && modseq > 0 {
			continue
		}
		for {
			worked, err := x.work(ctx, account)
			if ctx.Err() != nil {
				return ctx.Err()
			}
			if errors.Is(err, errBusy) || db.IsConflict(err) {
				// Only those who make an index change these rows. It is looked at again the next time.
				break
			}
			if err != nil {
				failed = errors.Join(failed, fmt.Errorf("account %d: %w", account, err))
				break
			}
			if !worked {
				x.seen[account] = modseq
				break
			}
		}
	}
	for account := range x.seen {
		if _, there := now[account]; !there {
			delete(x.seen, account)
		}
	}
	return failed
}

// errBusy: another server makes a segment for the account, or took over the work of this one.
var errBusy = errors.New("another server does this")

// work does one thing for the index of an account, and tells whether there was something to do.
func (x *Indexer) work(ctx context.Context, account uint64) (worked bool, err error) {
	segments, err := segmentsOf(ctx, x.s.db, account)
	if err != nil {
		return false, err
	}
	last := uint64(0)
	if len(segments) > 0 {
		last = segments[len(segments)-1].last
	}
	var count int
	if err := x.s.db.QueryRowContext(ctx, `SELECT (SELECT COUNT(*) FROM messages WHERE account_id = ? AND id > ?) +
		(SELECT COUNT(DISTINCT message_id) FROM deleted_messages WHERE account_id = ? AND message_id > ?)`, account, last, account, last).Scan(&count); err != nil {
		return false, err
	}
	if count >= x.from {
		return true, x.add(ctx, account, last)
	}
	// Each segment is at least twice as large as all after it: then there are few, and a message
	// is not written again often.
	first, sum := len(segments), 0
	for i := len(segments) - 1; i >= 0; i-- {
		if segments[i].messages < 2*sum {
			first = i
		}
		sum += segments[i].messages
	}
	// The words of messages that are gone do not stay for ever. A message in several mailboxes
	// counts for more, and then it takes longer.
	var there int
	if err := x.s.db.QueryRowContext(ctx, "SELECT COALESCE(SUM(total + deleted), 0) FROM mailboxes WHERE account_id = ?", account).Scan(&there); err != nil {
		return false, err
	}
	if sum > there+there/4+x.from {
		first = 0
	} else if first == len(segments) {
		return false, nil
	}
	left, err := x.merge(ctx, account, segments[first:], last)
	// Otherwise it would do this for ever when the counts of the mailboxes are wrong.
	return len(segments) > 1 || left < sum, err
}

// making is a segment that is not ready.
type making struct {
	s       *Store
	id      uint64
	pages   int
	touched time.Time
}

// begin starts a segment. end has to be called, also when it is ready.
func (s *Store) begin(ctx context.Context, account uint64) (m *making, end func(), err error) {
	result, err := s.db.ExecContext(ctx, `INSERT IGNORE INTO word_segments (account_id, version, making, touched_at, after_message, last_message, messages, message_ids)
		SELECT id, ?, 1, ?, 0, 0, 0, '' FROM accounts WHERE id = ? AND removed_at IS NULL`, words.Version, s.now(), account)
	if err != nil {
		return nil, nil, err
	}
	if n, err := result.RowsAffected(); err != nil || n == 0 {
		return nil, nil, errors.Join(err, errBusy)
	}
	id, err := result.LastInsertId()
	if err != nil {
		return nil, nil, err
	}
	m = &making{s: s, id: uint64(id), touched: s.now()}
	return m, func() {
		ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
		defer cancel()
		// When this does not work another server does it later.
		_, _ = s.exec(ctx, "DELETE FROM word_segments WHERE id = ? AND making = 1", m.id)
	}, nil
}

func (m *making) add(ctx context.Context, p words.Page) error {
	if now := m.s.now(); now.Sub(m.touched) > makingMax/10 {
		if _, err := m.s.exec(ctx, "UPDATE word_segments SET touched_at = ? WHERE id = ?", now, m.id); err != nil {
			return err
		}
		m.touched = now
	}
	_, err := m.s.exec(ctx, "INSERT INTO word_pages (segment_id, page, kind, words, lists) VALUES (?, ?, ?, ?, ?)", m.id, m.pages, p.Kind, p.Words, p.Lists)
	m.pages++
	return err
}

// ready puts the segment in the place of others, or after all of them.
func (m *making) ready(ctx context.Context, after, last uint64, ids []uint64, others []segment) error {
	// Not nil, which is NULL: a segment can be left without messages when they went meanwhile.
	list := []byte{}
	before := uint64(0)
	for _, id := range ids {
		list = binary.AppendUvarint(list, id-before)
		before = id
	}
	return m.s.transaction(ctx, func(tx *sql.Tx) error {
		result, err := tx.ExecContext(ctx, "UPDATE word_segments SET making = NULL, after_message = ?, last_message = ?, messages = ?, message_ids = ? WHERE id = ? AND making = 1",
			after, last, len(ids), list, m.id)
		if err != nil {
			return err
		}
		// Nobody else changes the segments while this one is being made, unless it took too long.
		if n, err := result.RowsAffected(); err != nil || n != 1 {
			return errors.Join(err, errBusy)
		}
		for _, other := range others {
			if _, err := tx.ExecContext(ctx, "DELETE FROM word_segments WHERE id = ?", other.id); err != nil {
				return err
			}
		}
		return nil
	})
}

// add makes a segment of the messages after the last one that is in the index.
func (x *Indexer) add(ctx context.Context, account, last uint64) error {
	m, end, err := x.s.begin(ctx, account)
	if err != nil {
		return err
	}
	defer end()
	// Another server can have made one just before this one began.
	if segments, err := segmentsOf(ctx, x.s.db, account); err != nil {
		return err
	} else if len(segments) > 0 && segments[len(segments)-1].last != last || len(segments) == 0 && last != 0 {
		return errBusy
	}
	after := last
	var b words.Builder
	var ids []uint64
	for len(ids) < x.atOnce && b.Size() < indexMemory {
		part := min(200, x.atOnce)
		// One with \Deleted as well: it can come back. In one statement, because it goes from one
		// table to the other.
		list, err := x.s.candidates(ctx, `SELECT l.id, l.size, l.blob_hash, b.content_version, b.content FROM (
				(SELECT id, size, blob_hash FROM messages WHERE account_id = ? AND id > ? ORDER BY id LIMIT ?)
				UNION (SELECT message_id, size, blob_hash FROM deleted_messages WHERE account_id = ? AND message_id > ? ORDER BY message_id LIMIT ?)
				ORDER BY id LIMIT ?) l JOIN blobs b ON b.hash = l.blob_hash ORDER BY l.id`, account, last, part, account, last, part, part)
		if err != nil {
			return err
		}
		texts := make([][words.Header + 1]string, len(list))
		// Half of what a search does, because nobody waits for it.
		if err := readAll(list, readAtOnce/2, func(i int, c *candidate) error { return x.read(c, &texts[i]) }); err != nil {
			return err
		}
		for i, c := range list {
			for kind := words.Body; kind <= words.Header; kind++ {
				b.Add(len(ids), kind, texts[i][kind])
			}
			ids, last = append(ids, c.ID), c.ID
		}
		if len(list) < part {
			break
		}
	}
	if len(ids) == 0 {
		return errBusy
	}
	if err := b.Pages(func(p words.Page) error { return m.add(ctx, p) }); err != nil {
		return err
	}
	return m.ready(ctx, after, last, ids, nil)
}

// read gives the texts of a message. What cannot be read is empty: the others are still of use.
func (x *Indexer) read(c *candidate, texts *[words.Header + 1]string) error {
	for kind := words.Body; kind <= words.Header; kind++ {
		err := group.Try(func() (err error) {
			texts[kind], err = c.textOf(kind)
			return err
		})
		if crash := (*group.Crash)(nil); errors.As(err, &crash) {
			x.failed(fmt.Errorf("message %d: %w", c.ID, err))
		} else if err != nil && !errors.Is(err, blob.ErrNotFound) {
			return err
		}
	}
	return nil
}

// merge makes one segment of several that follow each other, without the messages that are gone,
// and tells how many are left.
func (x *Indexer) merge(ctx context.Context, account uint64, segments []segment, last uint64) (left int, err error) {
	m, end, err := x.s.begin(ctx, account)
	if err != nil {
		return 0, err
	}
	defer end()
	now, err := segmentsOf(ctx, x.s.db, account)
	if err != nil {
		return 0, err
	}
	if len(now) < len(segments) || !slices.EqualFunc(now[len(now)-len(segments):], segments, func(a, b segment) bool { return a.id == b.id }) {
		return 0, errBusy
	}
	after := uint64(0)
	if n := len(now) - len(segments); n > 0 {
		after = now[n-1].last
	}
	there := map[uint64]bool{}
	rows, err := x.s.db.QueryContext(ctx, `SELECT id FROM messages WHERE account_id = ? AND id > ? AND id <= ?
		UNION SELECT message_id FROM deleted_messages WHERE account_id = ? AND message_id > ? AND message_id <= ?`, account, after, last, account, after, last)
	if err != nil {
		return 0, err
	}
	if err := scanAll(rows, func() error {
		var id uint64
		err := rows.Scan(&id)
		there[id] = true
		return err
	}); err != nil {
		return 0, err
	}
	var sources []*words.Source
	var ids []uint64
	for _, g := range segments {
		list, err := g.messageIDs()
		if err != nil {
			return 0, err
		}
		source := &words.Source{First: len(ids), Kept: make([]bool, len(list))}
		for i, id := range list {
			if there[id] {
				source.Kept[i] = true
				ids = append(ids, id)
			}
		}
		page := -1
		source.Next = func() (p words.Page, err error) {
			err = x.s.db.QueryRowContext(ctx, "SELECT page, kind, words, lists FROM word_pages WHERE segment_id = ? AND page > ? ORDER BY page LIMIT 1", g.id, page).
				Scan(&page, &p.Kind, &p.Words, &p.Lists)
			if errors.Is(err, sql.ErrNoRows) {
				err = nil
			}
			return p, err
		}
		sources = append(sources, source)
	}
	if err := words.Merge(sources, func(p words.Page) error { return m.add(ctx, p) }); err != nil {
		return 0, err
	}
	return len(ids), m.ready(ctx, after, last, ids, segments)
}
