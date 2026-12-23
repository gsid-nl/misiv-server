// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/gsid-nl/misiv-server/internal/message"
)

// Email is a message with everything a client shows in a list.
type Email struct {
	Message
	// Mailboxes are the mailboxes it is in.
	Mailboxes []uint64
	// Content is nil when it was not asked for.
	Content *message.Content
}

// Emails gives messages of an account. One that is not there is not in the result.
func (s *Store) Emails(ctx context.Context, account uint64, ids []uint64, withContent bool) (map[uint64]Email, error) {
	type unread struct {
		version int
		stored  []byte
	}
	emails := map[uint64]Email{}
	contents := map[uint64]unread{}
	for part := range slices.Chunk(ids, chunk) {
		columns, join := ", 0, NULL", ""
		if withContent {
			columns, join = ", b.content_version, b.content", " JOIN blobs b ON b.hash = m.blob_hash"
		}
		rows, err := s.find(ctx, len(part) == 1, "SELECT "+messageColumns+", m.modseq"+columns+" FROM messages m"+join+
			" WHERE m.account_id = ? AND m.id IN ("+marks(len(part), "?")+")", append([]any{account}, values(part)...)...)
		if err != nil {
			return nil, err
		}
		if err := scanAll(rows, func() error {
			var e Email
			var c unread
			if err := e.scan(rows, &e.ModSeq, &c.version, &c.stored); err != nil {
				return err
			}
			emails[e.ID], contents[e.ID] = e, c
			return nil
		}); err != nil {
			return nil, err
		}
		in, err := s.find(ctx, len(part) == 1, "SELECT message_id, mailbox_id FROM mailbox_messages WHERE message_id IN ("+marks(len(part), "?")+
			") ORDER BY message_id, mailbox_id", values(part)...)
		if err != nil {
			return nil, err
		}
		if err := scanAll(in, func() error {
			var id, mailbox uint64
			if err := in.Scan(&id, &mailbox); err != nil {
				return err
			}
			if e, ok := emails[id]; ok {
				e.Mailboxes = append(e.Mailboxes, mailbox)
				emails[id] = e
			}
			return nil
		}); err != nil {
			return nil, err
		}
	}
	for id, e := range emails {
		if len(e.Mailboxes) == 0 {
			// Destroyed between the two queries.
			delete(emails, id)
			continue
		}
		if withContent {
			c, err := s.content(ctx, e.Blob.ID, contents[id].version, contents[id].stored)
			if err != nil {
				return nil, fmt.Errorf("message %d: %w", id, err)
			}
			e.Content = c
			emails[id] = e
		}
	}
	return emails, nil
}

// EmailsNow does what Emails does, and gives a state that has nothing of these messages after it.
func (s *Store) EmailsNow(ctx context.Context, account uint64, ids []uint64, withContent bool) (State, map[uint64]Email, error) {
	if len(ids) == 1 {
		// This is what happens when somebody opens a message, so it is one query.
		now, e, err := s.email(ctx, account, ids[0], withContent)
		if !errors.Is(err, ErrNotFound) {
			return now, map[uint64]Email{e.ID: e}, err
		}
	}
	now, err := s.State(ctx, account)
	if err != nil {
		return now, nil, err
	}
	emails, err := s.Emails(ctx, account, ids, withContent)
	return now, emails, err
}

// email is for one message. It also says ErrNotFound when that does not work with one query.
func (s *Store) email(ctx context.Context, account, id uint64, withContent bool) (now State, e Email, err error) {
	columns, join := ", 0, NULL", ""
	if withContent {
		columns, join = ", b.content_version, b.content", " JOIN blobs b ON b.hash = m.blob_hash"
	}
	statement, err := s.often(ctx, "SELECT "+messageColumns+", m.modseq, a.modseq, (SELECT "+s.dialect.GroupConcat("i.mailbox_id", "i.mailbox_id", ",", false)+" FROM mailbox_messages i WHERE i.message_id = m.id)"+columns+
		" FROM messages m JOIN accounts a ON a.id = m.account_id"+join+" WHERE m.account_id = ? AND m.id = ?")
	if err != nil {
		return now, e, err
	}
	var version int
	var stored []byte
	var mailboxes sql.NullString
	if err := e.scan(statement.QueryRowContext(ctx, account, id), &e.ModSeq, &now.ModSeq, &mailboxes, &version, &stored); err != nil {
		return now, e, notFound(err)
	}
	if !mailboxes.Valid || len(mailboxes.String) > 1000 {
		// The database cuts off a list of more than 1024 characters.
		return now, e, ErrNotFound
	}
	for text := range strings.SplitSeq(mailboxes.String, ",") {
		mailbox, err := strconv.ParseUint(text, 10, 64)
		if err != nil {
			return now, e, fmt.Errorf("the mailboxes of message %d: %w", id, err)
		}
		e.Mailboxes = append(e.Mailboxes, mailbox)
	}
	if withContent {
		if e.Content, err = s.content(ctx, e.Blob.ID, version, stored); err != nil {
			return now, e, fmt.Errorf("message %d: %w", id, err)
		}
	}
	return now, e, nil
}

// Filter selects messages: a Condition or an Operator.
type Filter interface {
	// where writes the filter as SQL for q.
	where(q *query) (string, error)
}

// Condition selects the messages for which all of its fields are true. A field that is zero
// is not looked at.
type Condition struct {
	Mailbox       uint64
	NotMailboxes  []uint64 // is in a mailbox that is none of these
	Before, After time.Time
	MinSize       int64
	SmallerThan   int64
	// Keywords of the message, or of the thread it is in. These include $seen, $flagged,
	// $answered and $draft.
	HasKeyword, NotKeyword                              string
	AllInThreadHave, SomeInThreadHave, NoneInThreadHave string
	HasAttachment                                       *bool
	// Of these every word has to be there, in any order, as a part of a word. What is in quotes
	// is one word. Text is in the body, the subject or who it is from and to.
	Text, From, To, Cc, Bcc, Subject, Body string
	// Header is a field that the message has, with HeaderText somewhere in it.
	Header, HeaderText string
}

// Operator is AND, OR or NOT over other filters. NOT is true when none of them is.
type Operator struct {
	Name    string
	Filters []Filter
}

// SortKey is something to sort by.
type SortKey struct {
	// By is receivedAt, sentAt, size, from, to, subject or hasKeyword.
	By         string
	Keyword    string
	Descending bool
}

// Query is a search for messages.
type Query struct {
	Filter Filter
	// Sort is empty for the newest first.
	Sort []SortKey
	// CollapseThreads leaves only the first message of each thread.
	CollapseThreads bool
	// Position is where the result starts; negative is from the end. With an Anchor it starts
	// at that message plus AnchorOffset instead.
	Position     int
	Anchor       uint64
	AnchorOffset int
	Limit        int
	// CountTotal asks for the number of messages without the limit.
	CountTotal bool
}

// Result is what a Query found.
type Result struct {
	IDs      []uint64
	Position int
	// Total is -1 when it was not asked for and not found out on the way.
	Total int
}

// ErrAnchorNotFound: the anchor of a Query is not in its result.
var ErrAnchorNotFound = errors.New("the anchor is not in the result")

// query builds the SQL of a Query. t is the table that is read: mailbox_messages when only
// one mailbox is looked in, which has an index for that, and otherwise messages. Both have
// the columns a list needs. For the others there is m, which is always messages.
type query struct {
	account uint64
	id      string
	// messages tells that m is needed.
	messages bool
	args     []any
	// texts are the messages with each text that the filter looks for.
	texts map[textKey]*foundWords
}

// textKey is a text to look for.
type textKey struct {
	test        Test
	field, text string
}

// texts gives the texts that a condition looks for.
func (c Condition) texts() (keys []textKey) {
	for _, t := range []struct {
		text string
		test Test
	}{{c.From, InFrom}, {c.To, InTo}, {c.Cc, InCc}, {c.Bcc, InBcc}, {c.Subject, InSubject}, {c.Text, InMessage}, {c.Body, InBody}} {
		for _, word := range SearchWords(t.text) {
			keys = append(keys, textKey{test: t.test, text: word})
		}
	}
	if c.Header != "" {
		keys = append(keys, textKey{InHeader, c.Header, c.HeaderText})
	}
	return keys
}

// eachCondition gives the conditions in a filter.
func eachCondition(f Filter, yield func(Condition)) {
	switch f := f.(type) {
	case Condition:
		yield(f)
	case Operator:
		for _, child := range f.Filters {
			eachCondition(child, yield)
		}
	}
}

// findTexts looks for all texts in a filter. mailbox is the one that the messages are in, or 0.
func (s *Store) findTexts(ctx context.Context, account, mailbox uint64, f Filter) (map[textKey]*foundWords, error) {
	terms := map[textKey]*Term{}
	var all, unsure []*Term
	eachCondition(f, func(c Condition) {
		for _, key := range c.texts() {
			if terms[key] != nil {
				continue
			}
			t := Term{Test: key.test, Field: key.field, Text: key.text}.prepared()
			terms[key] = &t
			if all = append(all, &t); t.Test >= InHeader {
				unsure = append(unsure, &t)
			}
		}
	})
	if err := s.findWords(ctx, account, all); err != nil {
		return nil, err
	}
	// For the others the database looks in its columns, at what the index gives and what is not in
	// it yet.
	if err := s.readTexts(ctx, account, mailbox, unsure); err != nil {
		return nil, err
	}
	found := make(map[textKey]*foundWords, len(terms))
	for key, t := range terms {
		found[key] = t.found
	}
	return found, nil
}

func (q *query) arg(v ...any) { q.args = append(q.args, v...) }

// search is a Query as SQL.
type search struct {
	s *Store
	// id is the column with the ID of the message, and tail what comes after the columns, up to
	// the order.
	id, tail, order     string
	tailArgs, orderArgs []any
	collapseThreads     bool
}

// search makes a Query ready. It returns ErrNotFound when the mailbox is not there.
func (s *Store) search(ctx context.Context, account uint64, request Query) (*search, error) {
	q := &query{account: account}
	from, filter := "messages t", request.Filter
	var conditions []string
	mailbox, rest, ok := singleMailbox(filter)
	if ok {
		// The mailbox has to be of the account, because nothing else looks at that here.
		var one int
		if err := s.db.QueryRowContext(ctx, "SELECT 1 FROM mailboxes WHERE id = ? AND account_id = ?", mailbox, account).Scan(&one); err != nil {
			return nil, notFound(err)
		}
		from, filter, q.id = "mailbox_messages t", rest, "t.message_id"
		conditions = append(conditions, "t.mailbox_id = ?")
		q.arg(mailbox)
	} else {
		q.id = "t.id"
		conditions = append(conditions, "t.account_id = ?")
		q.arg(account)
	}
	if filter != nil {
		var err error
		if q.texts, err = s.findTexts(ctx, account, mailbox, filter); err != nil {
			return nil, err
		}
		where, err := filter.where(q)
		if err != nil {
			return nil, err
		}
		conditions = append(conditions, where)
	}
	tailArgs := slices.Clone(q.args)
	order, err := q.order(request.Sort)
	if err != nil {
		return nil, err
	}
	if q.messages {
		from += " JOIN messages m ON m.id = " + q.id
	}
	// The order also has the ID, so it is the same every time.
	return &search{
		s: s, id: q.id, tail: " FROM " + from + " WHERE " + strings.Join(conditions, " AND "), order: order,
		tailArgs: tailArgs, orderArgs: q.args[len(tailArgs):], collapseThreads: request.CollapseThreads,
	}, nil
}

// count gives how many there are in the whole result, or how many of these messages.
func (q *search) count(ctx context.Context, of ...uint64) (n int, err error) {
	count, in, args := "COUNT(*)", "", q.tailArgs
	if q.collapseThreads {
		count = "COUNT(DISTINCT t.thread_id)"
	}
	if len(of) > 0 {
		in, args = " AND "+q.id+" IN ("+marks(len(of), "?")+")", append(slices.Clone(args), values(of)...)
	}
	return n, q.s.db.QueryRowContext(ctx, "SELECT "+count+q.tail+in, args...).Scan(&n)
}

// read gives a part of the messages that were found with their threads. All of a thread are
// there.
func (q *search) read(ctx context.Context, limit, offset int) ([][2]uint64, error) {
	rows, err := q.s.db.QueryContext(ctx, "SELECT "+q.id+", t.thread_id"+q.tail+" ORDER BY "+q.order+" LIMIT ? OFFSET ?",
		slices.Concat(q.tailArgs, q.orderArgs, []any{limit, offset})...)
	if err != nil {
		return nil, err
	}
	var list [][2]uint64
	return list, scanAll(rows, func() error {
		var r [2]uint64
		err := rows.Scan(&r[0], &r[1])
		list = append(list, r)
		return err
	})
}

// each gives the IDs of the whole result in their order, until yield returns false.
// The first time it reads size of them.
func (q *search) each(ctx context.Context, size int, yield func(id uint64) bool) error {
	seen := map[uint64]bool{}
	for offset := 0; ; offset, size = offset+size, min(4*size, 20000) {
		rows, err := q.read(ctx, size, offset)
		if err != nil {
			return err
		}
		for _, r := range rows {
			if q.collapseThreads {
				if seen[r[1]] {
					continue
				}
				seen[r[1]] = true
			}
			if !yield(r[0]) {
				return nil
			}
		}
		if len(rows) < size {
			return nil
		}
	}
}

// Query searches the messages of an account.
func (s *Store) Query(ctx context.Context, account uint64, request Query) (Result, error) {
	q, err := s.search(ctx, account, request)
	if err != nil {
		return Result{}, err
	}
	result := Result{Total: -1}
	if request.CountTotal || request.Position < 0 && request.Anchor == 0 {
		if result.Total, err = q.count(ctx); err != nil {
			return Result{}, err
		}
	}
	start := request.Position
	if request.Anchor != 0 {
		start = 0
	} else if start < 0 {
		start = max(0, result.Total+start)
	}
	if request.Limit <= 0 && request.Anchor == 0 {
		result.Position = start
		return result, nil
	}

	if !request.CollapseThreads && request.Anchor == 0 {
		rows, err := q.read(ctx, request.Limit, start)
		if err != nil {
			return Result{}, err
		}
		for _, r := range rows {
			result.IDs = append(result.IDs, r[0])
		}
		result.Position = start
		return result, nil
	}

	// Otherwise the result is counted from its start.
	var ids []uint64
	found, end := request.Anchor == 0, start+request.Limit
	if err := q.each(ctx, max(2*request.Limit+start, 200), func(id uint64) bool {
		if id == request.Anchor && request.Anchor != 0 {
			start = max(0, len(ids)+request.AnchorOffset)
			found, end = true, start+request.Limit
		}
		ids = append(ids, id)
		return !found || len(ids) < end
	}); err != nil {
		return Result{}, err
	}
	if !found {
		return Result{}, ErrAnchorNotFound
	}
	result.Position = start
	if start < len(ids) {
		result.IDs = ids[start:min(end, len(ids))]
	}
	return result, nil
}

// singleMailbox finds a mailbox that every message has to be in, and gives the filter
// without it.
func singleMailbox(f Filter) (mailbox uint64, rest Filter, ok bool) {
	switch f := f.(type) {
	case Condition:
		if f.Mailbox != 0 {
			mailbox = f.Mailbox
			f.Mailbox = 0
			return mailbox, f, true
		}
	case Operator:
		if f.Name != "AND" {
			break
		}
		for i, child := range f.Filters {
			if mailbox, rest, ok := singleMailbox(child); ok {
				filters := slices.Clone(f.Filters)
				filters[i] = rest
				return mailbox, Operator{Name: "AND", Filters: filters}, true
			}
		}
	}
	return 0, f, false
}

func (o Operator) where(q *query) (string, error) {
	if len(o.Filters) == 0 {
		if o.Name == "OR" {
			return "FALSE", nil
		}
		return "TRUE", nil
	}
	parts := make([]string, len(o.Filters))
	for i, f := range o.Filters {
		var err error
		if parts[i], err = f.where(q); err != nil {
			return "", err
		}
	}
	switch o.Name {
	case "AND":
		return "(" + strings.Join(parts, " AND ") + ")", nil
	case "OR":
		return "(" + strings.Join(parts, " OR ") + ")", nil
	case "NOT":
		return "NOT (" + strings.Join(parts, " OR ") + ")", nil
	}
	return "", fmt.Errorf("operator %q: %w", o.Name, ErrInvalid)
}

func (c Condition) where(q *query) (string, error) {
	var parts []string
	add := func(sql string, args ...any) {
		parts = append(parts, sql)
		q.arg(args...)
	}
	if c.Mailbox != 0 {
		add("EXISTS (SELECT 1 FROM mailbox_messages i WHERE i.message_id = "+q.id+" AND i.mailbox_id = ?)", c.Mailbox)
	}
	if len(c.NotMailboxes) > 0 {
		add("EXISTS (SELECT 1 FROM mailbox_messages o WHERE o.message_id = "+q.id+" AND o.mailbox_id NOT IN ("+marks(len(c.NotMailboxes), "?")+"))",
			values(c.NotMailboxes)...)
	}
	if !c.Before.IsZero() {
		add("t.received_at < ?", c.Before.UTC())
	}
	if !c.After.IsZero() {
		add("t.received_at >= ?", c.After.UTC())
	}
	if c.MinSize != 0 {
		q.messages = true
		add("m.size >= ?", c.MinSize)
	}
	if c.SmallerThan != 0 {
		q.messages = true
		add("m.size < ?", c.SmallerThan)
	}
	for _, k := range []struct {
		keyword, before, after string
		inThread               bool
	}{
		{c.HasKeyword, "", "", false},
		{c.NotKeyword, "NOT ", "", false},
		{c.AllInThreadHave, "NOT EXISTS (SELECT 1 FROM messages h WHERE h.account_id = ? AND h.thread_id = t.thread_id AND NOT ", ")", true},
		{c.SomeInThreadHave, "EXISTS (SELECT 1 FROM messages h WHERE h.account_id = ? AND h.thread_id = t.thread_id AND ", ")", true},
		{c.NoneInThreadHave, "NOT EXISTS (SELECT 1 FROM messages h WHERE h.account_id = ? AND h.thread_id = t.thread_id AND ", ")", true},
	} {
		if k.keyword == "" {
			continue
		}
		table := "t"
		if k.inThread {
			table = "h"
			q.arg(q.account)
		}
		has, arg := hasKeyword(table, k.keyword)
		add(k.before+has+k.after, arg)
	}
	if c.HasAttachment != nil {
		q.messages = true
		add("m.has_attachment = ?", *c.HasAttachment)
	}
	var fits *foundWords
	for _, key := range c.texts() {
		found := q.texts[key]
		column, ok := textColumn[key.test]
		if ok {
			q.messages = true
			add(found.where(q.id)+" AND COALESCE(m."+column+", '') LIKE ?", "%"+escapeLike(searchText(key.text, 1000))+"%")
			continue
		}
		if fits != nil {
			found = &foundWords{ids: both(fits.ids, found.ids), last: found.last}
		}
		fits = found
	}
	if fits != nil {
		add(fits.where(q.id))
	}
	if len(parts) == 0 {
		return "TRUE", nil
	}
	return "(" + strings.Join(parts, " AND ") + ")", nil
}

// textColumn has the columns of messages with a text.
var textColumn = map[Test]string{InSubject: "subject_text", InFrom: "from_text", InTo: "to_text", InCc: "cc_text", InBcc: "bcc_text"}

var flagNames = map[string]Flags{"$seen": Seen, "$answered": Answered, "$flagged": Flagged, "$draft": Draft}

// hasKeyword gives SQL that tells whether a row of messages or mailbox_messages has a
// keyword, and its argument.
func hasKeyword(table, keyword string) (string, any) {
	keyword = strings.ToLower(keyword)
	if flag, ok := flagNames[keyword]; ok {
		return "(" + table + ".flags & ? <> 0)", flag
	}
	return "(CONCAT(' ', " + table + ".keywords, ' ') LIKE ?)", "% " + escapeLike(keyword) + " %"
}

var escapeLike = strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`).Replace

// SearchWords gives the words that Query looks for. What is in quotes is one word.
func SearchWords(text string) []string {
	var list []string
	for i, part := range strings.Split(text, `"`) {
		words := strings.Fields(part)
		if i%2 == 1 {
			words = []string{strings.TrimSpace(part)}
		}
		for _, word := range words {
			if word != "" {
				list = append(list, word)
			}
		}
	}
	return list
}

func (q *query) order(sort []SortKey) (string, error) {
	if len(sort) == 0 {
		sort = []SortKey{{By: "receivedAt", Descending: true}}
	}
	var keys []string
	descending := false
	for _, key := range sort {
		var expression string
		switch key.By {
		case "receivedAt":
			expression = "t.received_at"
		case "size":
			q.messages = true
			expression = "m.size"
		case "sentAt":
			q.messages = true
			expression = "m.sent_at"
		case "from":
			q.messages = true
			expression = "m.from_text"
		case "to":
			q.messages = true
			expression = "m.to_text"
		case "subject":
			q.messages = true
			expression = "m.base_subject"
		case "hasKeyword":
			has, arg := hasKeyword("t", key.Keyword)
			q.arg(arg)
			expression = has
		default:
			return "", fmt.Errorf("sort by %q: %w", key.By, ErrInvalid)
		}
		if descending = key.Descending; descending {
			expression += " DESC"
		}
		keys = append(keys, expression)
	}
	// In the direction of the last key, so the index is read in one direction.
	if descending {
		return strings.Join(keys, ", ") + ", " + q.id + " DESC", nil
	}
	return strings.Join(keys, ", ") + ", " + q.id, nil
}
