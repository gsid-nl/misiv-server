// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

package jmap

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"html"
	"math"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/gsid-nl/misiv-server/internal/store"
)

// sortOptions are what emails can be sorted by.
var sortOptions = []string{"receivedAt", "sentAt", "size", "from", "to", "subject", "hasKeyword"}

const (
	// maxQueryLimit is the most IDs in one answer. A client gets the rest with position.
	maxQueryLimit = 10_000
	// The size of a filter.
	maxFilterDepth, maxFilterConditions = 10, 100
)

// emailCondition is a FilterCondition of Email/query.
type emailCondition struct {
	InMailbox               *string  `json:"inMailbox"`
	InMailboxOtherThan      []string `json:"inMailboxOtherThan"`
	Before                  *string  `json:"before"`
	After                   *string  `json:"after"`
	MinSize                 int64    `json:"minSize"`
	MaxSize                 int64    `json:"maxSize"`
	AllInThreadHaveKeyword  string   `json:"allInThreadHaveKeyword"`
	SomeInThreadHaveKeyword string   `json:"someInThreadHaveKeyword"`
	NoneInThreadHaveKeyword string   `json:"noneInThreadHaveKeyword"`
	HasKeyword              string   `json:"hasKeyword"`
	NotKeyword              string   `json:"notKeyword"`
	HasAttachment           *bool    `json:"hasAttachment"`
	Text                    string   `json:"text"`
	From                    string   `json:"from"`
	To                      string   `json:"to"`
	Cc                      string   `json:"cc"`
	Bcc                     string   `json:"bcc"`
	Subject                 string   `json:"subject"`
	Body                    string   `json:"body"`
	Header                  []string `json:"header"`
}

// parseFilter reads a filter. left is how many conditions it can still have.
func parseFilter(raw json.RawMessage, depth int, left *int) (store.Filter, error) {
	if isNull(raw) {
		return store.Condition{}, nil
	}
	if *left--; *left < 0 || depth > maxFilterDepth {
		return nil, &methodError{"unsupportedFilter", "The filter is too large."}
	}
	var operator struct {
		Operator   *string           `json:"operator"`
		Conditions []json.RawMessage `json:"conditions"`
	}
	if err := json.Unmarshal(raw, &operator); err != nil {
		return nil, invalidArguments("the filter is not valid")
	}
	if operator.Operator != nil {
		if !slices.Contains([]string{"AND", "OR", "NOT"}, *operator.Operator) {
			return nil, invalidArguments("the operator %q is not known", *operator.Operator)
		}
		o := store.Operator{Name: *operator.Operator}
		for _, condition := range operator.Conditions {
			f, err := parseFilter(condition, depth+1, left)
			if err != nil {
				return nil, err
			}
			o.Filters = append(o.Filters, f)
		}
		return o, nil
	}
	var e emailCondition
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if err := d.Decode(&e); err != nil {
		var wrongType *json.UnmarshalTypeError
		if errors.As(err, &wrongType) {
			return nil, invalidArguments("the filter: %s", strings.TrimPrefix(err.Error(), "json: "))
		}
		return nil, &methodError{"unsupportedFilter", strings.TrimPrefix(err.Error(), "json: ")}
	}
	c := store.Condition{
		MinSize: e.MinSize, SmallerThan: e.MaxSize, HasAttachment: e.HasAttachment, HasKeyword: e.HasKeyword, NotKeyword: e.NotKeyword,
		AllInThreadHave: e.AllInThreadHaveKeyword, SomeInThreadHave: e.SomeInThreadHaveKeyword, NoneInThreadHave: e.NoneInThreadHaveKeyword,
		Text: e.Text, From: e.From, To: e.To, Cc: e.Cc, Bcc: e.Bcc, Subject: e.Subject, Body: e.Body, NotMailboxes: numbers(mailboxPrefix, e.InMailboxOtherThan),
	}
	if e.Header != nil {
		if len(e.Header) == 0 || len(e.Header) > 2 || e.Header[0] == "" {
			return nil, invalidArguments("the filter: header is the name of a field, and the text to look for in it or nothing")
		}
		if c.Header = e.Header[0]; len(e.Header) == 2 {
			c.HeaderText = e.Header[1]
		}
	}
	if e.InMailbox != nil {
		id, ok := parseID(mailboxPrefix, *e.InMailbox)
		if !ok {
			id = math.MaxUint64 // no message is in it
		}
		c.Mailbox = id
	}
	var err error
	if e.Before != nil {
		if c.Before, err = parseTime(*e.Before); err != nil {
			return nil, err
		}
	}
	if e.After != nil {
		if c.After, err = parseTime(*e.After); err != nil {
			return nil, err
		}
	}
	return c, nil
}

// emailSearch reads what Email/query and Email/queryChanges both have.
func emailSearch(rawFilter json.RawMessage, sort []comparator, collapseThreads bool) (store.Query, error) {
	left := maxFilterConditions
	filter, err := parseFilter(rawFilter, 0, &left)
	if err != nil {
		return store.Query{}, err
	}
	q := store.Query{Filter: filter, CollapseThreads: collapseThreads}
	for _, s := range sort {
		if err := s.check(); err != nil {
			return q, err
		}
		if !slices.Contains(sortOptions, s.Property) || s.Property == "hasKeyword" && s.Keyword == "" {
			return q, &methodError{"unsupportedSort", "emails are sorted by " + strings.Join(sortOptions, ", ")}
		}
		q.Sort = append(q.Sort, store.SortKey{By: s.Property, Keyword: s.Keyword, Descending: s.descending()})
	}
	return q, nil
}

func emailQuery(ctx context.Context, c *call) (any, error) {
	var args struct {
		queryArgs
		CollapseThreads bool `json:"collapseThreads"`
	}
	if err := c.decode(&args); err != nil {
		return nil, err
	}
	q, err := emailSearch(args.Filter, args.Sort, args.CollapseThreads)
	if err != nil {
		return nil, err
	}
	q.Position, q.AnchorOffset, q.Limit, q.CountTotal = args.Position, args.AnchorOffset, maxQueryLimit, args.CalculateTotal
	if args.Limit != nil {
		if *args.Limit < 0 {
			return nil, invalidArguments("the limit is below 0")
		}
		q.Limit = min(q.Limit, *args.Limit)
	}
	if args.Anchor != nil {
		id, ok := parseID(emailPrefix, *args.Anchor)
		if !ok || id == 0 {
			return nil, &methodError{Type: "anchorNotFound"}
		}
		q.Anchor = id
	}
	var found store.Result
	state, steady, err := c.h.Store.Steady(ctx, c.user.Account, func(store.State) (err error) {
		found, err = c.h.Store.Query(ctx, c.user.Account, q)
		return err
	})
	switch {
	case errors.Is(err, store.ErrAnchorNotFound) || isNotFound(err) && args.Anchor != nil:
		return nil, &methodError{Type: "anchorNotFound"}
	case isNotFound(err):
		found = store.Result{} // the mailbox is not there, so nothing is in it
	case err != nil:
		return nil, err
	}
	result := queryResult{AccountID: c.accountID(), Position: found.Position, IDs: formatIDs(emailPrefix, found.IDs)}
	result.setState(state, steady)
	if args.CalculateTotal {
		result.Total = &found.Total
	}
	if args.Limit == nil || *args.Limit > q.Limit {
		result.Limit = &q.Limit
	}
	return result, nil
}

func emailQueryChanges(ctx context.Context, c *call) (any, error) {
	var args struct {
		queryChangesArgs
		CollapseThreads bool `json:"collapseThreads"`
	}
	if err := c.decode(&args); err != nil {
		return nil, err
	}
	since, limit, err := args.since()
	if err != nil {
		return nil, err
	}
	q, err := emailSearch(args.Filter, args.Sort, args.CollapseThreads)
	if err != nil {
		return nil, err
	}
	q.CountTotal = args.CalculateTotal
	var upTo uint64
	if args.UpToID != nil {
		upTo, _ = parseID(emailPrefix, *args.UpToID)
	}
	found, err := c.h.Store.QueryChanges(ctx, c.user.Account, q, since, upTo, limit)
	if err != nil {
		return nil, args.failed(err)
	}
	return args.result(c, emailPrefix, found), nil
}

// snippetGet shows where the words of a search are in the subject of emails, and in their text.
func snippetGet(ctx context.Context, c *call) (any, error) {
	var args struct {
		accountArgs
		Filter   json.RawMessage `json:"filter"`
		EmailIDs []string        `json:"emailIds"`
	}
	if err := c.decode(&args); err != nil {
		return nil, err
	}
	left := maxFilterConditions
	filter, err := parseFilter(args.Filter, 0, &left)
	if err != nil {
		return nil, err
	}
	ids, err := uniqueIDs(args.EmailIDs)
	if err != nil {
		return nil, err
	}
	emails, err := c.h.Store.Emails(ctx, c.user.Account, numbers(emailPrefix, ids), true)
	if err != nil {
		return nil, err
	}
	inSubject, inBody := searchedWords(filter)
	list, notFound := []object{}, []string{}
	for _, id := range ids {
		number, _ := parseID(emailPrefix, id)
		e, ok := emails[number]
		if !ok {
			notFound = append(notFound, id)
			continue
		}
		var subject any
		if s := e.Content.Subject; s != nil {
			subject = highlight(*s, inSubject)
		}
		var preview any
		if len(inBody) > 0 {
			if err := c.h.Store.BodyText(ctx, e, func(text string) bool {
				preview = excerpt(text, inBody)
				return preview == nil
			}); err != nil {
				return nil, err
			}
		}
		list = append(list, object{"emailId": id, "subject": subject, "preview": preview})
	}
	return object{"accountId": c.accountID(), "list": list, "notFound": orNull(notFound)}, nil
}

// searchedWords gives the words a filter looks for in the subject and in the text.
func searchedWords(f store.Filter) (subject, body []string) {
	fold := func(text string) []string {
		words := store.SearchWords(text)
		for i, word := range words {
			words[i] = store.Fold(strings.Join(strings.Fields(word), " "))
		}
		return words
	}
	switch f := f.(type) {
	case store.Condition:
		return fold(f.Text + " " + f.Subject), fold(f.Text + " " + f.Body)
	case store.Operator:
		if f.Name != "NOT" {
			for _, child := range f.Filters {
				s, b := searchedWords(child)
				subject, body = append(subject, s...), append(body, b...)
			}
		}
	}
	return subject, body
}

// folded is a text without capitals and accents, which knows where everything was.
type folded struct {
	text string
	// starts has for each byte of it where its character is in the text.
	starts []int
}

func fold(text string) folded {
	var b strings.Builder
	f := folded{starts: make([]int, 0, len(text)+1)}
	for i, r := range text {
		s := store.Fold(string(r))
		b.WriteString(s)
		for range len(s) {
			f.starts = append(f.starts, i)
		}
	}
	f.text, f.starts = b.String(), append(f.starts, len(text))
	return f
}

// highlight gives a text as HTML with <mark> around the words, or nil when none is in it.
func highlight(text string, words []string) any {
	f := fold(text)
	marked := make([]bool, len(text)+1)
	found := false
	for _, word := range words {
		for from := 0; word != ""; {
			at := strings.Index(f.text[from:], word)
			if at < 0 {
				break
			}
			at += from
			from = at + len(word)
			for i := f.starts[at]; i < f.starts[from]; i++ {
				marked[i] = true
			}
			found = true
		}
	}
	if !found {
		return nil
	}
	var out strings.Builder
	start := 0
	for i := 1; i <= len(text); i++ {
		if i < len(text) && marked[i] == marked[start] {
			continue
		}
		piece := html.EscapeString(text[start:i])
		if marked[start] {
			piece = "<mark>" + piece + "</mark>"
		}
		out.WriteString(piece)
		start = i
	}
	return out.String()
}

const (
	// maxExcerpt is how many bytes of HTML a part of a text can be (RFC 8621, 5).
	maxExcerpt = 255
	// beforeMatch is about how many bytes of the text come before the first word that is found.
	beforeMatch = 60
)

// excerpt gives the part of a text around the first of the words as HTML, or nil when none of them
// is in it.
func excerpt(text string, words []string) any {
	text = strings.Join(strings.Fields(strings.ToValidUTF8(text, "\uFFFD")), " ")
	// Most texts do not have them, and this is less work.
	whole := store.Fold(text)
	if !slices.ContainsFunc(words, func(word string) bool { return strings.Contains(whole, word) }) {
		return nil
	}
	f := fold(text)
	first := len(f.text)
	for _, word := range words {
		if at := strings.Index(f.text, word); at >= 0 {
			first = min(first, at)
		}
	}
	if from := f.starts[first] - beforeMatch; from > 0 {
		// From the start of a word, when there is one.
		if space := strings.IndexByte(text[from:f.starts[first]], ' '); space >= 0 {
			from += space + 1
		}
		for from < len(text) && !utf8.RuneStart(text[from]) {
			from++
		}
		text = text[from:]
	}
	// As much as fits, with the marks and what HTML writes in another way.
	for length := min(len(text), maxExcerpt); length > 0; {
		for length < len(text) && !utf8.RuneStart(text[length]) {
			length--
		}
		marked, ok := highlight(text[:length], words).(string)
		if !ok {
			return nil // the word itself is too long
		}
		over := len(marked) - maxExcerpt
		if over <= 0 {
			return marked
		}
		length -= max(over/8, 1)
	}
	return nil
}
