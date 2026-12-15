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
	"unicode"

	"golang.org/x/text/unicode/norm"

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
		Text: e.Text, From: e.From, To: e.To, Cc: e.Cc, Bcc: e.Bcc, Subject: e.Subject, NotMailboxes: numbers(mailboxPrefix, e.InMailboxOtherThan),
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

func emailQuery(ctx context.Context, c *call) (any, error) {
	var args struct {
		queryArgs
		CollapseThreads bool `json:"collapseThreads"`
	}
	if err := c.decode(&args); err != nil {
		return nil, err
	}
	left := maxFilterConditions
	filter, err := parseFilter(args.Filter, 0, &left)
	if err != nil {
		return nil, err
	}
	q := store.Query{
		Filter: filter, CollapseThreads: args.CollapseThreads, Position: args.Position, AnchorOffset: args.AnchorOffset,
		Limit: maxQueryLimit, CountTotal: args.CalculateTotal,
	}
	for _, s := range args.Sort {
		if err := s.check(); err != nil {
			return nil, err
		}
		if !slices.Contains(sortOptions, s.Property) || s.Property == "hasKeyword" && s.Keyword == "" {
			return nil, &methodError{"unsupportedSort", "emails are sorted by " + strings.Join(sortOptions, ", ")}
		}
		q.Sort = append(q.Sort, store.SortKey{By: s.Property, Keyword: s.Keyword, Descending: s.descending()})
	}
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
	state, err := c.h.Store.State(ctx, c.user.Account)
	if err != nil {
		return nil, err
	}
	found, err := c.h.Store.Query(ctx, c.user.Account, q)
	switch {
	case errors.Is(err, store.ErrAnchorNotFound) || isNotFound(err) && args.Anchor != nil:
		return nil, &methodError{Type: "anchorNotFound"}
	case isNotFound(err):
		found = store.Result{} // the mailbox is not there, so nothing is in it
	case err != nil:
		return nil, err
	}
	result := queryResult{AccountID: c.accountID(), QueryState: state.String(), Position: found.Position, IDs: formatIDs(emailPrefix, found.IDs)}
	if args.CalculateTotal {
		result.Total = &found.Total
	}
	if args.Limit == nil || *args.Limit > q.Limit {
		result.Limit = &q.Limit
	}
	return result, nil
}

// snippetGet shows where the words of a search are in the subject of emails.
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
	words := subjectWords(filter)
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
			subject = highlight(*s, words)
		}
		list = append(list, object{"emailId": id, "subject": subject, "preview": nil})
	}
	return object{"accountId": c.accountID(), "list": list, "notFound": orNull(notFound)}, nil
}

// subjectWords gives the words a filter looks for in the subject.
func subjectWords(f store.Filter) []string {
	var words []string
	switch f := f.(type) {
	case store.Condition:
		for _, pattern := range store.SearchWords(f.Text + " " + f.Subject) {
			words = append(words, fold(pattern))
		}
	case store.Operator:
		if f.Name != "NOT" {
			for _, child := range f.Filters {
				words = append(words, subjectWords(child)...)
			}
		}
	}
	return words
}

// fold makes texts the same that the database takes for the same: without capitals and
// accents.
func fold(s string) string {
	return strings.Map(func(r rune) rune {
		if unicode.Is(unicode.Mn, r) {
			return -1
		}
		return unicode.ToLower(r)
	}, norm.NFD.String(s))
}

// highlight gives a text as HTML with <mark> around the words, or nil when none is in it.
func highlight(text string, words []string) any {
	// starts has for each byte of the folded text where its character is in text.
	var folded strings.Builder
	var starts []int
	for i, r := range text {
		f := fold(string(r))
		folded.WriteString(f)
		for range len(f) {
			starts = append(starts, i)
		}
	}
	starts = append(starts, len(text))
	marked := make([]bool, len(text)+1)
	found := false
	for _, word := range words {
		for from := 0; word != ""; {
			at := strings.Index(folded.String()[from:], word)
			if at < 0 {
				break
			}
			at += from
			from = at + len(word)
			for i := starts[at]; i < starts[from]; i++ {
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
