// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

package jmap

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"

	"github.com/gsid-nl/misiv-server/internal/store"
)

var mailboxProperties = []string{
	"id", "name", "parentId", "role", "sortOrder", "totalEmails", "unreadEmails", "totalThreads", "unreadThreads", "myRights", "isSubscribed",
}

// mailboxCounts are the properties that change with the messages.
var mailboxCounts = []string{"totalEmails", "unreadEmails", "totalThreads", "unreadThreads"}

func nullable(s string) any {
	if s == "" {
		return nil
	}
	return s
}

func mailboxGet(ctx context.Context, c *call) (any, error) {
	var args getArgs
	if err := c.decode(&args); err != nil {
		return nil, err
	}
	properties, err := checkProperties(args.Properties, mailboxProperties)
	if err != nil {
		return nil, err
	}
	state, err := c.h.Store.State(ctx, c.user.Account)
	if err != nil {
		return nil, err
	}
	list, err := c.h.Store.Mailboxes(ctx, c.user.Account)
	if err != nil {
		return nil, err
	}
	var threads map[uint64]store.ThreadCounts
	if slices.Contains(properties, "totalThreads") || slices.Contains(properties, "unreadThreads") {
		if threads, err = c.h.Store.ThreadCounts(ctx, c.user.Account); err != nil {
			return nil, err
		}
	}
	byID := map[string]store.Mailbox{}
	var ids []string
	for _, m := range list {
		id := formatID(mailboxPrefix, m.ID)
		byID[id] = m
		ids = append(ids, id)
	}
	if args.IDs != nil {
		if ids, err = uniqueIDs(*args.IDs); err != nil {
			return nil, err
		}
	}
	return c.get(state, ids, func(id string) (object, error) {
		m, ok := byID[id]
		if !ok {
			return nil, nil
		}
		o := make(object, len(properties))
		for _, p := range properties {
			switch p {
			case "id":
				o[p] = id
			case "name":
				o[p] = m.Name
			case "parentId":
				o[p] = nil
				if m.Parent != 0 {
					o[p] = formatID(mailboxPrefix, m.Parent)
				}
			case "role":
				o[p] = nullable(m.Role)
			case "sortOrder":
				o[p] = m.SortOrder
			case "totalEmails":
				o[p] = m.Total
			case "unreadEmails":
				o[p] = m.Unseen
			case "totalThreads":
				o[p] = threads[m.ID].Total
			case "unreadThreads":
				o[p] = threads[m.ID].Unseen
			case "isSubscribed":
				o[p] = m.IsSubscribed
			case "myRights":
				o[p] = object{
					"mayReadItems": true, "mayAddItems": true, "mayRemoveItems": true, "maySetSeen": true, "maySetKeywords": true,
					"mayCreateChild": true, "mayRename": true, "mayDelete": m.Role != store.RoleInbox, "maySubmit": true,
				}
			}
		}
		return o, nil
	})
}

func mailboxChanges(ctx context.Context, c *call) (any, error) {
	changes, countsOnly, err := c.changes(ctx, store.KindMailbox, mailboxPrefix)
	if err != nil {
		return nil, err
	}
	result := struct {
		changesResult
		UpdatedProperties []string `json:"updatedProperties"`
	}{changesResult: changes}
	if countsOnly {
		result.UpdatedProperties = mailboxCounts
	}
	return result, nil
}

// mailboxFilter is a condition, or with an operator a list of filters.
type mailboxFilter struct {
	Operator   string          `json:"operator"`
	Conditions []mailboxFilter `json:"conditions"`

	ParentID     json.RawMessage `json:"parentId"` // null is the top level
	Name         *string         `json:"name"`
	Role         json.RawMessage `json:"role"` // null is none
	HasAnyRole   *bool           `json:"hasAnyRole"`
	IsSubscribed *bool           `json:"isSubscribed"`
}

func (f mailboxFilter) matches(m store.Mailbox) bool {
	matching := 0
	for _, condition := range f.Conditions {
		if condition.matches(m) {
			matching++
		}
	}
	switch f.Operator {
	case "AND":
		return matching == len(f.Conditions)
	case "OR":
		return matching > 0
	case "NOT":
		return matching == 0
	}
	is := func(want json.RawMessage, got string) bool {
		var s string
		return want == nil || json.Unmarshal(want, &s) == nil && s == got
	}
	parent := ""
	if m.Parent != 0 {
		parent = formatID(mailboxPrefix, m.Parent)
	}
	return is(f.ParentID, parent) && is(f.Role, m.Role) &&
		(f.Name == nil || strings.Contains(strings.ToLower(m.Name), strings.ToLower(*f.Name))) &&
		(f.HasAnyRole == nil || *f.HasAnyRole == (m.Role != "")) &&
		(f.IsSubscribed == nil || *f.IsSubscribed == m.IsSubscribed)
}

func (f mailboxFilter) check() error {
	if !slices.Contains([]string{"", "AND", "OR", "NOT"}, f.Operator) {
		return invalidArguments("the operator %q is not known", f.Operator)
	}
	for _, condition := range f.Conditions {
		if err := condition.check(); err != nil {
			return err
		}
	}
	return nil
}

func mailboxQuery(ctx context.Context, c *call) (any, error) {
	var args struct {
		queryArgs
		SortAsTree   bool `json:"sortAsTree"`
		FilterAsTree bool `json:"filterAsTree"`
	}
	if err := c.decode(&args); err != nil {
		return nil, err
	}
	var filter mailboxFilter
	if !isNull(args.Filter) {
		d := json.NewDecoder(bytes.NewReader(args.Filter))
		d.DisallowUnknownFields()
		if err := d.Decode(&filter); err != nil {
			return nil, &methodError{"unsupportedFilter", strings.TrimPrefix(err.Error(), "json: ")}
		}
		if err := filter.check(); err != nil {
			return nil, err
		}
	}
	for _, s := range args.Sort {
		if err := s.check(); err != nil {
			return nil, err
		}
		if !slices.Contains([]string{"sortOrder", "name", "parentId"}, s.Property) {
			return nil, &methodError{"unsupportedSort", "mailboxes are sorted by sortOrder, name and parentId"}
		}
	}
	state, err := c.h.Store.State(ctx, c.user.Account)
	if err != nil {
		return nil, err
	}
	list, err := c.h.Store.Mailboxes(ctx, c.user.Account)
	if err != nil {
		return nil, err
	}
	slices.SortStableFunc(list, func(a, b store.Mailbox) int {
		for _, s := range args.Sort {
			order := 0
			switch s.Property {
			case "sortOrder":
				order = cmp.Compare(a.SortOrder, b.SortOrder)
			case "name":
				order = cmp.Compare(strings.ToLower(a.Name), strings.ToLower(b.Name))
			case "parentId":
				order = cmp.Compare(a.Parent, b.Parent)
			}
			if s.descending() {
				order = -order
			}
			if order != 0 {
				return order
			}
		}
		return cmp.Compare(a.ID, b.ID)
	})
	children := map[uint64][]store.Mailbox{}
	matches := map[uint64]bool{}
	parents := map[uint64]uint64{}
	for _, m := range list {
		children[m.Parent] = append(children[m.Parent], m)
		matches[m.ID] = filter.matches(m)
		parents[m.ID] = m.Parent
	}
	if args.SortAsTree {
		list = list[:0:0]
		var walk func(parent uint64)
		walk = func(parent uint64) {
			for _, m := range children[parent] {
				list = append(list, m)
				walk(m.ID)
			}
		}
		walk(0)
	}
	ids := []string{}
	for _, m := range list {
		show := matches[m.ID]
		// With FilterAsTree everything above it has to match too.
		for parent := m.Parent; args.FilterAsTree && parent != 0; parent = parents[parent] {
			show = show && matches[parent]
		}
		if show {
			ids = append(ids, formatID(mailboxPrefix, m.ID))
		}
	}
	return args.window(c, state, ids)
}

// window gives the part of a whole result that was asked for.
func (args queryArgs) window(c *call, state store.State, ids []string) (any, error) {
	start, total := args.Position, len(ids)
	if args.Anchor != nil {
		at := slices.Index(ids, *args.Anchor)
		if at < 0 {
			return nil, &methodError{Type: "anchorNotFound"}
		}
		start = max(0, at+args.AnchorOffset)
	} else if start < 0 {
		start = max(0, total+start)
	}
	end := total
	if args.Limit != nil {
		if *args.Limit < 0 {
			return nil, invalidArguments("the limit is below 0")
		}
		end = min(total, start+*args.Limit)
	}
	result := queryResult{AccountID: c.accountID(), QueryState: state.String(), Position: start, IDs: []string{}}
	if start < end {
		result.IDs = ids[start:end]
	}
	if args.CalculateTotal {
		result.Total = &total
	}
	return result, nil
}

func threadGet(ctx context.Context, c *call) (any, error) {
	var args getArgs
	if err := c.decode(&args); err != nil {
		return nil, err
	}
	properties, err := checkProperties(args.Properties, []string{"id", "emailIds"})
	if err != nil {
		return nil, err
	}
	if args.IDs == nil {
		return nil, &methodError{"requestTooLarge", "Give the IDs of the threads."}
	}
	ids, err := uniqueIDs(*args.IDs)
	if err != nil {
		return nil, err
	}
	state, err := c.h.Store.State(ctx, c.user.Account)
	if err != nil {
		return nil, err
	}
	threads, err := c.h.Store.Threads(ctx, c.user.Account, numbers(threadPrefix, ids))
	if err != nil {
		return nil, err
	}
	return c.get(state, ids, func(id string) (object, error) {
		number, _ := parseID(threadPrefix, id)
		emails, ok := threads[number]
		if !ok {
			return nil, nil
		}
		o := object{"id": id}
		if slices.Contains(properties, "emailIds") {
			o["emailIds"] = formatIDs(emailPrefix, emails)
		}
		return o, nil
	})
}

// numbers gives the IDs of the database for the ones that can be one.
func numbers(prefix byte, ids []string) []uint64 {
	var list []uint64
	for _, id := range ids {
		if n, ok := parseID(prefix, id); ok {
			list = append(list, n)
		}
	}
	return list
}

func threadChanges(ctx context.Context, c *call) (any, error) {
	result, _, err := c.changes(ctx, store.KindThread, threadPrefix)
	return result, err
}

func emailChanges(ctx context.Context, c *call) (any, error) {
	result, _, err := c.changes(ctx, store.KindMessage, emailPrefix)
	return result, err
}

// isNotFound tells whether an object is not there, or not any more.
func isNotFound(err error) bool { return errors.Is(err, store.ErrNotFound) }
