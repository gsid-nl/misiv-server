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
		return showMailbox(m, properties), nil
	})
}

func showMailbox(m store.Mailbox, properties []string) object {
	o := make(object, len(properties))
	for _, p := range properties {
		switch p {
		case "id":
			o[p] = formatID(mailboxPrefix, m.ID)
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
			o[p] = m.TotalThreads
		case "unreadThreads":
			o[p] = m.UnseenThreads
		case "isSubscribed":
			o[p] = m.IsSubscribed
		case "myRights":
			o[p] = object{
				"mayReadItems": true, "mayAddItems": true, "mayRemoveItems": true, "maySetSeen": true, "maySetKeywords": true,
				"mayCreateChild": true, "mayRename": true, "mayDelete": m.Role != store.RoleInbox, "maySubmit": true,
			}
		}
	}
	return o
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

// treeArgs are for a list of mailboxes that looks at what they are in.
type treeArgs struct {
	SortAsTree   bool `json:"sortAsTree"`
	FilterAsTree bool `json:"filterAsTree"`
}

// find gives the function that takes the result of a query out of all mailboxes.
func (args treeArgs) find(rawFilter json.RawMessage, sort []comparator) (func(list []store.Mailbox) []uint64, error) {
	var filter mailboxFilter
	if !isNull(rawFilter) {
		d := json.NewDecoder(bytes.NewReader(rawFilter))
		d.DisallowUnknownFields()
		if err := d.Decode(&filter); err != nil {
			return nil, &methodError{"unsupportedFilter", strings.TrimPrefix(err.Error(), "json: ")}
		}
		if err := filter.check(); err != nil {
			return nil, err
		}
	}
	for _, s := range sort {
		if err := s.check(); err != nil {
			return nil, err
		}
		if !slices.Contains([]string{"sortOrder", "name", "parentId"}, s.Property) {
			return nil, &methodError{"unsupportedSort", "mailboxes are sorted by sortOrder, name and parentId"}
		}
	}
	return func(list []store.Mailbox) (ids []uint64) {
		slices.SortStableFunc(list, func(a, b store.Mailbox) int {
			for _, s := range sort {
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
		for _, m := range list {
			show := matches[m.ID]
			// With FilterAsTree everything above it has to match too.
			for parent := m.Parent; args.FilterAsTree && parent != 0; parent = parents[parent] {
				show = show && matches[parent]
			}
			if show {
				ids = append(ids, m.ID)
			}
		}
		return ids
	}, nil
}

func mailboxQuery(ctx context.Context, c *call) (any, error) {
	var args struct {
		queryArgs
		treeArgs
	}
	if err := c.decode(&args); err != nil {
		return nil, err
	}
	find, err := args.find(args.Filter, args.Sort)
	if err != nil {
		return nil, err
	}
	var list []store.Mailbox
	state, steady, err := c.h.Store.Steady(ctx, c.user.Account, func(store.State) (err error) {
		list, err = c.h.Store.Mailboxes(ctx, c.user.Account)
		return err
	})
	if err != nil {
		return nil, err
	}
	return args.window(c, state, steady, formatIDs(mailboxPrefix, find(list)))
}

func mailboxQueryChanges(ctx context.Context, c *call) (any, error) {
	var args struct {
		queryChangesArgs
		treeArgs
	}
	if err := c.decode(&args); err != nil {
		return nil, err
	}
	since, limit, err := args.since()
	if err != nil {
		return nil, err
	}
	find, err := args.find(args.Filter, args.Sort)
	if err != nil {
		return nil, err
	}
	var list []store.Mailbox
	var changes store.Changes
	state, steady, err := c.h.Store.Steady(ctx, c.user.Account, func(now store.State) (err error) {
		if since.Until != 0 {
			return store.ErrInvalid
		}
		if changes, err = c.h.Store.Changes(ctx, c.user.Account, store.KindMailbox, since, store.MaxQueryChanges); err != nil {
			return err
		}
		list, err = c.h.Store.Mailboxes(ctx, c.user.Account)
		return err
	})
	switch {
	case err != nil:
		return nil, args.failed(err)
	case !steady:
		return nil, args.failed(store.ErrBusy)
	case changes.More:
		return nil, args.failed(store.ErrManyChanges)
	}
	if changes.CountsOnly {
		changes.Updated = nil // these are not in filters, and nothing is sorted by them
	}
	result := store.QueryChanges{Removed: slices.Concat(changes.Updated, changes.Destroyed), State: state}
	changed, known := map[uint64]bool{}, map[uint64]bool{}
	for _, id := range slices.Concat(changes.Created, changes.Updated) {
		changed[id] = true
	}
	for _, id := range slices.Concat(changes.Created, result.Removed) {
		known[id] = true
	}
	if args.SortAsTree || args.FilterAsTree {
		// What is in a mailbox goes where that one goes.
		parents := map[uint64]uint64{}
		for _, m := range list {
			parents[m.ID] = m.Parent
		}
		for _, m := range list {
			for parent := m.Parent; parent != 0 && !known[m.ID]; parent = parents[parent] {
				if changed[parent] {
					known[m.ID] = true
					result.Removed = append(result.Removed, m.ID)
				}
			}
		}
		for _, id := range result.Removed {
			changed[id] = true
		}
	}
	ids := find(list)
	result.Total = len(ids)
	for i, id := range ids {
		if changed[id] {
			result.Added = append(result.Added, store.Placed{ID: id, Index: i})
		}
	}
	if len(result.Removed)+len(result.Added) > limit {
		return nil, args.failed(store.ErrManyChanges)
	}
	return args.result(c, mailboxPrefix, result), nil
}

// window gives the part of a whole result that was asked for.
func (args queryArgs) window(c *call, state store.State, steady bool, ids []string) (any, error) {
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
	result := queryResult{AccountID: c.accountID(), Position: start, IDs: []string{}}
	result.setState(state, steady)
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
