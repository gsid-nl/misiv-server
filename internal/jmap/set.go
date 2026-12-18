// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

package jmap

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/gsid-nl/misiv-server/internal/blob"
	"github.com/gsid-nl/misiv-server/internal/message"
	"github.com/gsid-nl/misiv-server/internal/store"
)

// setError tells why one object was not made, changed or destroyed.
type setError struct {
	Type        string   `json:"type"`
	Description string   `json:"description,omitempty"`
	Properties  []string `json:"properties,omitempty"`
	// NotFound are the blobs that are not there.
	NotFound []string `json:"notFound,omitempty"`
	// MaxRecipients and InvalidRecipients are about a message that is sent.
	MaxRecipients     int      `json:"maxRecipients,omitempty"`
	InvalidRecipients []string `json:"invalidRecipients,omitempty"`
	// ExistingID is what is there already.
	ExistingID string `json:"existingId,omitempty"`
}

func invalidProperty(name, format string, args ...any) *setError {
	return &setError{Type: "invalidProperties", Description: fmt.Sprintf(format, args...), Properties: []string{name}}
}

// setArgs are the arguments of every /set.
type setArgs struct {
	accountArgs
	IfInState *string                               `json:"ifInState"`
	Create    map[string]map[string]json.RawMessage `json:"create"`
	Update    map[string]map[string]json.RawMessage `json:"update"`
	Destroy   []string                              `json:"destroy"`
}

// outcome is what became of every object in a /set. What is empty is null.
type outcome struct {
	Created      map[string]object    `json:"created"`
	Updated      map[string]object    `json:"updated"`
	Destroyed    []string             `json:"destroyed"`
	NotCreated   map[string]*setError `json:"notCreated"`
	NotUpdated   map[string]*setError `json:"notUpdated"`
	NotDestroyed map[string]*setError `json:"notDestroyed"`
}

// setResult is the answer to every /set of an account.
type setResult struct {
	AccountID string `json:"accountId"`
	OldState  string `json:"oldState"`
	NewState  string `json:"newState"`
	outcome

	old store.State
	own *store.Own
}

func put[T any](m *map[string]T, id string, v T) {
	if *m == nil {
		*m = map[string]T{}
	}
	(*m)[id] = v
}

// checkCount gives an error when one /set has too much to do.
func checkCount(count int) error {
	if count > maxObjectsInSet {
		return &methodError{"requestTooLarge", fmt.Sprintf("At most %d at a time.", maxObjectsInSet)}
	}
	return nil
}

// begin starts the answer to a call that changes something. The changes must be made with
// the context it gives.
func (c *call) begin(ctx context.Context, count int, ifInState *string) (context.Context, *setResult, error) {
	if err := checkCount(count); err != nil {
		return nil, nil, err
	}
	state, err := c.h.Store.State(ctx, c.user.Account)
	if err != nil {
		return nil, nil, err
	}
	if ifInState != nil && *ifInState != state.String() {
		return nil, nil, &methodError{Type: "stateMismatch"}
	}
	r := &setResult{AccountID: c.accountID(), OldState: state.String(), old: state, own: &store.Own{}}
	return r.own.Context(ctx), r, nil
}

// end puts the new state in the answer. When somebody else changed something meanwhile it is
// a state from before that, so the client gets to know.
func (r *setResult) end() *setResult {
	r.NewState = r.own.After(r.old).String()
	return r
}

// real gives the ID of an object that can be named by the ID the client gave it: "#a".
func (q *request) real(id string) (string, bool) {
	if creation, ok := strings.CutPrefix(id, "#"); ok {
		id, ok = q.created[creation]
		return id, ok
	}
	return id, true
}

// resolveDestroy gives the IDs to destroy, each once, and puts those that were never made in
// the answer.
func (c *call) resolveDestroy(ids []string, r *outcome) (list []string) {
	for _, id := range ids {
		if found, ok := c.real(id); !ok {
			put(&r.NotDestroyed, id, &setError{Type: "notFound"})
		} else if !slices.Contains(list, found) {
			list = append(list, found)
		}
	}
	return list
}

// Roles that a client can give to a mailbox, besides that of the inbox (RFC 8621 and the
// registry of IANA). Those that show the messages of other mailboxes are not here.
var mailboxRoles = []string{
	store.RoleDrafts, store.RoleSent, store.RoleArchive, store.RoleJunk, store.RoleTrash, "important", "memos", "scheduled", "snoozed", "templates",
}

func (c *call) parseMailbox(properties map[string]json.RawMessage, current object) (store.MailboxUpdate, *setError) {
	var u store.MailboxUpdate
	for _, name := range slices.Sorted(maps.Keys(properties)) {
		value := properties[name]
		var err error
		switch name {
		case "name":
			err = json.Unmarshal(value, &u.Name)
			if u.Name == nil {
				err = errors.New("a mailbox must have a name")
			}
		case "parentId":
			var id *string
			parent := uint64(0)
			if err = json.Unmarshal(value, &id); err == nil && id != nil {
				found, ok := c.real(*id)
				if ok {
					parent, ok = parseID(mailboxPrefix, found)
				}
				if !ok {
					err = errors.New("there is no such mailbox")
				}
			}
			u.Parent = &parent
		case "role":
			var role *string
			if err = json.Unmarshal(value, &role); role == nil {
				role = new(string)
			}
			if *role != "" && !slices.Contains(mailboxRoles, *role) && (current == nil || current["role"] != *role) {
				err = errors.New("a mailbox cannot get this role")
			}
			u.Role = role
		case "sortOrder":
			err = json.Unmarshal(value, &u.SortOrder)
			if u.SortOrder == nil {
				u.SortOrder = new(uint32)
			}
		case "isSubscribed":
			err = json.Unmarshal(value, &u.IsSubscribed)
			if u.IsSubscribed == nil {
				err = errors.New("it must be true or false")
			}
		default:
			// What only the server sets can be there when it is the same.
			if was, ok := current[name]; !ok || string(encode(was)) != string(compact(value)) {
				err = errors.New("it cannot be set")
			}
		}
		if err != nil {
			return u, invalidProperty(name, "%s", strings.TrimPrefix(err.Error(), "json: "))
		}
	}
	return u, nil
}

// compact gives JSON in the form encode has.
func compact(b json.RawMessage) []byte {
	var v any
	if json.Unmarshal(b, &v) != nil {
		return b
	}
	return encode(v)
}

// mailboxError tells the client what the store said about a mailbox. id is 0 for a new one,
// and u has at least the name and the parent it should get.
func (c *call) mailboxError(ctx context.Context, err error, id uint64, u store.MailboxUpdate) (*setError, error) {
	switch {
	case errors.Is(err, store.ErrNotFound):
		return &setError{Type: "notFound"}, nil
	case errors.Is(err, store.ErrExists):
		var parent uint64
		if u.Parent != nil {
			parent = *u.Parent
		}
		failed := invalidProperty("name", "Another mailbox in the same place has this name.")
		switch other, err := c.h.Store.MailboxByName(ctx, c.user.Account, parent, *u.Name); {
		case err == nil && other != id:
			failed.Type, failed.ExistingID = "alreadyExists", formatID(mailboxPrefix, other)
		case err != nil && !errors.Is(err, store.ErrNotFound):
			return nil, err
		case u.Role != nil && *u.Role != "":
			failed = invalidProperty("role", "Another mailbox has this role.")
		}
		return failed, nil
	case errors.Is(err, store.ErrInvalid):
		if u.Parent != nil && strings.Contains(err.Error(), "parent") {
			return invalidProperty("parentId", "It is not there, or it is in this mailbox."), nil
		}
		return invalidProperty("name", "A name has 1 to 255 characters, no slash, and no space at the start or the end."), nil
	case errors.Is(err, store.ErrHasChildren):
		return &setError{Type: "mailboxHasChild"}, nil
	case errors.Is(err, store.ErrHasMessages):
		return &setError{Type: "mailboxHasEmail"}, nil
	}
	return nil, err
}

func mailboxSet(ctx context.Context, c *call) (any, error) {
	var args struct {
		setArgs
		OnDestroyRemoveEmails bool `json:"onDestroyRemoveEmails"`
	}
	if err := c.decode(&args); err != nil {
		return nil, err
	}
	ctx, result, err := c.begin(ctx, len(args.Create)+len(args.Update)+len(args.Destroy), args.IfInState)
	if err != nil {
		return nil, err
	}

	// A mailbox can be made in one of the same call, so those go first.
	waiting := slices.Sorted(maps.Keys(args.Create))
	for len(waiting) > 0 {
		later := waiting[:0:0]
		for _, id := range waiting {
			properties := args.Create[id]
			var parent string
			if json.Unmarshal(properties["parentId"], &parent) == nil {
				creation, isNew := strings.CutPrefix(parent, "#")
				if _, made := c.created[creation]; isNew && !made && slices.Contains(waiting, creation) && creation != id {
					later = append(later, id)
					continue
				}
			}
			if err := c.createMailbox(ctx, id, properties, result); err != nil {
				return nil, err
			}
		}
		if len(later) == len(waiting) {
			for _, id := range later {
				put(&result.NotCreated, id, invalidProperty("parentId", "The mailboxes are in each other."))
			}
			break
		}
		// One whose parent could not be made is tried too, and then has no parent.
		waiting = slices.DeleteFunc(later, func(id string) bool {
			var parent string
			json.Unmarshal(args.Create[id]["parentId"], &parent)
			if _, failed := result.NotCreated[strings.TrimPrefix(parent, "#")]; failed {
				put(&result.NotCreated, id, invalidProperty("parentId", "The mailbox it is in was not made."))
				return true
			}
			return false
		})
	}

	for _, id := range slices.Sorted(maps.Keys(args.Update)) {
		failed, err := c.updateMailbox(ctx, id, args.Update[id])
		if err != nil {
			return nil, err
		}
		if failed != nil {
			put(&result.NotUpdated, id, failed)
		} else {
			put(&result.Updated, id, nil)
		}
	}

	// The deepest first, so a mailbox can go together with the ones in it.
	destroy := c.resolveDestroy(args.Destroy, &result.outcome)
	list, err := c.h.Store.Mailboxes(ctx, c.user.Account)
	if err != nil {
		return nil, err
	}
	parents := map[uint64]uint64{}
	for _, m := range list {
		parents[m.ID] = m.Parent
	}
	depth := func(id string) (n int) {
		number, _ := parseID(mailboxPrefix, id)
		for number != 0 {
			n, number = n+1, parents[number]
		}
		return n
	}
	slices.SortStableFunc(destroy, func(a, b string) int { return depth(b) - depth(a) })
	for _, id := range destroy {
		number, _ := parseID(mailboxPrefix, id)
		err := c.h.Store.DestroyMailbox(ctx, c.user.Account, number, args.OnDestroyRemoveEmails)
		if errors.Is(err, store.ErrInvalid) {
			put(&result.NotDestroyed, id, &setError{Type: "forbidden", Description: "An account always has an inbox."})
			continue
		}
		if err != nil {
			failed, err := c.mailboxError(ctx, err, number, store.MailboxUpdate{})
			if err != nil {
				return nil, err
			}
			put(&result.NotDestroyed, id, failed)
			continue
		}
		result.Destroyed = append(result.Destroyed, id)
	}
	return result.end(), nil
}

func (c *call) createMailbox(ctx context.Context, id string, properties map[string]json.RawMessage, result *setResult) error {
	u, failed := c.parseMailbox(properties, nil)
	if failed == nil && u.Name == nil {
		failed = invalidProperty("name", "A mailbox must have a name.")
	}
	if failed != nil {
		put(&result.NotCreated, id, failed)
		return nil
	}
	m := store.NewMailbox{Name: *u.Name}
	if u.Parent != nil {
		m.Parent = *u.Parent
	}
	if u.Role != nil {
		m.Role = *u.Role
	}
	if u.SortOrder != nil {
		m.SortOrder = *u.SortOrder
	}
	m.NotSubscribed = u.IsSubscribed != nil && !*u.IsSubscribed
	number, err := c.h.Store.AddMailbox(ctx, c.user.Account, m)
	if err != nil {
		failed, err := c.mailboxError(ctx, err, 0, u)
		if err == nil {
			put(&result.NotCreated, id, failed)
		}
		return err
	}
	made := showMailbox(store.Mailbox{
		ID: number, Name: *u.Name, Parent: m.Parent, Role: m.Role, SortOrder: m.SortOrder, IsSubscribed: !m.NotSubscribed,
	}, mailboxProperties)
	c.created[id] = formatID(mailboxPrefix, number)
	for name := range properties {
		delete(made, name)
	}
	put(&result.Created, id, made)
	return nil
}

func (c *call) updateMailbox(ctx context.Context, id string, properties map[string]json.RawMessage) (*setError, error) {
	found, _ := c.real(id)
	number, ok := parseID(mailboxPrefix, found)
	if !ok {
		return &setError{Type: "notFound"}, nil
	}
	list, err := c.h.Store.Mailboxes(ctx, c.user.Account)
	if err != nil {
		return nil, err
	}
	at := slices.IndexFunc(list, func(m store.Mailbox) bool { return m.ID == number })
	if at < 0 {
		return &setError{Type: "notFound"}, nil
	}
	withoutThreads := slices.DeleteFunc(slices.Clone(mailboxProperties), func(p string) bool { return p == "totalThreads" || p == "unreadThreads" })
	u, failed := c.parseMailbox(properties, showMailbox(list[at], withoutThreads))
	if failed != nil {
		return failed, nil
	}
	if err := c.h.Store.UpdateMailbox(ctx, c.user.Account, number, u); err != nil {
		if u.Name == nil {
			u.Name = &list[at].Name
		}
		if u.Parent == nil {
			u.Parent = &list[at].Parent
		}
		return c.mailboxError(ctx, err, number, u)
	}
	return nil, nil
}

// truths reads an object such as {"f1": true}, in which nothing else is allowed.
func truths(raw json.RawMessage) ([]string, error) {
	var all map[string]bool
	if err := json.Unmarshal(raw, &all); err != nil || all == nil {
		return nil, errors.New("it must be an object with true for each key")
	}
	for key, value := range all {
		if !value {
			return nil, fmt.Errorf("%q must be true or not be there", key)
		}
	}
	return slices.Sorted(maps.Keys(all)), nil
}

// mailboxNumbers gives the IDs of mailboxes in the database.
func (c *call) mailboxNumbers(ids []string) ([]uint64, error) {
	list := make([]uint64, len(ids))
	for i, id := range ids {
		found, _ := c.real(id)
		number, ok := parseID(mailboxPrefix, found)
		if !ok {
			return nil, fmt.Errorf("there is no mailbox %q", id)
		}
		list[i] = number
	}
	return list, nil
}

// splitKeywords divides keywords in the four flags and the others.
func splitKeywords(list []string) (flags store.Flags, others []string, err error) {
	for _, k := range list {
		k = strings.ToLower(k)
		at := slices.IndexFunc(flagKeywords, func(f struct {
			flag    store.Flags
			keyword string
		}) bool {
			return f.keyword == k
		})
		if at >= 0 {
			flags |= flagKeywords[at].flag
		} else {
			others = append(others, k)
		}
	}
	return flags, others, store.CheckKeywords(others)
}

func (c *call) parseEmailUpdate(id uint64, properties map[string]json.RawMessage) (store.Update, *setError) {
	u := store.Update{ID: id}
	for _, name := range slices.Sorted(maps.Keys(properties)) {
		value := properties[name]
		var err error
		property, key, isPatch := strings.Cut(name, "/")
		list := []string{unescapePointer.Replace(key)}
		add := string(value) == "true"
		if isPatch && !add && !isNull(value) {
			err = errors.New("it must be true or null")
		}
		if !isPatch && (name == "keywords" || name == "mailboxIds") {
			if len(properties) > 1 && slices.ContainsFunc(slices.Collect(maps.Keys(properties)), func(other string) bool { return strings.HasPrefix(other, name+"/") }) {
				return u, &setError{Type: "invalidPatch", Description: "It changes " + name + " as a whole and a part of it."}
			}
			list, err = truths(value)
			add = true
		}
		switch {
		case err != nil:
		case property == "keywords":
			var flags store.Flags
			var others []string
			if flags, others, err = splitKeywords(list); !isPatch {
				u.ReplaceFlags, u.Add, u.AddKeywords = true, flags, others
			} else if add {
				u.Add, u.AddKeywords = u.Add|flags, append(u.AddKeywords, others...)
			} else {
				u.Remove, u.RemoveKeywords = u.Remove|flags, append(u.RemoveKeywords, others...)
			}
		case property == "mailboxIds":
			var numbers []uint64
			if numbers, err = c.mailboxNumbers(list); !isPatch {
				u.ReplaceMailboxes, u.AddMailboxes = true, numbers
				if err == nil && len(numbers) == 0 {
					err = errors.New("an email must be in a mailbox")
				}
			} else if add {
				u.AddMailboxes = append(u.AddMailboxes, numbers...)
			} else {
				u.RemoveMailboxes = append(u.RemoveMailboxes, numbers...)
				err = nil // it is not in a mailbox that is not there
			}
		default:
			err = errors.New("it cannot be changed")
		}
		if err != nil {
			return u, invalidProperty(name, "%v", err)
		}
	}
	return u, nil
}

func emailSet(ctx context.Context, c *call) (any, error) {
	var args setArgs
	if err := c.decode(&args); err != nil {
		return nil, err
	}
	ctx, result, err := c.begin(ctx, len(args.Create)+len(args.Update)+len(args.Destroy), args.IfInState)
	if err != nil {
		return nil, err
	}
	for _, id := range slices.Sorted(maps.Keys(args.Create)) {
		made, failed, err := c.createEmail(ctx, args.Create[id])
		if err != nil {
			return nil, err
		}
		c.putCreated(&result.outcome, id, made, failed)
	}

	// All of them are one change in the database.
	var updates []store.Update
	names := map[uint64]string{}
	for _, id := range slices.Sorted(maps.Keys(args.Update)) {
		found, _ := c.real(id)
		number, ok := parseID(emailPrefix, found)
		if _, twice := names[number]; !ok || twice {
			put(&result.NotUpdated, id, &setError{Type: "notFound"})
			continue
		}
		u, failed := c.parseEmailUpdate(number, args.Update[id])
		if failed != nil {
			put(&result.NotUpdated, id, failed)
			continue
		}
		updates = append(updates, u)
		names[number] = id
	}
	if len(updates) > 0 {
		failed, err := c.h.Store.UpdateMessages(ctx, c.user.Account, updates)
		if err != nil {
			return nil, err
		}
		for _, u := range updates {
			switch err := failed[u.ID]; {
			case err == nil:
				put(&result.Updated, names[u.ID], nil)
			case errors.Is(err, store.ErrNotFound):
				put(&result.NotUpdated, names[u.ID], &setError{Type: "notFound"})
			case errors.Is(err, store.ErrTooManyKeywords):
				put(&result.NotUpdated, names[u.ID], &setError{Type: "tooManyKeywords"})
			default:
				put(&result.NotUpdated, names[u.ID], invalidProperty("mailboxIds", "An email must be in a mailbox, and every mailbox must be there."))
			}
		}
	}

	if destroy := c.resolveDestroy(args.Destroy, &result.outcome); len(destroy) > 0 {
		gone, err := c.h.Store.DestroyMessages(ctx, c.user.Account, numbers(emailPrefix, destroy))
		if err != nil {
			return nil, err
		}
		for _, id := range destroy {
			if number, ok := parseID(emailPrefix, id); ok && slices.Contains(gone, number) {
				result.Destroyed = append(result.Destroyed, id)
			} else {
				put(&result.NotDestroyed, id, &setError{Type: "notFound"})
			}
		}
	}
	return result.end(), nil
}

func (c *call) putCreated(result *outcome, id string, made object, failed *setError) {
	if failed != nil {
		put(&result.NotCreated, id, failed)
		return
	}
	c.created[id] = made["id"].(string)
	put(&result.Created, id, made)
}

// place is where a new message goes: what Email/set and Email/import both have.
type place struct {
	mailboxes  []uint64
	flags      store.Flags
	keywords   []string
	receivedAt time.Time
}

func (c *call) parsePlace(mailboxIDs, keywords, receivedAt json.RawMessage) (p place, failed *setError) {
	ids, err := truths(mailboxIDs)
	if err == nil {
		p.mailboxes, err = c.mailboxNumbers(ids)
	}
	if err != nil || len(p.mailboxes) == 0 {
		return p, invalidProperty("mailboxIds", "An email must be in a mailbox, and every mailbox must be there.")
	}
	if !isNull(keywords) {
		list, err := truths(keywords)
		if err == nil {
			p.flags, p.keywords, err = splitKeywords(list)
		}
		if err != nil {
			return p, invalidProperty("keywords", "%v", err)
		}
	}
	if !isNull(receivedAt) {
		var text string
		if json.Unmarshal(receivedAt, &text) == nil {
			p.receivedAt, err = parseTime(text)
		}
		if err != nil || text == "" {
			return p, invalidProperty("receivedAt", "It is not a date.")
		}
	}
	return p, nil
}

func (c *call) createEmail(ctx context.Context, properties map[string]json.RawMessage) (object, *setError, error) {
	where, failed := c.parsePlace(properties["mailboxIds"], properties["keywords"], properties["receivedAt"])
	if failed != nil {
		return nil, failed, nil
	}
	now := time.Now()
	if where.receivedAt.IsZero() {
		where.receivedAt = now
	}
	for _, name := range []string{"mailboxIds", "keywords", "receivedAt"} {
		delete(properties, name)
	}
	e, failed := parseNewEmail(properties, c.user.Address.Domain, now)
	if failed != nil {
		return nil, failed, nil
	}
	spool := c.h.Spooler.New(c.h.MaxUploadBytes)
	defer spool.Close()
	err := e.write(ctx, spool, func(ctx context.Context, ref blobRef) (*content, error) {
		return c.h.openBlob(ctx, c.user.Account, ref)
	})
	var missing *blobMissing
	switch {
	case errors.As(err, &missing):
		return nil, &setError{Type: "blobNotFound", NotFound: []string{missing.id}}, nil
	case errors.Is(err, blob.ErrTooLarge):
		return nil, &setError{Type: "tooLarge"}, nil
	case err != nil:
		return nil, nil, err
	}
	return c.addEmail(ctx, where, spool)
}

// addEmail stores a message and shows what the client does not know of it.
func (c *call) addEmail(ctx context.Context, where place, content *blob.Spool) (object, *setError, error) {
	added, err := c.h.Store.AddMessage(ctx, c.user.Account, store.NewMessage{
		Content: content, Mailboxes: where.mailboxes, ReceivedAt: where.receivedAt, Flags: where.flags, Keywords: where.keywords,
	})
	switch {
	case errors.Is(err, store.ErrOverQuota):
		return nil, &setError{Type: "overQuota"}, nil
	case errors.Is(err, store.ErrNotFound):
		return nil, invalidProperty("mailboxIds", "A mailbox is not there."), nil
	case errors.Is(err, store.ErrTooManyKeywords):
		return nil, &setError{Type: "tooManyKeywords"}, nil
	case err != nil:
		return nil, nil, err
	}
	return object{
		"id": formatID(emailPrefix, added.ID), "blobId": blobRef{id: added.Blob.ID}.String(),
		"threadId": formatID(threadPrefix, added.Thread), "size": added.Blob.Size,
	}, nil, nil
}

// importResult is the answer to Email/import.
type importResult struct {
	AccountID  string               `json:"accountId"`
	OldState   string               `json:"oldState"`
	NewState   string               `json:"newState"`
	Created    map[string]object    `json:"created"`
	NotCreated map[string]*setError `json:"notCreated"`
}

func emailImport(ctx context.Context, c *call) (any, error) {
	var args struct {
		accountArgs
		IfInState *string `json:"ifInState"`
		Emails    map[string]struct {
			BlobID     string          `json:"blobId"`
			MailboxIDs json.RawMessage `json:"mailboxIds"`
			Keywords   json.RawMessage `json:"keywords"`
			ReceivedAt json.RawMessage `json:"receivedAt"`
		} `json:"emails"`
	}
	if err := c.decode(&args); err != nil {
		return nil, err
	}
	if args.Emails == nil {
		return nil, invalidArguments("emails is missing")
	}
	ctx, result, err := c.begin(ctx, len(args.Emails), args.IfInState)
	if err != nil {
		return nil, err
	}
	for _, id := range slices.Sorted(maps.Keys(args.Emails)) {
		e := args.Emails[id]
		where, failed := c.parsePlace(e.MailboxIDs, e.Keywords, e.ReceivedAt)
		var made object
		if failed == nil {
			if made, failed, err = c.importEmail(ctx, e.BlobID, where); err != nil {
				return nil, err
			}
		}
		c.putCreated(&result.outcome, id, made, failed)
	}
	result.end()
	return importResult{result.AccountID, result.OldState, result.NewState, result.Created, result.NotCreated}, nil
}

func (c *call) importEmail(ctx context.Context, blobID string, where place) (object, *setError, error) {
	found, _ := c.real(blobID)
	spool, header, err := c.readMessage(ctx, found)
	if isNotFound(err) {
		return nil, invalidProperty("blobId", "It is not there."), nil // RFC 8621, 4.8
	}
	if errors.Is(err, blob.ErrTooLarge) {
		return nil, &setError{Type: "tooLarge"}, nil
	}
	if err != nil {
		return nil, nil, err
	}
	defer spool.Close()
	if len(header) == 0 {
		return nil, &setError{Type: "invalidEmail", Description: "The blob is not a message."}, nil
	}
	if where.receivedAt.IsZero() {
		where.receivedAt = time.Now()
		// The newest Received field has when another server received it.
		if received := header.All("Received"); len(received) > 0 {
			value := received[0].Value()
			if at, ok := message.ParseDate(strings.TrimSpace(value[strings.LastIndexByte(value, ';')+1:])); ok && at.Year() > 1970 && at.Before(where.receivedAt) {
				where.receivedAt = at
			}
		}
	}
	return c.addEmail(ctx, where, spool)
}

// readMessage copies a blob as a message: with the line ends all messages here have.
func (c *call) readMessage(ctx context.Context, blobID string) (*blob.Spool, message.Header, error) {
	ref, ok := parseBlobID(blobID)
	if !ok {
		return nil, nil, store.ErrNotFound
	}
	file, err := c.h.openBlob(ctx, c.user.Account, ref)
	if err != nil {
		return nil, nil, err
	}
	defer file.Close()
	spool := c.h.Spooler.New(c.h.MaxUploadBytes)
	if err := message.Normalize(spool, file); err != nil {
		spool.Close()
		return nil, nil, err
	}
	header, err := message.ParseHeader(spool.Reader())
	if err != nil {
		spool.Close()
		return nil, nil, err
	}
	return spool, header, nil
}

func emailParse(ctx context.Context, c *call) (any, error) {
	var args struct {
		accountArgs
		BlobIDs []string `json:"blobIds"`
		bodyArgs
	}
	if err := c.decode(&args); err != nil {
		return nil, err
	}
	v, err := args.view(slices.Concat(fieldProperties, bodyProperties), metadataProperties)
	if err != nil {
		return nil, err
	}
	ids, err := uniqueIDs(args.BlobIDs)
	if err != nil {
		return nil, err
	}
	parsed := map[string]object{}
	var notParsable, notFound []string
	for _, id := range ids {
		found, _ := c.real(id)
		ref, ok := parseBlobID(found)
		if ok && ref.encoding != 0 && ref.encoding != 'n' {
			// The IDs of its parts say where they are in a blob, so it must be one by itself.
			ref, err = c.decodeBlob(ctx, ref)
			ok = err == nil
		}
		var file *content
		if ok {
			file, err = c.h.openBlob(ctx, c.user.Account, ref)
		}
		if !ok || isNotFound(err) {
			if err != nil && !isNotFound(err) {
				return nil, err
			}
			notFound, err = append(notFound, id), nil
			continue
		}
		if err != nil {
			return nil, err
		}
		m, err := message.Parse(file)
		size := file.size
		file.Close()
		if err != nil {
			return nil, err
		}
		if m.NoFields {
			notParsable = append(notParsable, id)
			continue
		}
		o := object{}
		for _, p := range v.email {
			switch p {
			case "blobId":
				o[p] = id
			case "size":
				o[p] = size
			case "id", "threadId", "mailboxIds", "keywords", "receivedAt":
				o[p] = nil
			}
		}
		if err := c.showContent(ctx, v, o, ref, m, nil); err != nil {
			return nil, err
		}
		parsed[id] = o
	}
	return object{"accountId": c.accountID(), "parsed": parsed, "notParsable": orNull(notParsable), "notFound": orNull(notFound)}, nil
}

// decodeBlob stores an encoded part as a blob by itself.
func (c *call) decodeBlob(ctx context.Context, ref blobRef) (blobRef, error) {
	file, err := c.h.openBlob(ctx, c.user.Account, ref)
	if err != nil {
		return ref, err
	}
	defer file.Close()
	spool := c.h.Spooler.New(c.h.MaxUploadBytes)
	defer spool.Close()
	if _, err := io.Copy(spool, file); err != nil {
		return ref, err
	}
	stored, err := c.h.Store.Upload(ctx, c.user.Account, spool)
	return blobRef{id: stored.ID}, err
}

// copyFrom is for the methods that copy from another account: somebody has only one.
func copyFrom(_ context.Context, c *call) (any, error) {
	var args struct {
		FromAccountID *string `json:"fromAccountId"`
	}
	if err := json.Unmarshal(c.args, &args); err != nil || args.FromAccountID == nil || *args.FromAccountID == c.accountID() {
		return nil, invalidArguments("fromAccountId must be another account")
	}
	return nil, &methodError{Type: "fromAccountNotFound"}
}
