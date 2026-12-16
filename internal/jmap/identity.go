// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

package jmap

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"unicode/utf8"

	"github.com/gsid-nl/misiv-server/internal/outbox"
	"github.com/gsid-nl/misiv-server/internal/store"
)

var identityProperties = []string{"id", "name", "email", "replyTo", "bcc", "textSignature", "htmlSignature", "mayDelete"}

const (
	maxIdentityAddresses = 50
	// maxSignature fits in the column for the one in plain text.
	maxSignature = 60_000
)

func identityGet(ctx context.Context, c *call) (any, error) {
	var args getArgs
	if err := c.decode(&args); err != nil {
		return nil, err
	}
	properties, err := checkProperties(args.Properties, identityProperties)
	if err != nil {
		return nil, err
	}
	state, err := c.h.Store.State(ctx, c.user.Account)
	if err != nil {
		return nil, err
	}
	list, err := c.h.Store.Identities(ctx, c.user.Account)
	if err != nil {
		return nil, err
	}
	byID := map[string]store.Identity{}
	var ids []string
	for _, i := range list {
		id := formatID(identityPrefix, i.ID)
		byID[id] = i
		ids = append(ids, id)
	}
	if args.IDs != nil {
		if ids, err = uniqueIDs(*args.IDs); err != nil {
			return nil, err
		}
	}
	return c.get(state, ids, func(id string) (object, error) {
		i, ok := byID[id]
		if !ok {
			return nil, nil
		}
		o := make(object, len(properties))
		for _, p := range properties {
			switch p {
			case "id":
				o[p] = id
			case "name":
				o[p] = i.Name
			case "email":
				o[p] = i.Email
			case "replyTo":
				o[p] = rawOrNull(i.ReplyTo)
			case "bcc":
				o[p] = rawOrNull(i.Bcc)
			case "textSignature":
				o[p] = i.TextSignature
			case "htmlSignature":
				o[p] = i.HTMLSignature
			case "mayDelete":
				o[p] = true
			}
		}
		return o, nil
	})
}

func rawOrNull(s string) any {
	if s == "" {
		return nil
	}
	return json.RawMessage(s)
}

func identityChanges(ctx context.Context, c *call) (any, error) {
	result, _, err := c.changes(ctx, store.KindIdentity, identityPrefix)
	return result, err
}

// parseIdentity puts properties in an identity.
func parseIdentity(i *store.Identity, properties map[string]json.RawMessage, create bool) *setError {
	for _, name := range slices.Sorted(maps.Keys(properties)) {
		value := properties[name]
		text := func(to *string, most int) (err error) {
			var s string
			if !isNull(value) {
				err = json.Unmarshal(value, &s)
			}
			if err != nil || len(s) > most {
				return fmt.Errorf("it must be text of at most %d bytes", most)
			}
			*to = s
			return nil
		}
		list := func(to *string) error {
			if isNull(value) {
				*to = ""
				return nil
			}
			var list []emailAddress
			if err := json.Unmarshal(value, &list); err != nil || len(list) > maxIdentityAddresses {
				return fmt.Errorf("it must be a list of at most %d addresses", maxIdentityAddresses)
			}
			if _, err := formatAddresses(list); err != nil {
				return err
			}
			b := encode(list)
			if len(b) > maxSignature {
				return errors.New("it is too long")
			}
			*to = string(b)
			return nil
		}
		var err error
		switch {
		case name == "name":
			if err = text(&i.Name, 4*255); err == nil && utf8.RuneCountInString(i.Name) > 255 {
				err = errors.New("it must have at most 255 characters")
			}
		case name == "email" && create:
			err = text(&i.Email, 320)
		case name == "replyTo":
			err = list(&i.ReplyTo)
		case name == "bcc":
			err = list(&i.Bcc)
		case name == "textSignature":
			err = text(&i.TextSignature, maxSignature)
		case name == "htmlSignature":
			err = text(&i.HTMLSignature, maxSignature)
		default:
			err = errors.New("it cannot be changed")
		}
		if err != nil {
			return invalidProperty(name, "%v", err)
		}
	}
	return nil
}

func identitySet(ctx context.Context, c *call) (any, error) {
	var args setArgs
	if err := c.decode(&args); err != nil {
		return nil, err
	}
	ctx, result, err := c.begin(ctx, len(args.Create)+len(args.Update)+len(args.Destroy), args.IfInState)
	if err != nil {
		return nil, err
	}
	for _, id := range slices.Sorted(maps.Keys(args.Create)) {
		var i store.Identity
		failed := parseIdentity(&i, args.Create[id], true)
		if failed == nil && i.Email == "" {
			failed = invalidProperty("email", "An identity needs an address.")
		}
		if failed == nil {
			if err := c.h.Outbox.MaySendAs(ctx, c.user.Account, i.Email); errors.Is(err, outbox.ErrSender) {
				failed = &setError{Type: "forbiddenFrom", Description: "It is not an address of this account."}
			} else if err != nil {
				return nil, err
			}
		}
		var made object
		if failed == nil {
			number, err := c.h.Store.AddIdentity(ctx, c.user.Account, i)
			if err != nil {
				return nil, err
			}
			made = object{"id": formatID(identityPrefix, number), "mayDelete": true}
			for name, value := range map[string]any{"name": "", "replyTo": nil, "bcc": nil, "textSignature": "", "htmlSignature": ""} {
				if _, given := args.Create[id][name]; !given {
					made[name] = value
				}
			}
		}
		c.putCreated(&result.outcome, id, made, failed)
	}

	if len(args.Update) > 0 {
		list, err := c.h.Store.Identities(ctx, c.user.Account)
		if err != nil {
			return nil, err
		}
		for _, id := range slices.Sorted(maps.Keys(args.Update)) {
			found, _ := c.real(id)
			number, _ := parseID(identityPrefix, found)
			at := slices.IndexFunc(list, func(i store.Identity) bool { return i.ID == number })
			if at < 0 {
				put(&result.NotUpdated, id, &setError{Type: "notFound"})
				continue
			}
			if failed := parseIdentity(&list[at], args.Update[id], false); failed != nil {
				put(&result.NotUpdated, id, failed)
				continue
			}
			switch err := c.h.Store.UpdateIdentity(ctx, c.user.Account, list[at]); {
			case isNotFound(err):
				put(&result.NotUpdated, id, &setError{Type: "notFound"})
			case err != nil:
				return nil, err
			default:
				put(&result.Updated, id, nil)
			}
		}
	}

	for _, id := range c.resolveDestroy(args.Destroy, &result.outcome) {
		number, _ := parseID(identityPrefix, id)
		switch err := c.h.Store.DestroyIdentity(ctx, c.user.Account, number); {
		case isNotFound(err):
			put(&result.NotDestroyed, id, &setError{Type: "notFound"})
		case err != nil:
			return nil, err
		default:
			result.Destroyed = append(result.Destroyed, id)
		}
	}
	return result.end(), nil
}
