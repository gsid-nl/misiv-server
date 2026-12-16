// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

package jmap

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"time"
	"unicode/utf8"

	"github.com/gsid-nl/misiv-server/internal/store"
	"github.com/gsid-nl/misiv-server/internal/webpush"
)

// The URL and the keys of a push subscription are of the device, and nobody gets them.
var (
	pushProperties       = []string{"id", "deviceClientId", "verificationCode", "expires", "types"}
	secretPushProperties = []string{"url", "keys"}
)

const (
	// pushLifetime is how long a push subscription works, unless the client says again that it is
	// still there.
	pushLifetime = 30 * 24 * time.Hour
	// maxPushesPerHour is how many push subscriptions an account can make, because each is a
	// message to a server that the client chose.
	maxPushesPerHour = 60
	// A list of types has at most maxPushTypes, of at most maxPushType bytes.
	maxPushTypes = 50
	maxPushType  = 30
)

// pushGet is a /get without an account: push subscriptions belong to the login.
func pushGet(ctx context.Context, c *call) (any, error) {
	var args struct {
		IDs        *[]string `json:"ids"`
		Properties *[]string `json:"properties"`
	}
	if err := c.read(&args); err != nil {
		return nil, err
	}
	if args.Properties != nil && slices.ContainsFunc(*args.Properties, func(p string) bool { return slices.Contains(secretPushProperties, p) }) {
		return nil, &methodError{"forbidden", "The server does not give the URL and the keys of a push subscription."}
	}
	properties, err := checkProperties(args.Properties, pushProperties)
	if err != nil {
		return nil, err
	}
	list, err := c.h.Store.PushSubscriptions(ctx, c.user.Account)
	if err != nil {
		return nil, err
	}
	byID := map[string]store.PushSubscription{}
	var ids []string
	for _, p := range list {
		id := formatID(devicePrefix, p.ID)
		byID[id] = p
		ids = append(ids, id)
	}
	if args.IDs != nil {
		if ids, err = uniqueIDs(*args.IDs); err != nil {
			return nil, err
		}
	}
	result := struct {
		List     []object `json:"list"`
		NotFound []string `json:"notFound"`
	}{[]object{}, []string{}}
	for _, id := range ids {
		p, ok := byID[id]
		if !ok {
			result.NotFound = append(result.NotFound, id)
			continue
		}
		o := make(object, len(properties))
		for _, name := range properties {
			switch name {
			case "id":
				o[name] = id
			case "deviceClientId":
				o[name] = p.DeviceClientID
			case "verificationCode":
				// Not before the client gave it: it has to come through the device.
				o[name] = nil
				if p.Verified {
					o[name] = p.Code
				}
			case "expires":
				o[name] = p.ExpiresAt.UTC().Format(utcDate)
			case "types":
				o[name] = nil
				if p.Types != nil {
					o[name] = p.Types
				}
			}
		}
		result.List = append(result.List, o)
	}
	return result, nil
}

// parsePush puts properties in a push subscription. A new one has no ID yet.
func parsePush(p *store.PushSubscription, properties map[string]json.RawMessage, now time.Time) *setError {
	create := p.ID == 0
	for _, name := range slices.Sorted(maps.Keys(properties)) {
		value := properties[name]
		var err error
		switch {
		case name == "deviceClientId" && create:
			if json.Unmarshal(value, &p.DeviceClientID) != nil || p.DeviceClientID == "" || utf8.RuneCountInString(p.DeviceClientID) > 255 {
				err = errors.New("it must be text of 1 to 255 characters")
			}
		case name == "url" && create:
			if json.Unmarshal(value, &p.URL) != nil {
				err = errors.New("it must be text")
			} else {
				err = webpush.CheckURL(p.URL)
			}
		case name == "keys" && create:
			var keys struct{ P256DH, Auth string }
			if isNull(value) {
				break
			}
			if json.Unmarshal(value, &keys) != nil {
				err = errors.New("it must have p256dh and auth")
			} else {
				p.Keys, err = webpush.ParseKeys(keys.P256DH, keys.Auth)
			}
		case name == "verificationCode" && create:
			if !isNull(value) {
				err = errors.New("the device gets it first")
			}
		case name == "verificationCode":
			var code string
			if json.Unmarshal(value, &code) != nil || subtle.ConstantTimeCompare([]byte(code), []byte(p.Code)) == 0 {
				err = errors.New("it is not the code that the device got")
			} else {
				p.Verified = true
			}
		case name == "expires":
			p.ExpiresAt = now.Add(pushLifetime)
			var text string
			if isNull(value) {
				break
			}
			if json.Unmarshal(value, &text) != nil {
				err = errors.New("it must be a date")
				break
			}
			var at time.Time
			if at, err = parseTime(text); err == nil && !at.After(now) {
				err = errors.New("it must be in the future")
			} else if err == nil && at.Before(p.ExpiresAt) {
				p.ExpiresAt = at
			}
		case name == "types":
			p.Types = nil
			if isNull(value) {
				break
			}
			if json.Unmarshal(value, &p.Types) != nil || len(p.Types) > maxPushTypes || slices.ContainsFunc(p.Types, func(t string) bool { return t == "" || len(t) > maxPushType }) {
				err = fmt.Errorf("it must be a list of at most %d names", maxPushTypes)
			}
		case name == "id" && !create && string(value) == string(encode(formatID(devicePrefix, p.ID))):
		default:
			err = errors.New("it cannot be set")
		}
		if err != nil {
			return invalidProperty(name, "%v", err)
		}
	}
	p.ExpiresAt = p.ExpiresAt.Truncate(time.Second) // as the client sees it
	return nil
}

// pushSet is a /set without an account and without a state.
func pushSet(ctx context.Context, c *call) (any, error) {
	var args struct {
		Create  map[string]map[string]json.RawMessage `json:"create"`
		Update  map[string]map[string]json.RawMessage `json:"update"`
		Destroy []string                              `json:"destroy"`
	}
	if err := c.read(&args); err != nil {
		return nil, err
	}
	if err := checkCount(len(args.Create) + len(args.Update) + len(args.Destroy)); err != nil {
		return nil, err
	}
	result := &outcome{}
	for _, id := range slices.Sorted(maps.Keys(args.Create)) {
		made, failed, err := c.createPush(ctx, args.Create[id])
		if err != nil {
			return nil, err
		}
		c.putCreated(result, id, made, failed)
	}

	if len(args.Update) > 0 {
		list, err := c.h.Store.PushSubscriptions(ctx, c.user.Account)
		if err != nil {
			return nil, err
		}
		for _, id := range slices.Sorted(maps.Keys(args.Update)) {
			found, _ := c.real(id)
			number, _ := parseID(devicePrefix, found)
			at := slices.IndexFunc(list, func(p store.PushSubscription) bool { return p.ID == number })
			if at < 0 {
				put(&result.NotUpdated, id, &setError{Type: "notFound"})
				continue
			}
			p := list[at]
			if failed := parsePush(&p, args.Update[id], time.Now()); failed != nil {
				put(&result.NotUpdated, id, failed)
				continue
			}
			switch err := c.h.Store.UpdatePushSubscription(ctx, p); {
			case isNotFound(err):
				put(&result.NotUpdated, id, &setError{Type: "notFound"})
			case err != nil:
				return nil, err
			default:
				// Null, unless the time is not what the client wanted.
				var changed object
				expires := p.ExpiresAt.UTC().Format(utcDate)
				if asked, given := args.Update[id]["expires"]; given && string(asked) != string(encode(expires)) {
					changed = object{"expires": expires}
				}
				put(&result.Updated, id, changed)
			}
		}
	}

	for _, id := range c.resolveDestroy(args.Destroy, result) {
		number, _ := parseID(devicePrefix, id)
		switch err := c.h.Store.DestroyPushSubscription(ctx, c.user.Account, number); {
		case isNotFound(err):
			put(&result.NotDestroyed, id, &setError{Type: "notFound"})
		case err != nil:
			return nil, err
		default:
			result.Destroyed = append(result.Destroyed, id)
		}
	}
	return result, nil
}

func (c *call) createPush(ctx context.Context, properties map[string]json.RawMessage) (object, *setError, error) {
	now := time.Now()
	p := store.PushSubscription{Account: c.user.Account, Code: rand.Text(), ExpiresAt: now.Add(pushLifetime)}
	if failed := parsePush(&p, properties, now); failed != nil {
		return nil, failed, nil
	}
	for _, needed := range []string{"deviceClientId", "url"} {
		if _, given := properties[needed]; !given {
			return nil, invalidProperty(needed, "A push subscription needs it."), nil
		}
	}
	if !c.h.mayPush(c.user.Account, now) {
		return nil, &setError{Type: "rateLimit", Description: fmt.Sprintf("An account can make %d push subscriptions in an hour.", maxPushesPerHour)}, nil
	}
	// A server with the role worker sends the code within a second.
	id, err := c.h.Store.AddPushSubscription(ctx, p, c.user.PasswordHash())
	switch {
	case errors.Is(err, store.ErrTooManyPushSubscriptions):
		return nil, &setError{Type: "overQuota", Description: fmt.Sprintf("An account can have %d push subscriptions.", store.MaxPushSubscriptions)}, nil
	case isNotFound(err):
		return nil, &setError{Type: "forbidden", Description: "The password was changed."}, nil
	case err != nil:
		return nil, nil, err
	}
	made := object{"id": formatID(devicePrefix, id), "expires": p.ExpiresAt.UTC().Format(utcDate)}
	for _, name := range []string{"keys", "verificationCode", "types"} {
		if _, given := properties[name]; !given {
			made[name] = nil
		}
	}
	return made, nil, nil
}

// mayPush counts the push subscriptions that an account makes.
func (h *Handler) mayPush(account uint64, now time.Time) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	if now.Sub(h.pushesSince) >= time.Hour {
		clear(h.pushes)
		h.pushesSince = now
	}
	h.pushes[account]++
	return h.pushes[account] <= maxPushesPerHour
}
