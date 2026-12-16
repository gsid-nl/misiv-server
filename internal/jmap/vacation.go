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
	"strings"
	"time"
	"unicode/utf8"

	"github.com/gsid-nl/misiv-server/internal/store"
)

// singleton is the ID of the only VacationResponse (RFC 8621, section 8).
const singleton = "singleton"

const (
	maxVacationSubject = 1000
	maxVacationText    = 1 << 20
)

var vacationProperties = []string{"id", "isEnabled", "fromDate", "toDate", "subject", "textBody", "htmlBody"}

func vacationGet(ctx context.Context, c *call) (any, error) {
	var args getArgs
	if err := c.decode(&args); err != nil {
		return nil, err
	}
	properties, err := checkProperties(args.Properties, vacationProperties)
	if err != nil {
		return nil, err
	}
	ids := []string{singleton}
	if args.IDs != nil {
		if ids, err = uniqueIDs(*args.IDs); err != nil {
			return nil, err
		}
	}
	state, err := c.h.Store.State(ctx, c.user.Account)
	if err != nil {
		return nil, err
	}
	v, err := c.h.Store.Vacation(ctx, c.user.Account)
	if err != nil {
		return nil, err
	}
	date := func(t time.Time) any {
		if t.IsZero() {
			return nil
		}
		return t.UTC().Format("2006-01-02T15:04:05Z")
	}
	all := object{
		"id": singleton, "isEnabled": v.Enabled, "fromDate": date(v.From), "toDate": date(v.To),
		"subject": v.Subject, "textBody": v.Text, "htmlBody": v.HTML,
	}
	return c.get(state, ids, func(id string) (object, error) {
		if id != singleton {
			return nil, nil
		}
		o := make(object, len(properties))
		for _, p := range properties {
			o[p] = all[p]
		}
		return o, nil
	})
}

// parseVacation puts properties in a Vacation.
func parseVacation(v *store.Vacation, properties map[string]json.RawMessage) *setError {
	for _, name := range slices.Sorted(maps.Keys(properties)) {
		value := properties[name]
		date := func(to *time.Time) error {
			*to = time.Time{}
			if isNull(value) {
				return nil
			}
			var text string
			if err := json.Unmarshal(value, &text); err != nil {
				return errors.New("it must be a date or null")
			}
			at, err := time.Parse(time.RFC3339, text)
			if err != nil || at.Year() < 1970 || at.Year() > 9998 {
				return errors.New("it must be a date such as 2026-12-24T17:00:00Z, or null")
			}
			*to = at
			return nil
		}
		text := func(to **string, most int) error {
			var s *string
			if err := json.Unmarshal(value, &s); err != nil || s != nil && (len(*s) > most || !utf8.ValidString(*s)) {
				return fmt.Errorf("it must be text of at most %d bytes, or null", most)
			}
			*to = s
			return nil
		}
		var err error
		switch name {
		case "id":
			if string(value) != `"`+singleton+`"` {
				err = errors.New("it cannot be changed")
			}
		case "isEnabled":
			if json.Unmarshal(value, &v.Enabled) != nil || isNull(value) {
				err = errors.New("it must be true or false")
			}
		case "fromDate":
			err = date(&v.From)
		case "toDate":
			err = date(&v.To)
		case "subject":
			if err = text(&v.Subject, maxVacationSubject); err == nil && v.Subject != nil && strings.ContainsAny(*v.Subject, "\r\n") {
				err = errors.New("it must be on one line")
			}
		case "textBody":
			err = text(&v.Text, maxVacationText)
		case "htmlBody":
			err = text(&v.HTML, maxVacationText)
		default:
			err = errors.New("there is no such property")
		}
		if err != nil {
			return invalidProperty(name, "%v", err)
		}
	}
	if !v.From.IsZero() && !v.To.IsZero() && !v.From.Before(v.To) {
		return &setError{Type: "invalidProperties", Description: "toDate must be after fromDate", Properties: []string{"fromDate", "toDate"}}
	}
	return nil
}

func vacationSet(ctx context.Context, c *call) (any, error) {
	var args setArgs
	if err := c.decode(&args); err != nil {
		return nil, err
	}
	ctx, result, err := c.begin(ctx, len(args.Create)+len(args.Update)+len(args.Destroy), args.IfInState)
	if err != nil {
		return nil, err
	}
	only := &setError{Type: "singleton", Description: "There is always one, and never another."}
	for id := range args.Create {
		put(&result.NotCreated, id, only)
	}
	for _, id := range args.Destroy {
		put(&result.NotDestroyed, id, only)
	}
	for id, properties := range args.Update {
		if id != singleton {
			put(&result.NotUpdated, id, &setError{Type: "notFound"})
			continue
		}
		v, err := c.h.Store.Vacation(ctx, c.user.Account)
		if err != nil {
			return nil, err
		}
		if failed := parseVacation(&v, properties); failed != nil {
			put(&result.NotUpdated, id, failed)
			continue
		}
		if err := c.h.Store.SetVacation(ctx, c.user.Account, v); err != nil {
			return nil, err
		}
		put(&result.Updated, id, nil)
	}
	return result.end(), nil
}
