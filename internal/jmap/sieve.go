// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

package jmap

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/gsid-nl/misiv-server/internal/sieve"
	"github.com/gsid-nl/misiv-server/internal/store"
)

// The Sieve scripts of an account (RFC 9661).

const (
	sieveCapability = "urn:ietf:params:jmap:sieve"
	sievePrefix     = 'v'
)

var sieveProperties = []string{"id", "name", "blobId", "isActive"}

// sieveAccountCapability is what an account can do with scripts.
func sieveAccountCapability() object {
	return object{
		"maxSizeScriptName": store.MaxSieveName, "maxSizeScript": sieve.MaxSize, "maxNumberScripts": store.MaxSieveScripts,
		"maxNumberRedirects": sieve.MaxRedirects, "sieveExtensions": sieve.Extensions, "notificationMethods": []string{"mailto"},
		"externalLists": nil,
	}
}

func sieveObject(sc store.SieveScript, properties []string) object {
	o := make(object, len(properties))
	for _, p := range properties {
		switch p {
		case "id":
			o[p] = formatID(sievePrefix, sc.ID)
		case "name":
			o[p] = sc.Name
		case "blobId":
			o[p] = blobRef{id: sc.Hash}.String()
		case "isActive":
			o[p] = sc.Active
		}
	}
	return o
}

func sieveGet(ctx context.Context, c *call) (any, error) {
	var args getArgs
	if err := c.decode(&args); err != nil {
		return nil, err
	}
	properties, err := checkProperties(args.Properties, sieveProperties)
	if err != nil {
		return nil, err
	}
	state, err := c.h.Store.State(ctx, c.user.Account)
	if err != nil {
		return nil, err
	}
	list, err := c.h.Store.SieveScripts(ctx, c.user.Account)
	if err != nil {
		return nil, err
	}
	byID := map[string]store.SieveScript{}
	var ids []string
	for _, sc := range list {
		id := formatID(sievePrefix, sc.ID)
		byID[id] = sc
		ids = append(ids, id)
	}
	if args.IDs != nil {
		if ids, err = uniqueIDs(*args.IDs); err != nil {
			return nil, err
		}
	}
	return c.get(state, ids, func(id string) (object, error) {
		sc, ok := byID[id]
		if !ok {
			return nil, nil
		}
		return sieveObject(sc, properties), nil
	})
}

func sieveChanges(ctx context.Context, c *call) (any, error) {
	result, _, err := c.changes(ctx, store.KindSieve, sievePrefix)
	return result, err
}

func sieveQuery(ctx context.Context, c *call) (any, error) {
	var args queryArgs
	if err := c.decode(&args); err != nil {
		return nil, err
	}
	var filter struct {
		Name     *string `json:"name"`
		IsActive *bool   `json:"isActive"`
	}
	if !isNull(args.Filter) {
		d := json.NewDecoder(bytes.NewReader(args.Filter))
		d.DisallowUnknownFields()
		if err := d.Decode(&filter); err != nil {
			return nil, &methodError{"unsupportedFilter", strings.TrimPrefix(err.Error(), "json: ")}
		}
	}
	for _, s := range args.Sort {
		if err := s.check(); err != nil {
			return nil, err
		}
		if s.Property != "name" && s.Property != "isActive" {
			return nil, &methodError{"unsupportedSort", "scripts are sorted by name and isActive"}
		}
	}
	state, err := c.h.Store.State(ctx, c.user.Account)
	if err != nil {
		return nil, err
	}
	list, err := c.h.Store.SieveScripts(ctx, c.user.Account)
	if err != nil {
		return nil, err
	}
	list = slices.DeleteFunc(list, func(sc store.SieveScript) bool {
		return filter.Name != nil && !strings.Contains(strings.ToLower(sc.Name), strings.ToLower(*filter.Name)) ||
			filter.IsActive != nil && sc.Active != *filter.IsActive
	})
	slices.SortStableFunc(list, func(a, b store.SieveScript) int {
		for _, s := range args.Sort {
			order := 0
			switch s.Property {
			case "name":
				order = strings.Compare(strings.ToLower(a.Name), strings.ToLower(b.Name))
			case "isActive":
				order = compareBools(a.Active, b.Active)
			}
			if s.descending() {
				order = -order
			}
			if order != 0 {
				return order
			}
		}
		return 0
	})
	ids := make([]string, len(list))
	for i, sc := range list {
		ids[i] = formatID(sievePrefix, sc.ID)
	}
	return args.window(c, state, false, ids)
}

func compareBools(a, b bool) int {
	switch {
	case a == b:
		return 0
	case a:
		return 1
	}
	return -1
}

// sieveContent reads a script from a blob and checks it. failed is the error for the client.
func (c *call) sieveContent(ctx context.Context, value json.RawMessage) (content []byte, failed *setError, err error) {
	var id string
	if err := json.Unmarshal(value, &id); err != nil {
		return nil, invalidProperty("blobId", "It must be the ID of a blob."), nil
	}
	ref, ok := parseBlobID(id)
	if !ok {
		return nil, &setError{Type: "blobNotFound", NotFound: []string{id}}, nil
	}
	b, err := c.h.openBlob(ctx, c.user.Account, ref)
	if isNotFound(err) {
		return nil, &setError{Type: "blobNotFound", NotFound: []string{id}}, nil
	} else if err != nil {
		return nil, nil, err
	}
	defer b.Close()
	content, err = io.ReadAll(io.LimitReader(b, sieve.MaxSize+1))
	if err != nil {
		return nil, nil, err
	}
	if len(content) > sieve.MaxSize {
		return nil, &setError{Type: "tooLarge", Description: fmt.Sprintf("A script has at most %d bytes.", sieve.MaxSize)}, nil
	}
	return content, checkSieve(content), nil
}

// checkSieve gives the error invalidSieve for a script that cannot run.
func checkSieve(content []byte) *setError {
	if len(content) == 0 || !utf8.Valid(content) {
		return &setError{Type: "invalidSieve", Description: "A script is text in UTF-8."}
	}
	if _, err := sieve.Compile(string(content), nil); err != nil {
		return &setError{Type: "invalidSieve", Description: err.Error()}
	}
	return nil
}

// checkSieveName gives an error for a name that a script cannot have.
func checkSieveName(value json.RawMessage) (string, *setError) {
	var name string
	if err := json.Unmarshal(value, &name); err != nil || name == "" || utf8.RuneCountInString(name) > store.MaxSieveName ||
		strings.ContainsFunc(name, func(r rune) bool { return r < 0x20 || r >= 0x7f && r <= 0x9f || r == 0x2028 || r == 0x2029 }) {
		return "", invalidProperty("name", "A name has 1 to %d characters, without control characters.", store.MaxSieveName)
	}
	return name, nil
}

func sieveSet(ctx context.Context, c *call) (any, error) {
	var args struct {
		setArgs
		OnSuccessActivateScript   *string `json:"onSuccessActivateScript"`
		OnSuccessDeactivateScript bool    `json:"onSuccessDeactivateScript"`
	}
	if err := c.decode(&args); err != nil {
		return nil, err
	}
	ctx, result, err := c.begin(ctx, len(args.Create)+len(args.Update)+len(args.Destroy), args.IfInState)
	if err != nil {
		return nil, err
	}
	account := c.user.Account
	// fail gives the error of a name that is taken, or the one of an account with too many
	// scripts.
	fail := func(err error, name string) (*setError, error) {
		switch {
		case errors.Is(err, store.ErrExists):
			existing, err := c.h.Store.SieveScriptNamed(ctx, account, name)
			if err != nil && !isNotFound(err) {
				return nil, err
			}
			return &setError{Type: "alreadyExists", ExistingID: formatID(sievePrefix, existing.ID)}, nil
		case errors.Is(err, store.ErrTooManyScripts):
			return &setError{Type: "overQuota", Description: err.Error()}, nil
		}
		return nil, err
	}

	for _, id := range slices.Sorted(maps.Keys(args.Create)) {
		properties := args.Create[id]
		var failed *setError
		var name string
		var content []byte
		for _, p := range slices.Sorted(maps.Keys(properties)) {
			switch {
			case failed != nil:
			case p == "name" && !isNull(properties[p]):
				name, failed = checkSieveName(properties[p])
			case p == "name":
			case p == "blobId":
				if content, failed, err = c.sieveContent(ctx, properties[p]); err != nil {
					return nil, err
				}
			case p == "isActive" && string(properties[p]) == "false":
			default:
				failed = invalidProperty(p, "It cannot be set.")
			}
		}
		if failed == nil && content == nil {
			failed = invalidProperty("blobId", "A script needs its content.")
		}
		made := object{"isActive": false}
		if failed == nil && name == "" {
			if name, err = c.freeSieveName(ctx); err != nil {
				return nil, err
			}
			made["name"] = name
		}
		if failed == nil {
			number, err := c.h.Store.AddSieveScript(ctx, account, name, content)
			if failed, err = fail(err, name); err != nil {
				return nil, err
			}
			made["id"] = formatID(sievePrefix, number)
		}
		c.putCreated(&result.outcome, id, made, failed)
	}

	for _, id := range slices.Sorted(maps.Keys(args.Update)) {
		properties := args.Update[id]
		found, _ := c.real(id)
		number, ok := parseID(sievePrefix, found)
		current, err := c.h.Store.SieveScript(ctx, account, number)
		if !ok || isNotFound(err) {
			put(&result.NotUpdated, id, &setError{Type: "notFound"})
			continue
		} else if err != nil {
			return nil, err
		}
		var failed *setError
		var name string
		var content []byte
		for _, p := range slices.Sorted(maps.Keys(properties)) {
			switch {
			case failed != nil:
			case p == "name":
				name, failed = checkSieveName(properties[p])
			case p == "blobId":
				if content, failed, err = c.sieveContent(ctx, properties[p]); err != nil {
					return nil, err
				}
			case p == "isActive" && string(properties[p]) == fmt.Sprint(current.Active):
			default:
				failed = invalidProperty(p, "It cannot be changed.")
			}
		}
		if failed == nil && (name != "" || content != nil) {
			err := c.h.Store.UpdateSieveScript(ctx, account, number, name, content)
			if isNotFound(err) {
				failed = &setError{Type: "notFound"}
			} else if failed, err = fail(err, name); err != nil {
				return nil, err
			}
		}
		if failed != nil {
			put(&result.NotUpdated, id, failed)
		} else {
			put(&result.Updated, id, nil)
		}
	}

	for _, id := range c.resolveDestroy(args.Destroy, &result.outcome) {
		number, ok := parseID(sievePrefix, id)
		err := store.ErrNotFound
		if ok {
			err = c.h.Store.DestroySieveScript(ctx, account, number)
		}
		switch {
		case isNotFound(err):
			put(&result.NotDestroyed, id, &setError{Type: "notFound"})
		case errors.Is(err, store.ErrActive):
			put(&result.NotDestroyed, id, &setError{Type: "sieveIsActive", Description: "Deactivate the script first."})
		case err != nil:
			return nil, err
		default:
			result.Destroyed = append(result.Destroyed, id)
		}
	}

	if len(result.NotCreated)+len(result.NotUpdated)+len(result.NotDestroyed) == 0 && (args.OnSuccessDeactivateScript || args.OnSuccessActivateScript != nil) {
		if err := c.activateSieve(ctx, result, args.OnSuccessDeactivateScript, args.OnSuccessActivateScript); err != nil {
			return nil, err
		}
	}
	return result.end(), nil
}

// activateSieve does what onSuccessDeactivateScript and onSuccessActivateScript ask, and tells
// it in the result.
func (c *call) activateSieve(ctx context.Context, result *setResult, deactivate bool, activate *string) error {
	list, err := c.h.Store.SieveScripts(ctx, c.user.Account)
	if err != nil {
		return err
	}
	var was, will uint64
	if i := slices.IndexFunc(list, func(sc store.SieveScript) bool { return sc.Active }); i >= 0 {
		was = list[i].ID
	}
	if !deactivate {
		will = was
	}
	if activate != nil {
		// One that is not there changes nothing.
		if found, ok := c.real(*activate); ok {
			if number, ok := parseID(sievePrefix, found); ok && slices.ContainsFunc(list, func(sc store.SieveScript) bool { return sc.ID == number }) {
				will = number
			}
		}
	}
	if was == will {
		return nil
	}
	if err := c.h.Store.ActivateSieveScript(ctx, c.user.Account, will); err != nil && !isNotFound(err) {
		return err
	}
	report := func(number uint64, active bool) {
		id := formatID(sievePrefix, number)
		for creation, made := range result.Created {
			if made["id"] == id {
				result.Created[creation]["isActive"] = active
				return
			}
		}
		if result.Updated[id] == nil {
			put(&result.Updated, id, object{})
		}
		result.Updated[id]["isActive"] = active
	}
	if was != 0 {
		report(was, false)
	}
	if will != 0 {
		report(will, true)
	}
	return nil
}

// freeSieveName gives a name for a script that a client gave none.
func (c *call) freeSieveName(ctx context.Context) (string, error) {
	list, err := c.h.Store.SieveScripts(ctx, c.user.Account)
	if err != nil {
		return "", err
	}
	for n := len(list) + 1; ; n++ {
		name := fmt.Sprintf("Script %d", n)
		if !slices.ContainsFunc(list, func(sc store.SieveScript) bool { return sc.Name == name }) {
			return name, nil
		}
	}
}

func sieveValidate(ctx context.Context, c *call) (any, error) {
	var args struct {
		accountArgs
		BlobID json.RawMessage `json:"blobId"`
	}
	if err := c.decode(&args); err != nil {
		return nil, err
	}
	if isNull(args.BlobID) {
		return nil, invalidArguments("blobId must be there")
	}
	_, failed, err := c.sieveContent(ctx, args.BlobID)
	if err != nil {
		return nil, err
	}
	if failed != nil && failed.Type == "blobNotFound" {
		return nil, invalidArguments("there is no blob %s", args.BlobID)
	}
	var problem any
	if failed != nil {
		problem = failed
	}
	return object{"accountId": c.accountID(), "error": problem}, nil
}
