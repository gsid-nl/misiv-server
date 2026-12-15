// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

package jmap

import (
	"bytes"
	"slices"
	"strings"

	"golang.org/x/text/unicode/norm"

	"github.com/gsid-nl/misiv-server/internal/message"
)

// headerProperty is a property such as header:List-Unsubscribe:asURLs:all.
type headerProperty struct {
	name, form string
	all        bool
}

// The fields that have one of the forms with a structure. A field that is in none of these
// lists, because no standard of mail has it, can be shown in every form.
var (
	addressFields = []string{"from", "sender", "reply-to", "to", "cc", "bcc", "resent-from", "resent-sender", "resent-reply-to", "resent-to", "resent-cc", "resent-bcc"}
	idFields      = []string{"message-id", "in-reply-to", "references", "resent-message-id"}
	dateFields    = []string{"date", "resent-date"}
	urlFields     = []string{"list-help", "list-unsubscribe", "list-subscribe", "list-post", "list-owner", "list-archive"}
	textFields    = []string{"subject", "comments", "keywords", "list-id"}
	otherFields   = []string{"return-path", "received"}
)

// parseHeaderProperty reads such a property. ok is false when it is no header property;
// otherwise err tells what is wrong with it.
func parseHeaderProperty(property string) (p headerProperty, ok bool, err error) {
	rest, ok := strings.CutPrefix(property, "header:")
	if !ok {
		return p, false, nil
	}
	parts := strings.Split(rest, ":")
	p = headerProperty{name: parts[0], form: "asRaw"}
	parts = parts[1:]
	if len(parts) > 0 && strings.HasPrefix(parts[0], "as") {
		p.form, parts = parts[0], parts[1:]
	}
	if len(parts) > 0 && parts[0] == "all" {
		p.all, parts = true, parts[1:]
	}
	if p.name == "" || len(parts) > 0 || strings.ContainsFunc(p.name, func(r rune) bool { return r <= ' ' || r > '~' }) {
		return p, true, invalidArguments("%q is not a header property", property)
	}
	name := strings.ToLower(p.name)
	var fields []string
	switch p.form {
	case "asRaw":
		return p, true, nil
	case "asText":
		fields = textFields
	case "asAddresses", "asGroupedAddresses":
		fields = addressFields
	case "asMessageIds":
		fields = idFields
	case "asDate":
		fields = dateFields
	case "asURLs":
		fields = urlFields
	default:
		return p, true, invalidArguments("%q: there is no form %s", property, p.form)
	}
	if !slices.Contains(fields, name) &&
		slices.Contains(slices.Concat(addressFields, idFields, dateFields, urlFields, textFields, otherFields), name) {
		return p, true, invalidArguments("%q: the field %s has no form %s", property, p.name, p.form)
	}
	return p, true, nil
}

// value gives the property from a header: the last field with the name, or all of them.
func (p headerProperty) value(h message.Header) any {
	fields := h.All(p.name)
	if p.all {
		list := make([]any, len(fields))
		for i, f := range fields {
			list[i] = formatField(f, p.form)
		}
		return list
	}
	if len(fields) == 0 {
		return nil
	}
	return formatField(fields[len(fields)-1], p.form)
}

func formatField(f message.Field, form string) any {
	switch form {
	case "asText":
		return norm.NFC.String(message.DecodeWords(f.Value()))
	case "asAddresses":
		return addresses(message.ParseAddresses(f.Value()))
	case "asGroupedAddresses":
		groups := []object{}
		for _, g := range message.ParseGroups(f.Value()) {
			groups = append(groups, object{"name": g.Name, "addresses": addresses(g.Addresses)})
		}
		return groups
	case "asMessageIds":
		return orNull(message.ParseMessageIDs(f.Value()))
	case "asDate":
		if at, ok := message.ParseDate(f.Value()); ok {
			return at.Format("2006-01-02T15:04:05Z07:00")
		}
		return nil
	case "asURLs":
		var urls []string
		rest := f.Value()
		for {
			_, after, found := strings.Cut(rest, "<")
			url, next, closed := strings.Cut(after, ">")
			if !found || !closed {
				return orNull(urls)
			}
			urls, rest = append(urls, strings.TrimSpace(url)), next
		}
	}
	return rawValue(f)
}

// rawValue is everything after the colon, with the line breaks in it and not the last one.
func rawValue(f message.Field) string {
	_, value, _ := bytes.Cut(f.Raw, []byte(":"))
	return strings.ToValidUTF8(strings.TrimRight(string(value), "\r\n"), "�")
}

func orNull(list []string) any {
	if len(list) == 0 {
		return nil
	}
	return list
}

type emailAddress struct {
	Name  *string `json:"name"`
	Email string  `json:"email"`
}

func addresses(list []message.Address) []emailAddress {
	out := make([]emailAddress, len(list))
	for i, a := range list {
		out[i].Email = a.Email
		if a.Name != "" {
			out[i].Name = &a.Name
		}
	}
	return out
}

func addressesOrNull(list []message.Address) any {
	if len(list) == 0 {
		return nil
	}
	return addresses(list)
}
