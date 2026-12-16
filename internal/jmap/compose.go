// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

package jmap

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"mime"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/gsid-nl/misiv-server/internal/message"
)

// newEmail is a message that a client wrote, before it is made.
type newEmail struct {
	// fields is the header, without what is of the body.
	fields []field
	body   *newPart
}

type field struct{ name, value string }

// newPart is a part of it: one with parts, a text, or a blob.
type newPart struct {
	mediaType string
	params    map[string]string
	// fields are those besides Content-Type and Content-Transfer-Encoding.
	fields []field
	parts  []*newPart
	text   string
	blob   *blobRef
}

// fieldOf gives the header field of the properties that are one, and its form.
var fieldOf = map[string]headerProperty{
	"messageId": {name: "Message-ID", form: "asMessageIds"}, "inReplyTo": {name: "In-Reply-To", form: "asMessageIds"},
	"references": {name: "References", form: "asMessageIds"}, "sender": {name: "Sender", form: "asAddresses"},
	"from": {name: "From", form: "asAddresses"}, "to": {name: "To", form: "asAddresses"}, "cc": {name: "Cc", form: "asAddresses"},
	"bcc": {name: "Bcc", form: "asAddresses"}, "replyTo": {name: "Reply-To", form: "asAddresses"},
	"subject": {name: "Subject", form: "asText"}, "sentAt": {name: "Date", form: "asDate"},
}

// fieldOrder is how people are used to see a header. Others come after these.
var fieldOrder = []string{"date", "from", "sender", "reply-to", "to", "cc", "bcc", "subject", "message-id", "in-reply-to", "references"}

// parseNewEmail reads the properties of a new Email that are in the message itself. The
// error tells which property is wrong.
func parseNewEmail(properties map[string]json.RawMessage, domain string, now time.Time) (*newEmail, *setError) {
	e := &newEmail{}
	var bodies struct {
		structure               json.RawMessage
		text, html, attachments []json.RawMessage
		values                  map[string]bodyValue
	}
	for _, name := range slices.Sorted(maps.Keys(properties)) {
		value := properties[name]
		var err error
		switch name {
		case "bodyStructure":
			bodies.structure = value
		case "textBody":
			err = json.Unmarshal(value, &bodies.text)
		case "htmlBody":
			err = json.Unmarshal(value, &bodies.html)
		case "attachments":
			err = json.Unmarshal(value, &bodies.attachments)
		case "bodyValues":
			err = json.Unmarshal(value, &bodies.values)
		default:
			p, isHeader, invalid := parseHeaderProperty(name)
			if known, ok := fieldOf[name]; ok {
				p, isHeader = known, true
			}
			if !isHeader || invalid != nil || strings.HasPrefix(strings.ToLower(p.name), "content-") {
				return nil, invalidProperty(name, "It cannot be set.")
			}
			if isNull(value) {
				continue
			}
			if slices.ContainsFunc(e.fields, func(f field) bool { return strings.EqualFold(f.name, p.name) }) {
				return nil, invalidProperty(name, "The field %s is given twice.", p.name)
			}
			var fields []field
			fields, err = p.fields(value)
			e.fields = append(e.fields, fields...)
		}
		if err != nil {
			return nil, propertyError(name, err)
		}
	}
	has := func(name string) bool {
		return slices.ContainsFunc(e.fields, func(f field) bool { return strings.EqualFold(f.name, name) })
	}
	if !has("Message-ID") {
		e.fields = append(e.fields, field{"Message-ID", " <" + strings.ToLower(rand.Text()) + "@" + domain + ">"})
	}
	if !has("Date") {
		e.fields = append(e.fields, field{"Date", " " + now.Format(time.RFC1123Z)})
	}
	slices.SortStableFunc(e.fields, func(a, b field) int {
		at := func(f field) int {
			if i := slices.Index(fieldOrder, strings.ToLower(f.name)); i >= 0 {
				return i
			}
			return len(fieldOrder)
		}
		return at(a) - at(b)
	})

	for id, v := range bodies.values {
		if v.IsEncodingProblem || v.IsTruncated {
			return nil, invalidProperty("bodyValues", "The value of %s is not whole.", id)
		}
	}
	if !isNull(bodies.structure) {
		if bodies.text != nil || bodies.html != nil || bodies.attachments != nil {
			return nil, invalidProperty("bodyStructure", "It cannot be there together with textBody, htmlBody or attachments.")
		}
		var err error
		if e.body, err = parseNewPart(bodies.structure, bodies.values, 0); err != nil {
			return nil, propertyError("bodyStructure", err)
		}
		for _, f := range e.body.fields {
			if has(f.name) {
				return nil, invalidProperty("bodyStructure", "The field %s is given twice.", f.name)
			}
		}
		return e, nil
	}

	// The usual structure: the text in two forms, the images in the HTML, the files.
	one := func(name, mediaType string, list []json.RawMessage) (*newPart, *setError) {
		if len(list) == 0 {
			return nil, nil
		}
		if len(list) > 1 {
			return nil, invalidProperty(name, "It must have one part.")
		}
		p, err := parseNewPart(list[0], bodies.values, 0)
		if err != nil {
			return nil, propertyError(name, err)
		}
		if p.mediaType != mediaType {
			return nil, invalidProperty(name, "The part must be %s.", mediaType)
		}
		return p, nil
	}
	text, failed := one("textBody", "text/plain", bodies.text)
	if failed != nil {
		return nil, failed
	}
	html, failed := one("htmlBody", "text/html", bodies.html)
	if failed != nil {
		return nil, failed
	}
	var inline, files []*newPart
	for _, raw := range bodies.attachments {
		p, err := parseNewPart(raw, bodies.values, 0)
		if err != nil {
			return nil, propertyError("attachments", err)
		}
		field := func(name string) string {
			for _, f := range p.fields {
				if f.name == name {
					return f.value
				}
			}
			return ""
		}
		disposition := field("Content-Disposition")
		if disposition == "" {
			p.fields = append(p.fields, field2("Content-Disposition", "attachment"))
		}
		if html != nil && field("Content-ID") != "" && strings.HasPrefix(disposition, " inline") {
			inline = append(inline, p)
		} else {
			files = append(files, p)
		}
	}
	group := func(mediaType string, parts ...*newPart) *newPart {
		return &newPart{mediaType: mediaType, parts: parts}
	}
	if len(inline) > 0 {
		html = group("multipart/related", append([]*newPart{html}, inline...)...)
	}
	switch {
	case text != nil && html != nil:
		e.body = group("multipart/alternative", text, html)
	case html != nil:
		e.body = html
	case text != nil:
		e.body = text
	case len(files) == 1:
		e.body, files = files[0], nil
	default:
		e.body = &newPart{mediaType: "text/plain"}
		if len(files) > 0 {
			e.body = nil
		}
	}
	if len(files) > 0 {
		parts := files
		if e.body != nil {
			parts = append([]*newPart{e.body}, files...)
		}
		e.body = group("multipart/mixed", parts...)
	}
	return e, nil
}

func field2(name, value string) field { return field{name, " " + value} }

// parseNewPart reads an EmailBodyPart.
func parseNewPart(raw json.RawMessage, values map[string]bodyValue, depth int) (*newPart, error) {
	var properties map[string]json.RawMessage
	if err := json.Unmarshal(raw, &properties); err != nil || properties == nil {
		return nil, fmt.Errorf("a part is not an object")
	}
	if depth > 20 {
		return nil, fmt.Errorf("the parts are too deep in each other")
	}
	p := &newPart{params: map[string]string{}}
	var partID, blobID, charset, disposition, name, cid, location *string
	var language []string
	var children []json.RawMessage
	for key, value := range properties {
		to := map[string]any{
			"partId": &partID, "blobId": &blobID, "type": &p.mediaType, "charset": &charset, "disposition": &disposition, "name": &name,
			"cid": &cid, "location": &location, "language": &language, "subParts": &children, "size": new(*int64),
		}[key]
		if to != nil {
			if err := json.Unmarshal(value, to); err != nil {
				return nil, fmt.Errorf("%s has the wrong type", key)
			}
			continue
		}
		h, isHeader, err := parseHeaderProperty(key)
		if err != nil || !isHeader || strings.EqualFold(h.name, "Content-Transfer-Encoding") {
			return nil, fmt.Errorf("a part cannot have %s", key)
		}
		if isNull(value) {
			continue
		}
		fields, err := h.fields(value)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", key, err)
		}
		p.fields = append(p.fields, fields...)
	}
	add := func(name, value string) { p.fields = append(p.fields, field2(name, value)) }
	p.mediaType = strings.ToLower(p.mediaType)
	if p.mediaType == "" {
		p.mediaType = "text/plain"
		if len(children) > 0 {
			p.mediaType = "multipart/mixed"
		}
	}
	main, sub, ok := strings.Cut(p.mediaType, "/")
	if !ok || mime.FormatMediaType(p.mediaType, nil) == "" || main == "" || sub == "" {
		return nil, fmt.Errorf("%q is not a media type", p.mediaType)
	}
	if disposition != nil && *disposition != "" {
		params := map[string]string{}
		if name != nil && *name != "" {
			params["filename"] = *name
		}
		value := mime.FormatMediaType(strings.ToLower(*disposition), params)
		if value == "" {
			return nil, fmt.Errorf("the disposition or the name is not valid")
		}
		add("Content-Disposition", value)
	} else if name != nil && *name != "" {
		p.params["name"] = *name
	}
	if cid != nil && *cid != "" {
		ids, err := formatMessageIDs([]string{*cid})
		if err != nil {
			return nil, err
		}
		add("Content-ID", ids)
	}
	if location != nil && *location != "" {
		add("Content-Location", *location)
	}
	if len(language) > 0 {
		add("Content-Language", strings.Join(language, ", "))
	}
	for _, f := range p.fields {
		if strings.ContainsAny(strings.ReplaceAll(f.value, "\r\n ", ""), "\r\n\x00") {
			return nil, fmt.Errorf("the field %s has a line break", f.name)
		}
	}

	if main == "multipart" {
		if partID != nil || blobID != nil || len(children) == 0 {
			return nil, fmt.Errorf("a multipart must have subParts, and no partId or blobId")
		}
		for _, child := range children {
			part, err := parseNewPart(child, values, depth+1)
			if err != nil {
				return nil, err
			}
			p.parts = append(p.parts, part)
		}
		return p, nil
	}
	switch {
	case len(children) > 0:
		return nil, fmt.Errorf("only a multipart has subParts")
	case (partID == nil) == (blobID == nil):
		return nil, fmt.Errorf("a part must have a partId or a blobId, and not both")
	case blobID != nil:
		ref, ok := parseBlobID(*blobID)
		if !ok {
			return nil, &blobMissing{*blobID}
		}
		p.blob = &ref
		if charset != nil && *charset != "" {
			p.params["charset"] = *charset
		}
	default:
		value, ok := values[*partID]
		if !ok || main != "text" {
			return nil, fmt.Errorf("the part %q must have a text in bodyValues", *partID)
		}
		if charset != nil {
			return nil, fmt.Errorf("a part with a partId cannot have a charset")
		}
		p.text = value.Value
		p.params["charset"] = "utf-8"
	}
	if mime.FormatMediaType(p.mediaType, p.params) == "" {
		return nil, fmt.Errorf("the name or the charset of a part is not valid")
	}
	return p, nil
}

// blobMissing: a blob that a new message needs is not there.
type blobMissing struct{ id string }

func (b *blobMissing) Error() string { return "there is no blob " + b.id }

func propertyError(name string, err error) *setError {
	var missing *blobMissing
	if errors.As(err, &missing) {
		return &setError{Type: "blobNotFound", NotFound: []string{missing.id}}
	}
	return invalidProperty(name, "%v", err)
}

// fields reads the value of a header property.
func (p headerProperty) fields(raw json.RawMessage) ([]field, error) {
	list := []json.RawMessage{raw}
	if p.all {
		list = nil
		if err := json.Unmarshal(raw, &list); err != nil {
			return nil, fmt.Errorf("it must be an array")
		}
	}
	var fields []field
	for _, item := range list {
		value, err := p.parse(item)
		if err != nil {
			return nil, err
		}
		fields = append(fields, field{p.name, value})
	}
	return fields, nil
}

// parse gives the text of a field, with the space after the colon.
func (p headerProperty) parse(raw json.RawMessage) (string, error) {
	wrongType := fmt.Errorf("the value has the wrong type")
	switch p.form {
	case "asAddresses":
		var list []emailAddress
		if json.Unmarshal(raw, &list) != nil {
			return "", wrongType
		}
		value, err := formatAddresses(list)
		return " " + value, err
	case "asGroupedAddresses":
		var groups []struct {
			Name      *string        `json:"name"`
			Addresses []emailAddress `json:"addresses"`
		}
		if json.Unmarshal(raw, &groups) != nil {
			return "", wrongType
		}
		var all []string
		for _, g := range groups {
			value, err := formatAddresses(g.Addresses)
			if err != nil {
				return "", err
			}
			if g.Name != nil {
				value = message.FormatPhrase(*g.Name) + ": " + value + ";"
			}
			all = append(all, value)
		}
		return " " + strings.Join(all, ", "), nil
	case "asMessageIds":
		var ids []string
		if json.Unmarshal(raw, &ids) != nil {
			return "", wrongType
		}
		value, err := formatMessageIDs(ids)
		return " " + value, err
	case "asURLs":
		var urls []string
		if json.Unmarshal(raw, &urls) != nil {
			return "", wrongType
		}
		for i, url := range urls {
			if strings.ContainsFunc(url, func(r rune) bool { return r <= ' ' || r > '~' || r == '<' || r == '>' }) {
				return "", fmt.Errorf("%q is not a URL", url)
			}
			urls[i] = "<" + url + ">"
		}
		return " " + strings.Join(urls, ", "), nil
	}
	var text string
	if json.Unmarshal(raw, &text) != nil {
		return "", wrongType
	}
	switch p.form {
	case "asText":
		return " " + message.FormatText(text), nil
	case "asDate":
		at, err := time.Parse(time.RFC3339, text)
		if err != nil || at.Year() < 1900 || at.Year() > 9999 {
			return "", fmt.Errorf("%q is not a date", text)
		}
		return " " + at.Format(time.RFC1123Z), nil
	}
	for _, line := range strings.Split(text, "\r\n")[1:] {
		if !strings.HasPrefix(line, " ") && !strings.HasPrefix(line, "\t") || strings.TrimSpace(line) == "" {
			return "", fmt.Errorf("a line break must be followed by a space and text")
		}
	}
	if strings.ContainsAny(strings.ReplaceAll(text, "\r\n", ""), "\r\n\x00") || slices.ContainsFunc(strings.Split(text, "\r\n"), func(l string) bool { return len(l) > 900 }) {
		return "", fmt.Errorf("a loose line break, or a line that is too long")
	}
	return text, nil
}

func formatAddresses(list []emailAddress) (string, error) {
	out := make([]string, len(list))
	for i, a := range list {
		if a.Email == "" || len(a.Email) > 500 || !utf8.ValidString(a.Email) ||
			strings.ContainsFunc(a.Email, func(r rune) bool {
				return unicode.IsSpace(r) || unicode.IsControl(r) || strings.ContainsRune("<>,;", r)
			}) {
			return "", fmt.Errorf("%q is not an address", a.Email)
		}
		out[i] = a.Email
		if a.Name != nil && strings.TrimSpace(*a.Name) != "" {
			out[i] = message.FormatPhrase(*a.Name) + " <" + a.Email + ">"
		}
	}
	return strings.Join(out, ", "), nil
}

func formatMessageIDs(ids []string) (string, error) {
	out := make([]string, len(ids))
	for i, id := range ids {
		if id == "" || len(id) > 900 || strings.ContainsFunc(id, func(r rune) bool { return r <= ' ' || r == 127 || r == '<' || r == '>' }) {
			return "", fmt.Errorf("%q is not an ID", id)
		}
		out[i] = "<" + id + ">"
	}
	return strings.Join(out, " "), nil
}

// write makes the message.
func (e *newEmail) write(ctx context.Context, to io.Writer, open func(context.Context, blobRef) (*content, error)) error {
	w := bufio.NewWriterSize(to, 64<<10)
	for _, f := range e.fields {
		message.WriteField(w, f.name, f.value)
	}
	message.WriteField(w, "MIME-Version", " 1.0")
	if err := e.body.write(ctx, w, open); err != nil {
		return err
	}
	return w.Flush()
}

func (p *newPart) write(ctx context.Context, w *bufio.Writer, open func(context.Context, blobRef) (*content, error)) error {
	params := maps.Clone(p.params)
	if p.parts != nil {
		params = map[string]string{"boundary": "misiv-" + strings.ToLower(rand.Text())}
	}
	message.WriteField(w, "Content-Type", " "+mime.FormatMediaType(p.mediaType, params))
	for _, f := range p.fields {
		message.WriteField(w, f.name, f.value)
	}
	if p.parts != nil {
		w.WriteString("\r\n")
		for _, part := range p.parts {
			w.WriteString("--" + params["boundary"] + "\r\n")
			if err := part.write(ctx, w, open); err != nil {
				return err
			}
			w.WriteString("\r\n")
		}
		_, err := w.WriteString("--" + params["boundary"] + "--\r\n")
		return err
	}
	if p.blob == nil {
		return message.WriteText(w, p.text)
	}
	blob, err := open(ctx, *p.blob)
	if err != nil {
		if isNotFound(err) {
			return &blobMissing{p.blob.String()}
		}
		return err
	}
	defer blob.Close()
	if p.mediaType == "message/rfc822" {
		// The standard allows no other encoding for a message.
		message.WriteField(w, "Content-Transfer-Encoding", " 8bit")
		w.WriteString("\r\n")
		return message.Normalize(w, blob)
	}
	message.WriteField(w, "Content-Transfer-Encoding", " base64")
	w.WriteString("\r\n")
	return message.WriteBase64(w, blob)
}
