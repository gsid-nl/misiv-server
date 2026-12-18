// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

package jmap

import (
	"context"
	"io"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/gsid-nl/misiv-server/internal/blob"
	"github.com/gsid-nl/misiv-server/internal/message"
	"github.com/gsid-nl/misiv-server/internal/store"
)

// The properties of an email: those of the server, those of its header, and those of its
// body. The ones after them are not given without asking.
var (
	metadataProperties = []string{"id", "blobId", "threadId", "mailboxIds", "keywords", "size", "receivedAt"}
	fieldProperties    = []string{"messageId", "inReplyTo", "references", "sender", "from", "to", "cc", "bcc", "replyTo", "subject", "sentAt"}
	bodyProperties     = []string{"hasAttachment", "preview", "bodyValues", "textBody", "htmlBody", "attachments"}
	otherProperties    = []string{"bodyStructure", "headers"}

	partProperties      = []string{"partId", "blobId", "size", "name", "type", "charset", "disposition", "cid", "language", "location"}
	otherPartProperties = []string{"subParts", "headers"}
)

const (
	// maxBodyValue is the most of one text that is given in an Email. All of it can be
	// downloaded.
	maxBodyValue = 10 << 20
	// maxBodyValues is for all texts in one answer.
	maxBodyValues = 64 << 20
)

// bodyArgs say what to show of an email, for Email/get and Email/parse.
type bodyArgs struct {
	Properties          *[]string `json:"properties"`
	BodyProperties      *[]string `json:"bodyProperties"`
	FetchTextBodyValues bool      `json:"fetchTextBodyValues"`
	FetchHTMLBodyValues bool      `json:"fetchHTMLBodyValues"`
	FetchAllBodyValues  bool      `json:"fetchAllBodyValues"`
	MaxBodyValueBytes   int       `json:"maxBodyValueBytes"`
}

// view is bodyArgs once they are checked.
type view struct {
	bodyArgs
	email, part []string
	headers     map[string]headerProperty // of both
	// content tells whether anything that is in the message itself is asked for.
	content bool
	// left is how much more text fits in the answer.
	left int
}

// view checks the arguments. standard are the properties when none are asked for, and more
// are those that can be asked for besides.
func (args bodyArgs) view(standard, more []string) (*view, error) {
	if args.MaxBodyValueBytes < 0 {
		return nil, invalidArguments("maxBodyValueBytes is below 0")
	}
	v := &view{bodyArgs: args, headers: map[string]headerProperty{}, email: standard, part: partProperties, left: maxBodyValues}
	check := func(asked *[]string, known []string, to *[]string) error {
		if asked == nil {
			return nil
		}
		*to = nil
		for _, name := range *asked {
			p, isHeader, err := parseHeaderProperty(name)
			if err != nil {
				return err
			}
			if isHeader {
				v.headers[name] = p
			} else if !slices.Contains(known, name) {
				return invalidArguments("there is no property %q", name)
			}
			if !slices.Contains(*to, name) {
				*to = append(*to, name)
			}
		}
		return nil
	}
	if err := check(args.Properties, slices.Concat(standard, more, otherProperties), &v.email); err != nil {
		return nil, err
	}
	if err := check(args.BodyProperties, slices.Concat(partProperties, otherPartProperties), &v.part); err != nil {
		return nil, err
	}
	v.content = slices.ContainsFunc(v.email, func(p string) bool { return !slices.Contains(metadataProperties, p) })
	return v, nil
}

func emailGet(ctx context.Context, c *call) (any, error) {
	var args struct {
		accountArgs
		IDs *[]string `json:"ids"`
		bodyArgs
	}
	if err := c.decode(&args); err != nil {
		return nil, err
	}
	v, err := args.view(slices.Concat(metadataProperties, fieldProperties, bodyProperties), nil)
	if err != nil {
		return nil, err
	}
	if !slices.Contains(v.email, "id") {
		v.email = append([]string{"id"}, v.email...)
	}
	var state store.State
	var ids []string
	var emails map[uint64]store.Email
	if args.IDs != nil {
		if ids, err = uniqueIDs(*args.IDs); err != nil {
			return nil, err
		}
		state, emails, err = c.h.Store.EmailsNow(ctx, c.user.Account, numbers(emailPrefix, ids), v.content)
	} else {
		// The state comes first: what is new after that is for the next time.
		if state, err = c.h.Store.State(ctx, c.user.Account); err != nil {
			return nil, err
		}
		var all store.Result
		if all, err = c.h.Store.Query(ctx, c.user.Account, store.Query{Limit: maxObjectsInGet + 1}); err != nil {
			return nil, err
		}
		if ids, err = uniqueIDs(formatIDs(emailPrefix, all.IDs)); err != nil {
			return nil, err
		}
		emails, err = c.h.Store.Emails(ctx, c.user.Account, all.IDs, v.content)
	}
	if err != nil {
		return nil, err
	}
	// What the database does not have is read from the messages, which are looked up together.
	var blobs *store.BlobBatch
	if v.content {
		list := make([]blob.ID, 0, len(emails))
		for _, e := range emails {
			list = append(list, e.Blob.ID)
		}
		blobs = c.h.Store.OpenBlobs(list)
		defer blobs.Close()
	}
	return c.get(state, ids, func(id string) (object, error) {
		number, _ := parseID(emailPrefix, id)
		e, ok := emails[number]
		if !ok {
			return nil, nil
		}
		o := make(object, len(v.email))
		for _, p := range v.email {
			switch p {
			case "id":
				o[p] = id
			case "blobId":
				o[p] = blobRef{id: e.Blob.ID}.String()
			case "threadId":
				o[p] = formatID(threadPrefix, e.Thread)
			case "mailboxIds":
				in := make(map[string]bool, len(e.Mailboxes))
				for _, m := range e.Mailboxes {
					in[formatID(mailboxPrefix, m)] = true
				}
				o[p] = in
			case "keywords":
				o[p] = keywords(e.Message)
			case "size":
				o[p] = e.Blob.Size
			case "receivedAt":
				o[p] = e.ReceivedAt.UTC().Format("2006-01-02T15:04:05.999Z")
			}
		}
		if !v.content {
			return o, nil
		}
		return o, c.showContent(ctx, v, o, blobRef{id: e.Blob.ID}, e.Content, blobs)
	})
}

var flagKeywords = []struct {
	flag    store.Flags
	keyword string
}{{store.Seen, "$seen"}, {store.Answered, "$answered"}, {store.Flagged, "$flagged"}, {store.Draft, "$draft"}}

func keywords(m store.Message) map[string]bool {
	all := make(map[string]bool, len(m.Keywords)+1)
	for _, k := range m.Keywords {
		all[k] = true
	}
	for _, f := range flagKeywords {
		if m.Flags&f.flag != 0 {
			all[f.keyword] = true
		}
	}
	return all
}

// showContent adds the properties that are in the message itself. ref is the blob of the
// message, which is only opened when the database does not have what is asked for.
func (c *call) showContent(ctx context.Context, v *view, o object, ref blobRef, m *message.Content, blobs *store.BlobBatch) error {
	s := &shown{ctx: ctx, c: c, view: v, ref: ref, message: m, blobs: blobs}
	defer s.close()
	var err error
	for _, p := range v.email {
		switch p {
		case "messageId":
			o[p] = orNull(m.MessageID)
		case "inReplyTo":
			o[p] = orNull(m.InReplyTo)
		case "references":
			o[p] = orNull(m.References)
		case "sender":
			o[p] = addressesOrNull(m.Sender)
		case "from":
			o[p] = addressesOrNull(m.From)
		case "to":
			o[p] = addressesOrNull(m.To)
		case "cc":
			o[p] = addressesOrNull(m.Cc)
		case "bcc":
			o[p] = addressesOrNull(m.Bcc)
		case "replyTo":
			o[p] = addressesOrNull(m.ReplyTo)
		case "subject":
			o[p] = m.Subject
		case "sentAt":
			o[p] = nullable(m.SentAt)
		case "hasAttachment":
			o[p] = m.HasAttachment()
		case "preview":
			o[p] = m.Preview
		case "bodyValues":
			o[p], err = s.values()
		case "textBody", "htmlBody", "attachments":
			text, html, attachments := m.Bodies()
			parts := map[string][]*message.Part{"textBody": text, "htmlBody": html, "attachments": attachments}[p]
			list := make([]object, len(parts))
			for i, part := range parts {
				if list[i], err = s.part(part, false); err != nil {
					return err
				}
			}
			o[p] = list
		case "bodyStructure":
			o[p], err = s.part(m.Body, true)
		case "headers":
			o[p], err = s.allFields(m.Body)
		default:
			if property, ok := v.headers[p]; ok {
				var h message.Header
				h, err = s.header(m.Body)
				o[p] = property.value(h)
			}
		}
		if err != nil {
			return err
		}
	}
	return nil
}

// shown is a message while it is shown.
type shown struct {
	ctx     context.Context
	c       *call
	view    *view
	ref     blobRef
	message *message.Content
	// blobs opens the message, nil for one at a time.
	blobs *store.BlobBatch

	blob    *content
	partIDs map[*message.Part]string
	headers map[*message.Part]message.Header
}

func (s *shown) close() {
	if s.blob != nil {
		s.blob.Close()
	}
}

// read gives some bytes of the message.
func (s *shown) read(start, end int64) (io.Reader, error) {
	if s.blob == nil {
		var file blob.File
		var err error
		if s.blobs != nil {
			file, err = s.blobs.Open(s.ctx, s.ref.id)
		} else {
			file, err = s.c.h.Store.OpenKnownBlob(s.ctx, s.ref.id)
		}
		if err != nil {
			return nil, err
		}
		if s.blob, err = openContent(file, s.ref); err != nil {
			return nil, err
		}
	}
	return message.Section(s.blob.Reader.(io.ReaderAt), start, end)
}

func (s *shown) header(p *message.Part) (message.Header, error) {
	if h, ok := s.headers[p]; ok {
		return h, nil
	}
	r, err := s.read(p.Header, p.Start)
	if err != nil {
		return nil, err
	}
	h, err := message.ParseHeader(r)
	if s.headers == nil {
		s.headers = map[*message.Part]message.Header{}
	}
	s.headers[p] = h
	return h, err
}

func (s *shown) allFields(p *message.Part) (any, error) {
	h, err := s.header(p)
	list := make([]object, len(h))
	for i, f := range h {
		list[i] = object{"name": f.Name, "value": rawValue(f)}
	}
	return list, err
}

// partID gives the number of a part, counted from the top of the message.
func (s *shown) partID(p *message.Part) string {
	if s.partIDs == nil {
		s.partIDs = map[*message.Part]string{}
		for part := range leaves(s.message.Body) {
			s.partIDs[part] = strconv.Itoa(len(s.partIDs) + 1)
		}
	}
	return s.partIDs[p]
}

// leaves gives the parts of a message that are not a multipart.
func leaves(p *message.Part) func(yield func(*message.Part) bool) {
	var walk func(p *message.Part, yield func(*message.Part) bool) bool
	walk = func(p *message.Part, yield func(*message.Part) bool) bool {
		if !p.Multipart() {
			return yield(p)
		}
		for _, child := range p.Parts {
			if !walk(child, yield) {
				return false
			}
		}
		return true
	}
	return func(yield func(*message.Part) bool) { walk(p, yield) }
}

// part shows a part, and with structure also the parts in it.
func (s *shown) part(p *message.Part, structure bool) (object, error) {
	o := make(object, len(s.view.part)+1)
	var err error
	for _, name := range s.view.part {
		switch name {
		case "partId":
			o[name] = nullable(s.partID(p))
		case "blobId":
			o[name] = nil
			if !p.Multipart() {
				o[name] = partBlob(s.ref, p).String()
			}
		case "size":
			o[name] = p.Size
		case "name":
			o[name] = nullable(p.Name())
		case "type":
			o[name] = p.Type
		case "charset":
			o[name] = nullable(p.Charset())
			if p.Charset() == "" && strings.HasPrefix(p.Type, "text/") {
				o[name] = "us-ascii"
			}
		case "disposition":
			o[name] = nullable(p.Disposition)
		case "cid":
			o[name] = nullable(p.ID)
		case "language":
			o[name] = orNull(p.Language)
		case "location":
			o[name] = nullable(p.Location)
		case "headers":
			o[name], err = s.allFields(p)
		case "subParts":
		default:
			if property, ok := s.view.headers[name]; ok {
				var h message.Header
				h, err = s.header(p)
				o[name] = property.value(h)
			}
		}
		if err != nil {
			return nil, err
		}
	}
	if structure && p.Multipart() {
		children := make([]object, len(p.Parts))
		for i, child := range p.Parts {
			if children[i], err = s.part(child, true); err != nil {
				return nil, err
			}
		}
		o["subParts"] = children
	}
	return o, nil
}

type bodyValue struct {
	Value             string `json:"value"`
	IsEncodingProblem bool   `json:"isEncodingProblem"`
	IsTruncated       bool   `json:"isTruncated"`
}

// values gives the texts that were asked for, by the ID of their part.
func (s *shown) values() (any, error) {
	text, html, _ := s.message.Bodies()
	var parts []*message.Part
	if s.view.FetchAllBodyValues {
		parts = slices.Collect(leaves(s.message.Body))
	} else {
		if s.view.FetchTextBodyValues {
			parts = text
		}
		if s.view.FetchHTMLBodyValues {
			parts = slices.Concat(parts, html)
		}
	}
	values := map[string]bodyValue{}
	for _, p := range parts {
		id := s.partID(p)
		if _, done := values[id]; done || !strings.HasPrefix(p.Type, "text/") {
			continue
		}
		v, err := s.value(p)
		if err != nil {
			return nil, err
		}
		if s.view.left -= len(v.Value); s.view.left < 0 {
			return nil, &methodError{"requestTooLarge", "The texts are too large together. Ask for fewer emails, or use maxBodyValueBytes."}
		}
		values[id] = v
	}
	return values, nil
}

func (s *shown) value(p *message.Part) (bodyValue, error) {
	limit := maxBodyValue
	if n := s.view.MaxBodyValueBytes; n > 0 {
		limit = min(limit, n)
	}
	r, err := s.read(p.Start, p.End)
	if err != nil {
		return bodyValue{}, err
	}
	// A character takes at most four bytes before and at least one after it is decoded.
	most := int64(limit)*4 + 64
	raw, err := io.ReadAll(io.LimitReader(message.Decode(r, p.Encoding), most))
	if err != nil {
		return bodyValue{}, err
	}
	text, ok := message.DecodeText(raw, p.Charset())
	v := bodyValue{Value: strings.ReplaceAll(text, "\r\n", "\n"), IsEncodingProblem: !ok}
	if len(v.Value) > limit {
		v.Value, v.IsTruncated = truncate(v.Value, limit, p.Type == "text/html"), true
		if int64(len(raw)) == most {
			// The end of what was read can be half a character.
			v.IsEncodingProblem = strings.ContainsRune(v.Value, utf8.RuneError)
		}
	}
	return v, nil
}

// truncate cuts a text between two characters, and HTML not inside a tag.
func truncate(s string, limit int, isHTML bool) string {
	for limit > 0 && !utf8.RuneStart(s[limit]) {
		limit--
	}
	s = s[:limit]
	if tag := strings.LastIndexByte(s, '<'); isHTML && tag > strings.LastIndexByte(s, '>') {
		s = s[:tag]
	}
	return s
}

// parseTime reads a date of a client.
func parseTime(s string) (time.Time, error) {
	at, err := time.Parse(time.RFC3339, s)
	if err != nil || at.Year() < 1000 || at.Year() > 9999 {
		return time.Time{}, invalidArguments("%q is not a date", s)
	}
	return at.UTC(), nil
}
