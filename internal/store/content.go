// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode"

	"golang.org/x/text/unicode/norm"

	"github.com/gsid-nl/misiv-server/internal/blob"
	"github.com/gsid-nl/misiv-server/internal/group"
	"github.com/gsid-nl/misiv-server/internal/message"
)

// textColumns are what a message says about itself as the database searches and sorts it.
// The rest of that is with its blob.
var textColumns = []string{"sent_at", "has_attachment", "subject_text", "base_subject", "from_text", "to_text", "cc_text", "bcc_text", "reply_ids"}

// textValues gives the values of textColumns.
func textValues(c *message.Content) []any {
	var sentAt sql.NullTime
	if at, err := time.Parse(time.RFC3339, c.SentAt); err == nil && at.UTC().Year() >= 1000 && at.UTC().Year() <= 9999 {
		sentAt = sql.NullTime{Time: at.UTC(), Valid: true}
	}
	subject := ""
	if c.Subject != nil {
		subject = *c.Subject
	}
	return []any{
		sentAt, c.HasAttachment(), searchText(subject, 1000), searchText(message.BaseSubject(subject), 200),
		searchText(addressText(c, "from"), 1000), searchText(addressText(c, "to"), 10000),
		searchText(addressText(c, "cc"), 10000), searchText(addressText(c, "bcc"), 10000), replyIDs(c),
	}
}

// addressText gives the text of a field with addresses, with the names of its groups.
func addressText(c *message.Content, field string) string {
	var b strings.Builder
	add := func(list []message.Address) {
		for i, a := range list {
			if i > 0 {
				b.WriteString(", ")
			}
			if a.Name == "" {
				b.WriteString(a.Email)
			} else {
				b.WriteString(a.Name + " <" + a.Email + ">")
			}
		}
	}
	groups, grouped := c.Groups[field]
	if !grouped {
		add(addressesIn(c, field))
	}
	for i, g := range groups {
		if i > 0 {
			b.WriteString(", ")
		}
		if g.Name != nil {
			b.WriteString(*g.Name + ": ")
		}
		add(g.Addresses)
		if g.Name != nil {
			b.WriteString(";")
		}
	}
	return b.String()
}

// addressesIn gives the addresses in a field, nil when the message does not have it.
func addressesIn(c *message.Content, field string) []message.Address {
	switch field {
	case "from":
		return c.From
	case "sender":
		return c.Sender
	case "reply-to":
		return c.ReplyTo
	case "to":
		return c.To
	case "cc":
		return c.Cc
	case "bcc":
		return c.Bcc
	}
	return nil
}

// Fold gives a text without capitals and accents: two texts that are the same after it are
// the same to somebody who searches.
func Fold(s string) string {
	ascii := true
	for i := range len(s) {
		if s[i] >= 128 {
			ascii = false
			break
		}
	}
	if ascii {
		return strings.ToLower(s)
	}
	return strings.Map(func(r rune) rune {
		if unicode.Is(unicode.Mn, r) {
			return -1
		}
		return unicode.ToLower(r)
	}, norm.NFKD.String(s))
}

// searchText makes a text fit for a column of limit characters.
func searchText(s string, limit int) string {
	s = Fold(strings.ReplaceAll(strings.ToValidUTF8(s, "�"), "\x00", ""))
	count := 0
	for i := range s {
		if count == limit {
			return s[:i]
		}
		count++
	}
	return s
}

// content gives what a message says about itself. stored and version are what the database
// has, which is read again from the message when an older server wrote it.
func (s *Store) content(ctx context.Context, id blob.ID, version int, stored []byte) (*message.Content, error) {
	c, fresh, err := s.readContent(ctx, id, version, stored)
	if err != nil || fresh {
		return c, err
	}
	details, err := json.Marshal(c)
	if err != nil {
		return nil, err
	}
	// The messages first: when that fails, the blob still has the old version and it is done
	// again.
	if _, err := s.exec(ctx, "UPDATE messages SET "+strings.Join(textColumns, " = ?, ")+" = ? WHERE blob_hash = ?",
		append(textValues(c), id[:])...); err != nil {
		return nil, err
	}
	_, err = s.exec(ctx, "UPDATE blobs SET content_version = ?, content = ? WHERE hash = ?", message.ContentVersion, details, id[:])
	return c, err
}

// readContent does the same without changing the database. fresh tells that stored was good.
func (s *Store) readContent(ctx context.Context, id blob.ID, version int, stored []byte) (c *message.Content, fresh bool, err error) {
	if version == message.ContentVersion {
		c := &message.Content{}
		if err := json.Unmarshal(stored, c); err == nil {
			return c, true, nil
		}
	}
	f, err := s.OpenKnownBlob(ctx, id)
	if err != nil {
		return nil, false, err
	}
	defer f.Close()
	c, err = message.Parse(f)
	return c, false, err
}

// contentWork is the name in finished_work of reading all messages with this version.
const contentWork = "read messages"

// ReadOldMessages reads the messages again that an older server stored, so they can be
// found by what this one looks for. It goes on where it was when after is the ID it gave
// the last time, and done tells that there are none left.
func (s *Store) ReadOldMessages(ctx context.Context, after blob.ID) (last blob.ID, done bool, err error) {
	var version int
	err = s.db.QueryRowContext(ctx, "SELECT version FROM finished_work WHERE name = ?", contentWork).Scan(&version)
	if err != nil && !errors.Is(err, sql.ErrNoRows) || version >= message.ContentVersion {
		return after, err == nil, err
	}
	rows, err := s.db.QueryContext(ctx, `SELECT b.hash FROM blobs b WHERE b.hash > ? AND b.content_version < ?
		AND EXISTS (SELECT 1 FROM messages m WHERE m.blob_hash = b.hash) ORDER BY b.hash LIMIT 100`, after[:], message.ContentVersion)
	if err != nil {
		return after, false, err
	}
	var ids []blob.ID
	if err := scanAll(rows, func() error {
		var hash []byte
		if err := rows.Scan(&hash); err != nil {
			return err
		}
		ids = append(ids, blob.ID(hash))
		return nil
	}); err != nil {
		return after, false, err
	}
	for _, id := range ids {
		err := group.Try(func() error {
			_, err := s.content(ctx, id, 0, nil)
			return err
		})
		if crash := (*group.Crash)(nil); errors.As(err, &crash) {
			return id, false, fmt.Errorf("message %s: %w", id, err)
		}
		if err != nil && !errors.Is(err, blob.ErrNotFound) {
			return after, false, err
		}
		after = id
	}
	if len(ids) > 0 {
		return after, false, nil
	}
	_, err = s.exec(ctx, "INSERT INTO finished_work (name, version) VALUES (?, ?)"+s.dialect.OnDuplicate("name", "version = VALUES(version)"),
		contentWork, message.ContentVersion)
	return after, err == nil, err
}
