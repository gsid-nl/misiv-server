// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"strings"
	"time"

	"github.com/gsid-nl/misiv-server/internal/blob"
	"github.com/gsid-nl/misiv-server/internal/message"
)

// What a message says about itself is kept with its blob.
const contentColumns = "content_version, content, sent_at, has_attachment, subject, from_text, to_text, cc_text, bcc_text"

// contentValues gives the values of contentColumns.
func contentValues(c *message.Content) ([]any, error) {
	details, err := json.Marshal(c)
	if err != nil {
		return nil, err
	}
	var sentAt sql.NullTime
	if at, err := time.Parse(time.RFC3339, c.SentAt); err == nil && at.UTC().Year() >= 1000 && at.UTC().Year() <= 9999 {
		sentAt = sql.NullTime{Time: at.UTC(), Valid: true}
	}
	subject := ""
	if c.Subject != nil {
		subject = *c.Subject
	}
	return []any{
		message.ContentVersion, details, sentAt, c.HasAttachment(), searchText(subject, 1000),
		searchText(addressText(c.From), 1000), searchText(addressText(c.To), 10000),
		searchText(addressText(c.Cc), 10000), searchText(addressText(c.Bcc), 10000),
	}, nil
}

func addressText(list []message.Address) string {
	var b strings.Builder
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
	return b.String()
}

// searchText makes a text fit for a column of limit characters.
func searchText(s string, limit int) string {
	s = strings.ReplaceAll(strings.ToValidUTF8(s, "�"), "\x00", "")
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
	if version == message.ContentVersion {
		c := &message.Content{}
		if err := json.Unmarshal(stored, c); err == nil {
			return c, nil
		}
	}
	f, err := s.openBlob(ctx, id)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	c, err := message.Parse(f)
	if err != nil {
		return nil, err
	}
	values, err := contentValues(c)
	if err != nil {
		return nil, err
	}
	_, err = s.db.ExecContext(ctx, `UPDATE blobs SET content_version = ?, content = ?, sent_at = ?, has_attachment = ?,
		subject = ?, from_text = ?, to_text = ?, cc_text = ?, bcc_text = ? WHERE hash = ?`, append(values, id[:])...)
	return c, err
}
