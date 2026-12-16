// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

package store

import (
	"cmp"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/binary"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/gsid-nl/misiv-server/internal/group"
	"github.com/gsid-nl/misiv-server/internal/message"
	"github.com/gsid-nl/misiv-server/internal/uidset"
)

// Facts are what a mailbox can be sorted by. The texts are without capitals and accents.
type Facts struct {
	UID uint32
	// Received and Sent are in milliseconds. Sent is Received for a message without a date.
	Received, Sent, Size int64
	Subject              string
	// From, To and Cc are the start of the field, as "name <address>, address".
	From, To, Cc string
	// ReplyIDs are hashes of message IDs: first its own, or 0 when it has none, and then of those it
	// answers, the closest one last.
	ReplyIDs []uint64
}

// Fact says which of the Facts are needed. Received is always there.
type Fact int

// These can be combined.
const (
	FactSent Fact = 1 << iota
	FactSize
	FactSubject
	FactFrom
	FactTo
	FactCc
	FactReplyIDs
)

// factColumns are the columns of messages for each Fact, in the order of those.
var factColumns = []string{"m.sent_at", "m.size", "m.subject_text", "LEFT(m.from_text, 300)", "LEFT(m.to_text, 300)", "LEFT(m.cc_text, 300)", "m.reply_ids"}

// factsAtOnce is how many messages are read in one go, and factsTogether how many times that happens
// at the same time: it is the most work for a mailbox with many messages, for the database and here.
const factsAtOnce, factsTogether = 20_000, 5

// MailboxFacts gives something of the messages of a mailbox that are in uids, also of those with
// \Deleted, in the order of the UIDs.
func (s *Store) MailboxFacts(ctx context.Context, account, mailbox uint64, uids uidset.Set, what Fact) ([]Facts, error) {
	if len(uids) == 0 {
		return nil, nil
	}
	parts := slices.Collect(uids.Chunks(factsAtOnce, len(uids)))
	lists, errs := make([][]Facts, len(parts)), make([]error, len(parts))
	var others group.Group
	slots := make(chan struct{}, factsTogether)
	for i, part := range parts[1:] {
		others.Go(func() {
			slots <- struct{}{}
			defer func() { <-slots }()
			lists[i+1], errs[i+1] = s.facts(ctx, account, mailbox, part, what)
		})
	}
	lists[0], errs[0] = s.facts(ctx, account, mailbox, parts[0], what)
	others.Wait()
	if err := cmp.Or(errs...); err != nil {
		return nil, err
	}
	deleted, err := s.deletedFacts(ctx, account, mailbox, uids)
	if err != nil {
		return nil, err
	}
	list := slices.Concat(append(lists, deleted)...)
	if len(deleted) > 0 {
		slices.SortStableFunc(list, func(a, b Facts) int { return cmp.Compare(a.UID, b.UID) })
		// One that got \Deleted between the two is in both.
		list = slices.CompactFunc(list, func(a, b Facts) bool { return a.UID == b.UID })
	}
	return list, nil
}

// factsCondition is SQL for the UIDs in a set. When those are in too many pieces it is true for
// others too, and then exact is false.
func factsCondition(uids uidset.Set) (condition string, args []any, exact bool) {
	if len(uids) > maxRanges {
		return "t.uid BETWEEN ? AND ?", []any{uids[0].First, uids.Last()}, false
	}
	condition, args = uidCondition(uids)
	return condition, args, true
}

// facts is MailboxFacts for the messages without \Deleted.
func (s *Store) facts(ctx context.Context, account, mailbox uint64, uids uidset.Set, what Fact) ([]Facts, error) {
	columns, from := "t.uid, t.received_at", "mailbox_messages t"
	var f Facts
	var received, sent sql.NullTime
	var to, cc sql.NullString
	var ids []byte
	into := []any{&f.UID, &received}
	for i, v := range []any{&sent, &f.Size, &f.Subject, &f.From, &to, &cc, &ids} {
		if what&(1<<i) != 0 {
			into = append(into, v)
			columns += ", " + factColumns[i]
			from = "mailbox_messages t JOIN messages m ON m.id = t.message_id"
		}
	}
	condition, args, exact := factsCondition(uids)
	rows, err := s.db.QueryContext(ctx, "SELECT "+columns+" FROM "+from+" WHERE t.mailbox_id = "+ownMailbox+" AND "+condition+" ORDER BY t.uid",
		append([]any{mailbox, account}, args...)...)
	if err != nil {
		return nil, err
	}
	var list []Facts
	err = scanAll(rows, func() error {
		if err := rows.Scan(into...); err != nil || !exact && !uids.Has(f.UID) {
			return err
		}
		f.Received = received.Time.UnixMilli()
		if f.Sent = f.Received; sent.Valid {
			f.Sent = sent.Time.UnixMilli()
		}
		f.To, f.Cc, f.ReplyIDs = to.String, cc.String, parseReplyIDs(ids)
		list = append(list, f)
		return nil
	})
	return list, err
}

// deletedFacts is MailboxFacts for the messages with \Deleted. Those are not in messages, so the
// texts come from what they say about themselves.
func (s *Store) deletedFacts(ctx context.Context, account, mailbox uint64, uids uidset.Set) ([]Facts, error) {
	condition, args, exact := factsCondition(uids)
	rows, err := s.db.QueryContext(ctx, `SELECT t.uid, t.received_at, t.size, b.hash, b.content_version, b.content FROM deleted_messages t JOIN blobs b ON b.hash = t.blob_hash
		WHERE t.mailbox_id = `+ownMailbox+" AND "+condition+" ORDER BY t.uid", append([]any{mailbox, account}, args...)...)
	if err != nil {
		return nil, err
	}
	var list []Facts
	var contents []*candidate
	if err := scanAll(rows, func() error {
		var f Facts
		var received time.Time
		var hash []byte
		c := &candidate{s: s, ctx: ctx, read: true}
		if err := rows.Scan(&f.UID, &received, &f.Size, &hash, &c.version, &c.content); err != nil || !exact && !uids.Has(f.UID) {
			return err
		}
		copy(c.Blob.ID[:], hash)
		f.Received = received.UnixMilli()
		list, contents = append(list, f), append(contents, c)
		return nil
	}); err != nil {
		return nil, err
	}
	for i, c := range contents {
		if err := c.readParts(); err != nil {
			return nil, fmt.Errorf("blob %s: %w", c.Blob.ID, err)
		}
		f := &list[i]
		values := textValues(c.parts)
		if f.Sent = f.Received; values[0].(sql.NullTime).Valid {
			f.Sent = values[0].(sql.NullTime).Time.UnixMilli()
		}
		f.Subject, f.From, f.To, f.Cc = values[2].(string), values[4].(string), values[5].(string), values[6].(string)
		f.ReplyIDs = parseReplyIDs(values[8].([]byte))
	}
	return list, nil
}

// maxReplyIDs is how many messages that a message answers are remembered.
const maxReplyIDs = 50

// replyIDs gives the value of the column reply_ids.
func replyIDs(c *message.Content) []byte {
	out := make([]byte, 0, 8*(1+len(c.References)))
	add := func(id string) {
		// The quotes are only a way to write it.
		sum := sha256.Sum256([]byte(strings.ReplaceAll(id, `"`, "")))
		out = append(out, sum[:8]...)
	}
	if len(c.MessageID) > 0 {
		add(c.MessageID[0])
	} else {
		out = append(out, make([]byte, 8)...)
	}
	answers := c.References
	if len(answers) == 0 && len(c.InReplyTo) > 0 {
		answers = c.InReplyTo[:1]
	}
	for _, id := range answers[max(0, len(answers)-maxReplyIDs):] {
		add(id)
	}
	return out
}

func parseReplyIDs(b []byte) []uint64 {
	if len(b) < 8 {
		return nil
	}
	ids := make([]uint64, len(b)/8)
	for i := range ids {
		ids[i] = binary.BigEndian.Uint64(b[8*i:])
	}
	return ids
}
