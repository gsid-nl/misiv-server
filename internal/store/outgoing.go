// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

package store

import (
	"bytes"
	"context"
	"crypto"
	"crypto/x509"
	"database/sql"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/gsid-nl/misiv-server/internal/address"
	"github.com/gsid-nl/misiv-server/internal/arc"
	"github.com/gsid-nl/misiv-server/internal/blob"
	"github.com/gsid-nl/misiv-server/internal/db"
)

// checkAfter is how long after a delivery was due the database is asked whether the queue
// lost it.
const checkAfter = 5 * time.Minute

// OutgoingFlags are what the servers on the way must know about a message.
type OutgoingFlags uint16

const (
	// SMTPUTF8: the header or an address has characters outside ASCII.
	SMTPUTF8 OutgoingFlags = 1 << iota
	// EightBit: the message has bytes outside ASCII.
	EightBit
	// HeaderOnly: a bounce must have the header of the message, and not the rest.
	HeaderOnly
	// AnyEncryption: the message goes whatever the domain asks of the encryption, because it is a
	// report that this fails.
	AnyEncryption
	// Relayed: the account sent it as an address that is not one of its own (SendsAs), as a
	// program does that sends for others. Who gets it here has it judged by the spam filter.
	Relayed
)

// Notify says what the sender wants to hear about a recipient (RFC 3461).
type Notify uint8

const (
	NotifySuccess Notify = 1 << iota
	NotifyFailure
	NotifyDelay
)

// RecipientState is how far the delivery to a recipient is.
type RecipientState uint8

const (
	Waiting RecipientState = iota
	Delivered
	Failed
	Canceled
)

// NewOutgoing is a message to send.
type NewOutgoing struct {
	// ID is the number it gets, from OutgoingID; 0 is the next one.
	ID uint64
	// Account is who sends it; 0 is the server itself.
	Account uint64
	// Content has the bytes, or Blob is what has them already. In the queue folder the file
	// has them.
	Content *blob.Spool `json:"-"`
	Blob    blob.Ref
	// Offset is how many bytes at the start of them are left out.
	Offset int64
	// Header goes before those bytes: whole fields.
	Header string
	// Sender is the address for bounces; empty when there must be none.
	Sender     string
	Flags      OutgoingFlags
	EnvelopeID string
	// SendAt is when it goes; zero is now.
	SendAt     time.Time
	Recipients []NewRecipient
	// Submission is what a JMAP client wants to know about it later; nil for others.
	Submission *NewSubmission
	// ForwardedFor is the address here that sends on a message that came in, with the sender
	// it came with; empty for other messages.
	ForwardedFor string
}

// NewRecipient is somebody to send a message to.
type NewRecipient struct {
	Address address.Address
	Notify  Notify
	// Original is the address the sender used first (ORCPT).
	Original string
}

// Due is a delivery to try, and from when on.
type Due struct {
	Delivery uint64
	At       time.Time
}

// AddOutgoing stores a message to send. When it returns without an error, the message is
// safe and will be sent or bounced. The deliveries it gives are for the queue; one that
// does not get there is found by LostDeliveries.
func (s *Store) AddOutgoing(ctx context.Context, o NewOutgoing) (id uint64, due []Due, err error) {
	return s.addOutgoingFrom(ctx, o, false, false)
}

// AddOutgoingQueued is AddOutgoing for a message from the queue folder; adopted: its file is a
// blob already, see Adopt. It returns ErrExists when it was added before.
func (s *Store) AddOutgoingQueued(ctx context.Context, o NewOutgoing, adopted bool) (id uint64, due []Due, err error) {
	return s.addOutgoingFrom(ctx, o, true, adopted)
}

func (s *Store) addOutgoingFrom(ctx context.Context, o NewOutgoing, queued, adopted bool) (id uint64, due []Due, err error) {
	incoming, err := s.outgoingBlob(ctx, o)
	if err != nil {
		return 0, nil, err
	}
	incoming.early = !queued
	if queued {
		if err := s.placeQueued(blob.ForAccount(ctx, o.Account), incoming, adopted); err != nil {
			return 0, nil, err
		}
	}
	if err := s.number(ctx, &o); err != nil {
		return 0, nil, err
	}
	if o.Submission != nil {
		err = s.change(ctx, o.Account, func(tx *sql.Tx, modseq uint64) (err error) {
			if id, due, err = s.addOutgoing(ctx, tx, o, incoming); err != nil {
				return err
			}
			return addSubmission(ctx, tx, id, o.Account, modseq, *o.Submission)
		})
	} else {
		err = s.transaction(ctx, func(tx *sql.Tx) (err error) {
			id, due, err = s.addOutgoing(ctx, tx, o, incoming)
			return err
		})
	}
	if err != nil {
		return 0, nil, err
	}
	if err := incoming.safe(); err != nil {
		return 0, nil, fmt.Errorf("blob %s: %w", incoming.ref.ID, err)
	}
	return id, due, nil
}

func (s *Store) outgoingBlob(ctx context.Context, o NewOutgoing) (*incoming, error) {
	if len(o.Recipients) == 0 {
		return nil, fmt.Errorf("a message without recipients: %w", ErrInvalid)
	}
	if o.Content == nil {
		return &incoming{ref: o.Blob}, nil
	}
	ref, err := o.Content.Ref()
	return &incoming{ref: ref, content: o.Content}, err
}

func (s *Store) addOutgoing(ctx context.Context, tx *sql.Tx, o NewOutgoing, m *incoming) (id uint64, due []Due, err error) {
	stored, err := s.addOutgoingBlob(blob.ForAccount(ctx, o.Account), tx, m)
	if err != nil {
		return 0, nil, fmt.Errorf("blob %s: %w", m.ref.ID, err)
	}
	defer func() {
		if failed := stored(); failed != nil && err == nil {
			err = fmt.Errorf("blob %s: %w", m.ref.ID, failed)
		}
	}()
	return s.addOutgoingRows(ctx, tx, o, m.ref)
}

// addOutgoingRows adds a message to send whose bytes the transaction holds.
func (s *Store) addOutgoingRows(ctx context.Context, tx *sql.Tx, o NewOutgoing, ref blob.Ref) (id uint64, due []Due, err error) {
	now := s.now().Truncate(time.Millisecond)
	sendAt := o.SendAt.UTC().Truncate(time.Millisecond)
	if sendAt.Before(now) {
		sendAt = now
	}
	if id = o.ID; id == 0 {
		return 0, nil, fmt.Errorf("a message to send without a number: %w", ErrInvalid)
	}
	_, err = s.insert(ctx, tx, `INSERT INTO outgoing (id, account_id, blob_hash, blob_offset, size, header, sender, forwarded_for, flags, envelope_id, created_at, send_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`, id, sql.NullInt64{Int64: int64(o.Account), Valid: o.Account != 0}, ref.ID[:], o.Offset,
		int64(len(o.Header))+ref.Size-o.Offset, []byte(o.Header), o.Sender, o.ForwardedFor, o.Flags, o.EnvelopeID, now, sendAt)
	if err != nil {
		return 0, nil, err
	}
	byDomain := map[string][]NewRecipient{}
	var domains []string
	for _, r := range o.Recipients {
		if byDomain[r.Address.Domain] == nil {
			domains = append(domains, r.Address.Domain)
		}
		byDomain[r.Address.Domain] = append(byDomain[r.Address.Domain], r)
	}
	for _, domain := range domains {
		delivery, err := s.insert(ctx, tx, "INSERT INTO deliveries (outgoing_id, domain, next_attempt_at, check_at) VALUES (?, ?, ?, ?)",
			id, domain, sendAt, sendAt.Add(checkAfter))
		if err != nil {
			return 0, nil, err
		}
		due = append(due, Due{delivery, sendAt})
		var args []any
		for _, r := range byDomain[domain] {
			args = append(args, delivery, r.Address.String(), r.Notify, r.Original)
		}
		if _, err := tx.ExecContext(ctx, "INSERT INTO recipients (delivery_id, address, notify, original) VALUES "+
			marks(len(byDomain[domain]), "(?, ?, ?, ?)"), args...); err != nil {
			return 0, nil, err
		}
	}
	return id, due, nil
}

// addOutgoingBlob is addBlob for a message that nobody has in a mailbox, so what it says
// about itself is not read.
func (s *Store) addOutgoingBlob(ctx context.Context, tx *sql.Tx, m *incoming) (stored func() error, err error) {
	if m.content != nil {
		if err := s.holdBlob(ctx, tx, "blobs", "hash, size", m.ref.ID[:], m.ref.Size); err != nil {
			return nil, err
		}
	}
	return s.storeBlob(ctx, tx, m)
}

// SentSince counts the recipients of an account's messages from a time on.
func (s *Store) SentSince(ctx context.Context, account uint64, since time.Time) (int, error) {
	var n int
	err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM outgoing o JOIN deliveries d ON d.outgoing_id = o.id JOIN recipients r ON r.delivery_id = d.id
		WHERE o.account_id = ? AND o.created_at >= ?`, account, since.UTC()).Scan(&n)
	return n, err
}

// Delivery is a message for one domain that is not finished.
type Delivery struct {
	ID, Outgoing uint64
	Domain       string
	// Local: it is a domain of this server.
	Local bool
	// Attempts is how many there were before.
	Attempts int
	// CreatedAt is when the message was sent, NextAttemptAt when it must be tried.
	CreatedAt, NextAttemptAt time.Time
	// Account, Sender and so on are those of NewOutgoing.
	Account      uint64
	Blob         blob.ID
	Offset       int64
	Header       string
	Size         int64
	Sender       string
	ForwardedFor string
	Flags        OutgoingFlags
	EnvelopeID   string
	// MailFrom is what other servers get as the sender: of a forwarded message it is an address
	// here that leads back to Sender.
	MailFrom string
	// Recipients are the ones that still wait.
	Recipients []Recipient
}

// Recipient is somebody a message is not delivered to yet.
type Recipient struct {
	ID       uint64
	Address  string
	Notify   Notify
	Original string
	// Reply is the last answer, and Server who gave it.
	Reply, Server string
}

// Deliveries gives those of the deliveries that are not finished.
func (s *Store) Deliveries(ctx context.Context, ids []uint64) ([]Delivery, error) {
	if len(ids) == 0 {
		return nil, nil
	}
	rows, err := s.db.QueryContext(ctx, `SELECT d.id, d.outgoing_id, d.domain, EXISTS (SELECT 1 FROM domains WHERE name = d.domain), d.attempts, o.send_at, d.next_attempt_at,
			COALESCE(o.account_id, 0), o.blob_hash, o.blob_offset, o.header, o.size, o.sender, o.forwarded_for, o.flags, o.envelope_id,
			r.id, r.address, r.notify, r.original, r.reply, r.server
		FROM deliveries d JOIN outgoing o ON o.id = d.outgoing_id JOIN recipients r ON r.delivery_id = d.id
		WHERE d.id IN (`+marks(len(ids), "?")+`) AND d.next_attempt_at IS NOT NULL AND o.blob_hash IS NOT NULL AND r.state = 0
		ORDER BY d.id, r.id`, values(ids)...)
	if err != nil {
		return nil, err
	}
	var list []Delivery
	err = scanAll(rows, func() error {
		var d Delivery
		var r Recipient
		var hash []byte
		if err := rows.Scan(&d.ID, &d.Outgoing, &d.Domain, &d.Local, &d.Attempts, &d.CreatedAt, &d.NextAttemptAt, &d.Account, &hash, &d.Offset, &d.Header, &d.Size,
			&d.Sender, &d.ForwardedFor, &d.Flags, &d.EnvelopeID, &r.ID, &r.Address, &r.Notify, &r.Original, &r.Reply, &r.Server); err != nil {
			return err
		}
		if len(list) == 0 || list[len(list)-1].ID != d.ID {
			d.Blob = blob.ID(hash)
			list = append(list, d)
		}
		last := &list[len(list)-1]
		last.Recipients = append(last.Recipients, r)
		return nil
	})
	if err != nil {
		return nil, err
	}
	for i := range list {
		d := &list[i]
		if d.MailFrom = d.Sender; d.Sender == "" || d.ForwardedFor == "" {
			continue
		}
		key, err := s.srsKey(ctx)
		if err != nil {
			return nil, err
		}
		d.MailFrom = srsAddress(key, d.Outgoing, split(d.ForwardedFor).Domain).String()
	}
	return list, nil
}

// Attempt is how one attempt at a delivery ended.
type Attempt struct {
	Delivery, Outgoing uint64
	Results            []RecipientResult
	// Next is when to try the recipients that still wait; zero when there are none.
	Next time.Time
	// Report is a message to the sender about it, if there must be one.
	Report *NewOutgoing
}

// RecipientResult is how it went for one recipient. Waiting is an error that can pass.
type RecipientResult struct {
	Recipient     uint64
	State         RecipientState
	Reply, Server string
}

// FinishAttempts writes down how deliveries went, all of them or none. It gives the
// deliveries of the reports, for the queue. An attempt at a delivery that somebody else
// finished meanwhile is left out.
func (s *Store) FinishAttempts(ctx context.Context, attempts []Attempt) (due []Due, err error) {
	list := make([]finishing, len(attempts))
	ids := make([]uint64, len(attempts))
	for i, a := range attempts {
		list[i].Attempt, ids[i] = a, a.Outgoing
		if a.Report != nil {
			report := *a.Report
			if err := s.number(ctx, &report); err != nil {
				return nil, err
			}
			if list[i].report, err = s.outgoingBlob(ctx, report); err != nil {
				return nil, err
			}
			list[i].Report = &report
		}
	}
	var changed map[uint64]uint64
	err = s.transaction(ctx, func(tx *sql.Tx) (err error) {
		due = nil
		for rest := list; len(rest) > 0; {
			// Two attempts at one delivery come one after the other: when the first finished it,
			// the second is left out.
			var now, after []finishing
			seen := map[uint64]bool{}
			for _, f := range rest {
				if seen[f.Delivery] {
					after = append(after, f)
				} else {
					seen[f.Delivery], now = true, append(now, f)
				}
			}
			more, err := s.finishTogether(ctx, tx, now)
			if err != nil {
				return err
			}
			due, rest = append(due, more...), after
		}
		changed, err = s.submissionsChanged(ctx, tx, ids)
		return err
	})
	if err != nil {
		return nil, err
	}
	for account, modseq := range changed {
		s.changed(ctx, account, modseq)
	}
	return due, nil
}

// finishing is an attempt to write down, with the blob of its report.
type finishing struct {
	Attempt
	report *incoming
}

// finishTogether writes down attempts at different deliveries, with a few statements for all of
// them.
func (s *Store) finishTogether(ctx context.Context, tx *sql.Tx, list []finishing) ([]Due, error) {
	outgoing, deliveries := make([]uint64, len(list)), make([]uint64, len(list))
	for i, f := range list {
		outgoing[i], deliveries[i] = f.Outgoing, f.Delivery
	}
	// The locks make the last of the deliveries of a message see that it is the last. The order
	// is always the same, so two of these never wait for each other.
	rows, err := tx.QueryContext(ctx, "SELECT id, blob_hash FROM outgoing WHERE id IN ("+marks(len(list), "?")+") ORDER BY id FOR UPDATE", values(outgoing)...)
	if err != nil {
		return nil, err
	}
	hashes := map[uint64][]byte{}
	if err := scanAll(rows, func() error {
		var id uint64
		var hash []byte
		err := rows.Scan(&id, &hash)
		hashes[id] = hash
		return err
	}); err != nil {
		return nil, err
	}
	rows, err = tx.QueryContext(ctx, "SELECT id FROM deliveries WHERE id IN ("+marks(len(list), "?")+") AND next_attempt_at IS NOT NULL ORDER BY id FOR UPDATE", values(deliveries)...)
	if err != nil {
		return nil, err
	}
	open := map[uint64]bool{}
	if err := scanAll(rows, func() error {
		var id uint64
		err := rows.Scan(&id)
		open[id] = true
		return err
	}); err != nil {
		return nil, err
	}
	list = slices.DeleteFunc(list, func(f finishing) bool { return !open[f.Delivery] })

	var done, ended []uint64
	var results []any
	for _, f := range list {
		for _, r := range f.Results {
			results = append(results, r.Recipient, f.Delivery, r.State, cut(r.Reply, 1000), r.Server)
		}
		if f.Next.IsZero() {
			done, ended = append(done, f.Delivery), append(ended, f.Outgoing)
			continue
		}
		next := f.Next.UTC().Truncate(time.Millisecond)
		if _, err := tx.ExecContext(ctx, "UPDATE deliveries SET attempts = attempts + 1, next_attempt_at = ?, check_at = ? WHERE id = ?", next, next.Add(checkAfter), f.Delivery); err != nil {
			return nil, fmt.Errorf("delivery %d: %w", f.Delivery, err)
		}
	}
	if len(done) > 0 {
		if _, err := tx.ExecContext(ctx, "UPDATE deliveries SET attempts = attempts + 1, next_attempt_at = NULL, check_at = NULL WHERE id IN ("+marks(len(done), "?")+")",
			values(done)...); err != nil {
			return nil, err
		}
	}
	const each = 5
	for part := range slices.Chunk(results, 200*each) {
		query := `UPDATE (SELECT ? AS id, ? AS delivery_id, ? AS state, ? AS reply, ? AS server` + strings.Repeat(" UNION ALL SELECT ?, ?, ?, ?, ?", len(part)/each-1) + `) n
			STRAIGHT_JOIN recipients r ON r.id = n.id AND r.delivery_id = n.delivery_id
			SET r.state = n.state, r.reply = n.reply, r.server = n.server WHERE r.state = 0`
		if s.dialect.Postgres() {
			// The values have no type of their own there.
			row := "(CAST(? AS BIGINT), CAST(? AS BIGINT), CAST(? AS SMALLINT), CAST(? AS TEXT), CAST(? AS TEXT))"
			query = "UPDATE recipients r SET state = n.state, reply = n.reply, server = n.server FROM (VALUES " + row + strings.Repeat(", "+row, len(part)/each-1) +
				") n (id, delivery_id, state, reply, server) WHERE r.id = n.id AND r.delivery_id = n.delivery_id AND r.state = 0"
		}
		if _, err := tx.ExecContext(ctx, query, part...); err != nil {
			return nil, err
		}
	}
	var due []Due
	for _, f := range list {
		if f.Report == nil {
			continue
		}
		_, more, err := s.addOutgoing(ctx, tx, *f.Report, f.report)
		if err != nil {
			return nil, fmt.Errorf("the report to the sender of delivery %d: %w", f.Delivery, err)
		}
		due = append(due, more...)
	}
	return due, s.finishOutgoing(ctx, tx, ended, hashes)
}

// finishOutgoing gives up the bytes of those of the messages of which nothing is left to do.
// hashes has them by message. The transaction has locked the messages.
func (s *Store) finishOutgoing(ctx context.Context, tx *sql.Tx, ids []uint64, hashes map[uint64][]byte) error {
	if len(ids) == 0 {
		return nil
	}
	rows, err := tx.QueryContext(ctx, "SELECT DISTINCT outgoing_id FROM deliveries WHERE outgoing_id IN ("+marks(len(ids), "?")+") AND next_attempt_at IS NOT NULL", values(ids)...)
	if err != nil {
		return err
	}
	busy := map[uint64]bool{}
	if err := scanAll(rows, func() error {
		var id uint64
		err := rows.Scan(&id)
		busy[id] = true
		return err
	}); err != nil {
		return err
	}
	ids = slices.DeleteFunc(slices.Clone(ids), func(id uint64) bool { return busy[id] || hashes[id] == nil })
	if len(ids) == 0 {
		return nil
	}
	if _, err := tx.ExecContext(ctx, "UPDATE outgoing SET finished_at = ?, blob_hash = NULL WHERE id IN ("+marks(len(ids), "?")+")",
		append([]any{s.now()}, values(ids)...)...); err != nil {
		return err
	}
	unused := make([][]byte, len(ids))
	for i, id := range ids {
		unused[i] = hashes[id]
	}
	slices.SortFunc(unused, bytes.Compare)
	return s.letGo(ctx, tx, slices.CompactFunc(unused, bytes.Equal))
}

// letGo gives up blobs that were sent. They are in order, and different.
func (s *Store) letGo(ctx context.Context, tx *sql.Tx, hashes [][]byte) error {
	// Most messages are gone before their bytes were moved to the disk: then that is not
	// needed any more. When check_after is not NULL, somebody stored the same bytes and is
	// about to use them.
	result, err := s.mayFail(ctx, tx, "DELETE FROM blobs WHERE hash IN ("+marks(len(hashes), "?")+`) AND check_after IS NULL
		AND EXISTS (SELECT 1 FROM pending_blobs WHERE pending_blobs.hash = blobs.hash)
		AND NOT EXISTS (SELECT 1 FROM uploads WHERE uploads.hash = blobs.hash)`+andUnused, values(hashes)...)
	if db.IsReferenced(err) {
		// Somebody else began to use one of them while this waited.
		if len(hashes) == 1 {
			return nil
		}
		for _, hash := range hashes {
			if err := s.letGo(ctx, tx, [][]byte{hash}); err != nil {
				return err
			}
		}
		return nil
	}
	if err != nil {
		return err
	}
	if n, err := result.RowsAffected(); err != nil || n == int64(len(hashes)) {
		return err
	}
	_, err = tx.ExecContext(ctx, "UPDATE blobs SET check_after = ? WHERE hash IN ("+marks(len(hashes), "?")+") AND check_after IS NULL",
		append([]any{s.now().Add(blobGrace)}, values(hashes)...)...)
	return err
}

// KeepDeliveries tells that a server is still busy with deliveries, so they are not lost.
func (s *Store) KeepDeliveries(ctx context.Context, ids []uint64) error {
	for part := range slices.Chunk(ids, 500) {
		if _, err := s.exec(ctx, "UPDATE deliveries SET check_at = ? WHERE id IN ("+marks(len(part), "?")+") AND next_attempt_at IS NOT NULL",
			append([]any{s.now().Add(checkAfter)}, values(part)...)...); err != nil {
			return err
		}
	}
	return nil
}

// LostDeliveries gives deliveries that were due a while ago and are not finished, at most
// limit: the queue lost them, or it is far behind. They are not given again for a while.
func (s *Store) LostDeliveries(ctx context.Context, limit int) ([]Due, error) {
	var due []Due
	err := s.transaction(ctx, func(tx *sql.Tx) error {
		due = nil
		rows, err := tx.QueryContext(ctx, "SELECT id, next_attempt_at FROM deliveries WHERE check_at <= ? ORDER BY check_at LIMIT ? FOR UPDATE SKIP LOCKED", s.now(), limit)
		if err != nil {
			return err
		}
		var ids []uint64
		if err := scanAll(rows, func() error {
			var d Due
			if err := rows.Scan(&d.Delivery, &d.At); err != nil {
				return err
			}
			due, ids = append(due, d), append(ids, d.Delivery)
			return nil
		}); err != nil || len(ids) == 0 {
			return err
		}
		_, err = tx.ExecContext(ctx, "UPDATE deliveries SET check_at = ? WHERE id IN ("+marks(len(ids), "?")+")",
			append([]any{s.now().Add(3 * checkAfter)}, values(ids)...)...)
		return err
	})
	return due, err
}

// RemoveOldOutgoing removes what is known of messages that were finished before a time, and
// returns how many.
func (s *Store) RemoveOldOutgoing(ctx context.Context, before time.Time) (int, error) {
	if err := s.destroyOldSubmissions(ctx, before); err != nil {
		return 0, err
	}
	for removed := 0; ; {
		var ids []any
		err := s.transaction(ctx, func(tx *sql.Tx) error {
			ids = nil
			// One whose submission was made meanwhile is left for the next time.
			rows, err := tx.QueryContext(ctx, `SELECT id FROM outgoing WHERE finished_at < ? AND NOT EXISTS (SELECT 1 FROM submissions WHERE submissions.outgoing_id = outgoing.id)
				ORDER BY finished_at LIMIT 500 FOR UPDATE`, before.UTC())
			if err != nil {
				return err
			}
			if err := scanAll(rows, func() error {
				var id uint64
				err := rows.Scan(&id)
				ids = append(ids, id)
				return err
			}); err != nil || len(ids) == 0 {
				return err
			}
			if err := s.rememberWrittenTo(ctx, tx, ids); err != nil {
				return err
			}
			_, err = tx.ExecContext(ctx, "DELETE FROM outgoing WHERE id IN ("+marks(len(ids), "?")+")", ids...)
			return err
		})
		if err != nil || len(ids) == 0 {
			return removed, err
		}
		removed += len(ids)
	}
}

// DKIMKey is a key of a domain.
type DKIMKey struct {
	arc.Key
	// Signs: mail gets a signature with it. A new key has to be in DNS first, and an old one
	// stays there until the last mail with its signature has arrived.
	Signs     bool
	CreatedAt time.Time
}

// AddDKIMKey adds a key to a domain of this server.
func (s *Store) AddDKIMKey(ctx context.Context, key arc.Key, signs bool) error {
	return s.transaction(ctx, func(tx *sql.Tx) error {
		domain, err := domainID(ctx, tx, key.Domain)
		if err != nil {
			return err
		}
		return s.addDKIMKey(ctx, tx, domain, key, signs)
	})
}

func (s *Store) addDKIMKey(ctx context.Context, tx *sql.Tx, domain uint64, key arc.Key, signs bool) error {
	der, err := x509.MarshalPKCS8PrivateKey(key.Signer)
	if err != nil {
		return err
	}
	if _, err := s.insert(ctx, tx, "INSERT INTO dkim_keys (domain_id, selector, private_key, signs, created_at) VALUES (?, ?, ?, ?, ?)",
		domain, key.Selector, der, signs, s.now()); err != nil {
		return fmt.Errorf("key %s of %s: %w", key.Selector, key.Domain, err)
	}
	return nil
}

// SetDKIMKeySigns says whether mail is signed with a key. It takes a minute before all servers
// do that.
func (s *Store) SetDKIMKeySigns(ctx context.Context, domain, selector string, signs bool) error {
	return s.transaction(ctx, func(tx *sql.Tx) error {
		var id uint64
		if err := tx.QueryRowContext(ctx, "SELECT k.id FROM dkim_keys k JOIN domains d ON d.id = k.domain_id WHERE d.name = ? AND k.selector = ? FOR UPDATE",
			domain, selector).Scan(&id); err != nil {
			return fmt.Errorf("key %s of %s: %w", selector, domain, notFound(err))
		}
		_, err := tx.ExecContext(ctx, "UPDATE dkim_keys SET signs = ? WHERE id = ?", signs, id)
		return err
	})
}

// RemoveDKIMKey removes a key of a domain.
func (s *Store) RemoveDKIMKey(ctx context.Context, domain, selector string) error {
	if err := one(s.exec(ctx, "DELETE FROM dkim_keys WHERE domain_id = (SELECT id FROM domains WHERE name = ?) AND selector = ?", domain, selector)); err != nil {
		return fmt.Errorf("key %s of %s: %w", selector, domain, err)
	}
	return nil
}

// DKIMKeys gives the keys to sign with for a domain, or ErrNotFound when it is not one of this
// server. A domain without a key of its own that signs has the platform key, when there is one.
func (s *Store) DKIMKeys(ctx context.Context, domain string) ([]arc.Key, error) {
	all, err := s.AllDKIMKeys(ctx, domain)
	var keys []arc.Key
	for _, key := range all {
		if key.Signs {
			keys = append(keys, key.Key)
		}
	}
	if platform, ok := s.PlatformKey(domain); ok && err == nil && len(keys) == 0 {
		keys = []arc.Key{platform}
	}
	return keys, err
}

// SetPlatformKey gives the key that signs the mail of every domain without a key of its own that
// signs (MISIV_DKIM_KEY), as a control panel that publishes one key for all its domains does. Its
// Domain does not matter. A new domain then gets no keys of its own. When the settings are read
// again it can change while the store is used.
func (s *Store) SetPlatformKey(k arc.Key) { s.platform.Store(&k) }

// RemovePlatformKey takes the platform key away: what has no key of its own is not signed.
func (s *Store) RemovePlatformKey() { s.platform.Store(nil) }

// PlatformKey gives the platform key for a domain, if there is one.
func (s *Store) PlatformKey(domain string) (arc.Key, bool) {
	p := s.platform.Load()
	if p == nil {
		return arc.Key{}, false
	}
	k := *p
	k.Domain = domain
	return k, true
}

// AllDKIMKeys gives every key of a domain, also those that do not sign, or ErrNotFound when it
// is not one of this server.
func (s *Store) AllDKIMKeys(ctx context.Context, domain string) ([]DKIMKey, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT k.selector, k.private_key, k.signs, k.created_at FROM domains d LEFT JOIN dkim_keys k ON k.domain_id = d.id
		WHERE d.name = ? ORDER BY k.id`, domain)
	if err != nil {
		return nil, err
	}
	found := false
	var keys []DKIMKey
	err = scanAll(rows, func() error {
		var selector sql.NullString
		var der []byte
		var signs sql.NullBool
		var created sql.NullTime
		if err := rows.Scan(&selector, &der, &signs, &created); err != nil {
			return err
		}
		if found = true; !selector.Valid {
			return nil
		}
		private, err := x509.ParsePKCS8PrivateKey(der)
		if err != nil {
			return fmt.Errorf("key %s of %s: %w", selector.String, domain, err)
		}
		signer, ok := private.(crypto.Signer)
		if !ok {
			return fmt.Errorf("key %s of %s: %w", selector.String, domain, ErrInvalid)
		}
		keys = append(keys, DKIMKey{arc.Key{Domain: domain, Selector: selector.String, Signer: signer}, signs.Bool, created.Time})
		return nil
	})
	if err == nil && !found {
		err = fmt.Errorf("domain %s: %w", domain, ErrNotFound)
	}
	return keys, err
}

// Addresses gives the addresses of an account, the first one it got first.
func (s *Store) Addresses(ctx context.Context, account uint64) ([]address.Address, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT a.local_part, d.name FROM addresses a JOIN domains d ON d.id = a.domain_id
		WHERE a.account_id = ? ORDER BY a.is_primary DESC, a.created_at, d.name, a.local_part`, account)
	if err != nil {
		return nil, err
	}
	var list []address.Address
	err = scanAll(rows, func() error {
		var a address.Address
		err := rows.Scan(&a.Local, &a.Domain)
		list = append(list, a)
		return err
	})
	return list, err
}

// cut keeps the start of a text, without half a character at the end.
func cut(s string, limit int) string {
	if len(s) > limit {
		s = s[:limit]
	}
	return strings.ToValidUTF8(s, "")
}
