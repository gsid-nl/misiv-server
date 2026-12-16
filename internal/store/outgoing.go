// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

package store

import (
	"context"
	"crypto"
	"crypto/x509"
	"database/sql"
	"errors"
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
	// Account is who sends it; 0 is the server itself.
	Account uint64
	// Content has the bytes, or Blob is what has them already.
	Content *blob.Spool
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
	incoming, err := s.outgoingBlob(ctx, o)
	if err != nil {
		return 0, nil, err
	}
	if o.Submission != nil {
		err = s.change(ctx, o.Account, func(tx *sql.Tx, modseq uint64) (err error) {
			if id, due, err = s.addOutgoing(ctx, tx, o, incoming); err != nil {
				return err
			}
			return addSubmission(ctx, tx, id, o.Account, modseq, *o.Submission)
		})
		return id, due, err
	}
	err = s.transaction(ctx, func(tx *sql.Tx) (err error) {
		id, due, err = s.addOutgoing(ctx, tx, o, incoming)
		return err
	})
	return id, due, err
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
	stored, err := s.addOutgoingBlob(ctx, tx, m)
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
	id, err = insert(ctx, tx, `INSERT INTO outgoing (account_id, blob_hash, blob_offset, size, header, sender, forwarded_for, flags, envelope_id, created_at, send_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`, sql.NullInt64{Int64: int64(o.Account), Valid: o.Account != 0}, ref.ID[:], o.Offset,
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
		delivery, err := insert(ctx, tx, "INSERT INTO deliveries (outgoing_id, domain, next_attempt_at, check_at) VALUES (?, ?, ?, ?)",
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
		if err := holdBlob(ctx, tx, "INSERT INTO blobs (hash, size) VALUES (?, ?)", m.ref.ID[:], m.ref.Size); err != nil {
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
	// Always in the same order, so two of these never wait for each other.
	attempts = slices.Clone(attempts)
	slices.SortFunc(attempts, func(a, b Attempt) int {
		if a.Outgoing != b.Outgoing {
			return int(int64(a.Outgoing) - int64(b.Outgoing))
		}
		return int(int64(a.Delivery) - int64(b.Delivery))
	})
	reports := make([]*incoming, len(attempts))
	for i, a := range attempts {
		if a.Report != nil {
			if reports[i], err = s.outgoingBlob(ctx, *a.Report); err != nil {
				return nil, err
			}
		}
	}
	var changed map[uint64]uint64
	err = s.transaction(ctx, func(tx *sql.Tx) (err error) {
		due = nil
		ids := make([]uint64, len(attempts))
		for i, a := range attempts {
			more, err := s.finishAttempt(ctx, tx, a, reports[i])
			if err != nil {
				return fmt.Errorf("delivery %d: %w", a.Delivery, err)
			}
			due, ids[i] = append(due, more...), a.Outgoing
		}
		changed, err = submissionsChanged(ctx, tx, ids)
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

func (s *Store) finishAttempt(ctx context.Context, tx *sql.Tx, a Attempt, report *incoming) ([]Due, error) {
	// The lock makes the last of the deliveries of a message see that it is the last.
	var hash []byte
	if err := tx.QueryRowContext(ctx, "SELECT blob_hash FROM outgoing WHERE id = ? FOR UPDATE", a.Outgoing).Scan(&hash); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, nil
		}
		return nil, err
	}
	var next, check sql.NullTime
	if !a.Next.IsZero() {
		next = sql.NullTime{Time: a.Next.UTC().Truncate(time.Millisecond), Valid: true}
		check = sql.NullTime{Time: next.Time.Add(checkAfter), Valid: true}
	}
	result, err := tx.ExecContext(ctx, "UPDATE deliveries SET attempts = attempts + 1, next_attempt_at = ?, check_at = ? WHERE id = ? AND next_attempt_at IS NOT NULL",
		next, check, a.Delivery)
	if err != nil {
		return nil, err
	}
	if n, err := result.RowsAffected(); err != nil || n == 0 {
		return nil, err
	}
	for _, r := range a.Results {
		if _, err := tx.ExecContext(ctx, "UPDATE recipients SET state = ?, reply = ?, server = ? WHERE id = ? AND delivery_id = ? AND state = 0",
			r.State, cut(r.Reply, 1000), r.Server, r.Recipient, a.Delivery); err != nil {
			return nil, err
		}
	}
	var due []Due
	if a.Report != nil {
		if _, due, err = s.addOutgoing(ctx, tx, *a.Report, report); err != nil {
			return nil, fmt.Errorf("the report to the sender: %w", err)
		}
	}
	if next.Valid || hash == nil {
		return due, nil
	}
	return due, s.finishOutgoing(ctx, tx, a.Outgoing, hash)
}

// finishOutgoing gives up the bytes of a message when nothing of it is left to do.
func (s *Store) finishOutgoing(ctx context.Context, tx *sql.Tx, id uint64, hash []byte) error {
	result, err := tx.ExecContext(ctx, `UPDATE outgoing SET finished_at = ?, blob_hash = NULL WHERE id = ?
		AND NOT EXISTS (SELECT 1 FROM deliveries WHERE outgoing_id = ? AND next_attempt_at IS NOT NULL)`, s.now(), id, id)
	if err != nil {
		return err
	}
	if n, err := result.RowsAffected(); err != nil || n == 0 {
		return err
	}
	// Most messages are gone before their bytes were moved to the disk: then that is not
	// needed any more. When check_after is not NULL, somebody stored the same bytes and is
	// about to use them.
	result, err = tx.ExecContext(ctx, `DELETE FROM blobs WHERE hash = ? AND check_after IS NULL
		AND EXISTS (SELECT 1 FROM pending_blobs WHERE pending_blobs.hash = blobs.hash)
		AND NOT EXISTS (SELECT 1 FROM uploads WHERE uploads.hash = blobs.hash)`+andUnused, hash)
	if db.IsReferenced(err) {
		// Somebody else began to use them while this waited.
		return nil
	}
	if err != nil {
		return err
	}
	if n, err := result.RowsAffected(); err != nil || n == 1 {
		return err
	}
	_, err = tx.ExecContext(ctx, "UPDATE blobs SET check_after = ? WHERE hash = ? AND check_after IS NULL", s.now().Add(blobGrace), hash)
	return err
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
		// One whose submission was made meanwhile is left for the next time.
		result, err := s.exec(ctx, `DELETE FROM outgoing WHERE finished_at < ? AND NOT EXISTS (SELECT 1 FROM submissions WHERE submissions.outgoing_id = outgoing.id)
			ORDER BY finished_at LIMIT 500`, before.UTC())
		if err != nil {
			return removed, err
		}
		n, err := result.RowsAffected()
		if removed += int(n); err != nil || n == 0 {
			return removed, err
		}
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
	if _, err := insert(ctx, tx, "INSERT INTO dkim_keys (domain_id, selector, private_key, signs, created_at) VALUES (?, ?, ?, ?, ?)",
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
	if err := one(s.exec(ctx, "DELETE k FROM dkim_keys k JOIN domains d ON d.id = k.domain_id WHERE d.name = ? AND k.selector = ?", domain, selector)); err != nil {
		return fmt.Errorf("key %s of %s: %w", selector, domain, err)
	}
	return nil
}

// DKIMKeys gives the keys to sign with for a domain, or ErrNotFound when it is not one of this
// server.
func (s *Store) DKIMKeys(ctx context.Context, domain string) ([]arc.Key, error) {
	all, err := s.AllDKIMKeys(ctx, domain)
	var keys []arc.Key
	for _, key := range all {
		if key.Signs {
			keys = append(keys, key.Key)
		}
	}
	return keys, err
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
