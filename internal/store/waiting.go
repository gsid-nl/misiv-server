// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

package store

import (
	"context"
	"database/sql"
	"time"
)

// WaitingMessage is a message that somebody did not get yet.
type WaitingMessage struct {
	ID uint64
	// Account is the first address of who sent it. It is empty for what the server sends by
	// itself: reports, and messages that an address forwards.
	Account              string
	Sender, ForwardedFor string
	Size                 int64
	CreatedAt, SendAt    time.Time
	// Deliveries are those that are not finished.
	Deliveries []WaitingDelivery
}

// WaitingDelivery is what there is to do at one domain.
type WaitingDelivery struct {
	Domain string
	// Attempts is how many there were, and NextAttemptAt when the next one is.
	Attempts      int
	NextAttemptAt time.Time
	Recipients    []Recipient
}

// WaitingFilter says which messages it is about. What is empty does not count.
type WaitingFilter struct {
	ID, Account uint64
	// Domain is one of the recipients. When it is there, the others of a message are left alone.
	Domain string
}

// where gives the filter as SQL about o, with its arguments.
func (f WaitingFilter) where() (string, []any) {
	query, args := "o.finished_at IS NULL", []any(nil)
	if f.ID != 0 {
		query, args = query+" AND o.id = ?", append(args, f.ID)
	}
	if f.Account != 0 {
		query, args = query+" AND o.account_id = ?", append(args, f.Account)
	}
	if f.Domain != "" {
		query += " AND EXISTS (SELECT 1 FROM deliveries x WHERE x.outgoing_id = o.id AND x.domain = ? AND x.next_attempt_at IS NOT NULL)"
		args = append(args, f.Domain)
	}
	return query, args
}

// deliveries gives the part of the filter about d, a delivery of a message.
func (f WaitingFilter) deliveries() (string, []any) {
	if f.Domain == "" {
		return "d.next_attempt_at IS NOT NULL", nil
	}
	return "d.next_attempt_at IS NOT NULL AND d.domain = ?", []any{f.Domain}
}

func (s *Store) waitingIDs(ctx context.Context, f WaitingFilter, after uint64, limit int) ([]uint64, error) {
	where, args := f.where()
	rows, err := s.db.QueryContext(ctx, "SELECT o.id FROM outgoing o WHERE "+where+" AND o.id > ? ORDER BY o.id LIMIT ?", append(args, after, limit)...)
	if err != nil {
		return nil, err
	}
	var ids []uint64
	err = scanAll(rows, func() error {
		var id uint64
		err := rows.Scan(&id)
		ids = append(ids, id)
		return err
	})
	return ids, err
}

// WaitingMessages gives at most limit messages that come after another, the oldest first.
func (s *Store) WaitingMessages(ctx context.Context, f WaitingFilter, after uint64, limit int) ([]WaitingMessage, error) {
	ids, err := s.waitingIDs(ctx, f, after, limit)
	if err != nil || len(ids) == 0 {
		return nil, err
	}
	where, args := f.deliveries()
	rows, err := s.db.QueryContext(ctx, `SELECT o.id, COALESCE((SELECT CONCAT(a.local_part, '@', n.name) FROM addresses a JOIN domains n ON n.id = a.domain_id
				WHERE a.account_id = o.account_id AND a.is_primary = 1 LIMIT 1), ''),
			o.sender, o.forwarded_for, o.size, o.created_at, o.send_at, d.domain, d.attempts, d.next_attempt_at, r.id, r.address, r.notify, r.original, r.reply, r.server
		FROM outgoing o JOIN deliveries d ON d.outgoing_id = o.id JOIN recipients r ON r.delivery_id = d.id
		WHERE o.id IN (`+marks(len(ids), "?")+") AND r.state = 0 AND "+where+" ORDER BY o.id, d.id, r.id", append(values(ids), args...)...)
	if err != nil {
		return nil, err
	}
	var list []WaitingMessage
	err = scanAll(rows, func() error {
		var m WaitingMessage
		var d WaitingDelivery
		var r Recipient
		if err := rows.Scan(&m.ID, &m.Account, &m.Sender, &m.ForwardedFor, &m.Size, &m.CreatedAt, &m.SendAt, &d.Domain, &d.Attempts, &d.NextAttemptAt,
			&r.ID, &r.Address, &r.Notify, &r.Original, &r.Reply, &r.Server); err != nil {
			return err
		}
		if len(list) == 0 || list[len(list)-1].ID != m.ID {
			list = append(list, m)
		}
		last := &list[len(list)-1]
		if n := len(last.Deliveries); n == 0 || last.Deliveries[n-1].Domain != d.Domain {
			last.Deliveries = append(last.Deliveries, d)
		}
		to := &last.Deliveries[len(last.Deliveries)-1]
		to.Recipients = append(to.Recipients, r)
		return nil
	})
	return list, err
}

// WaitingTotal is how much waits for one account or one domain.
type WaitingTotal struct {
	// Name is the address of the account, or the domain.
	Name     string
	Messages int
	// Oldest is when the first of them came.
	Oldest time.Time
}

// WaitingTotals counts the messages that wait: all of them, and those of the accounts and for the
// domains that have most, at most limit of each.
func (s *Store) WaitingTotals(ctx context.Context, limit int) (messages int, accounts, domains []WaitingTotal, err error) {
	if err := s.db.QueryRowContext(ctx, "SELECT COUNT(*) FROM outgoing WHERE finished_at IS NULL").Scan(&messages); err != nil {
		return 0, nil, nil, err
	}
	for _, by := range []struct {
		query string
		into  *[]WaitingTotal
	}{
		{`SELECT CONCAT(a.local_part, '@', n.name), w.messages, w.oldest
			FROM (SELECT account_id, COUNT(*) AS messages, MIN(created_at) AS oldest FROM outgoing WHERE finished_at IS NULL AND account_id IS NOT NULL GROUP BY account_id) w
			JOIN addresses a ON a.account_id = w.account_id AND a.is_primary = 1 JOIN domains n ON n.id = a.domain_id ORDER BY 2 DESC, 1 LIMIT ?`, &accounts},
		{`SELECT d.domain, COUNT(*), MIN(o.created_at) FROM outgoing o JOIN deliveries d ON d.outgoing_id = o.id
			WHERE o.finished_at IS NULL AND d.next_attempt_at IS NOT NULL GROUP BY d.domain ORDER BY 2 DESC, 1 LIMIT ?`, &domains},
	} {
		rows, err := s.db.QueryContext(ctx, by.query, limit)
		if err != nil {
			return 0, nil, nil, err
		}
		if err := scanAll(rows, func() error {
			var t WaitingTotal
			err := rows.Scan(&t.Name, &t.Messages, &t.Oldest)
			*by.into = append(*by.into, t)
			return err
		}); err != nil {
			return 0, nil, nil, err
		}
	}
	return messages, accounts, domains, nil
}

// removedReply is what whoever sent a message finds as the answer for its recipients.
const removedReply = "550 5.7.1 Removed from the queue by the administrator of this server"

// waitingTogether is how many messages are changed in one transaction.
const waitingTogether = 200

// RemoveWaiting takes messages out of the queue, so nobody gets them who does not have them yet.
// It gives how many. The senders get no report.
func (s *Store) RemoveWaiting(ctx context.Context, f WaitingFilter) (int, error) {
	total := 0
	err := s.eachWaiting(ctx, f, func(ids []uint64) error {
		n, err := s.removeWaiting(ctx, f, ids)
		total += n
		return err
	})
	return total, err
}

// eachWaiting gives the messages of a filter in groups.
func (s *Store) eachWaiting(ctx context.Context, f WaitingFilter, do func(ids []uint64) error) error {
	for after := uint64(0); ; {
		ids, err := s.waitingIDs(ctx, f, after, waitingTogether)
		if err != nil || len(ids) == 0 {
			return err
		}
		if err := do(ids); err != nil {
			return err
		}
		if len(ids) < waitingTogether {
			return nil
		}
		after = ids[len(ids)-1]
	}
}

// lockWaiting locks those of the messages that are not finished, as whoever delivers does when it
// writes down how that went. It gives them with the hashes of their blobs.
func lockWaiting(ctx context.Context, tx *sql.Tx, ids []uint64) ([]uint64, map[uint64][]byte, error) {
	rows, err := tx.QueryContext(ctx, "SELECT id, blob_hash FROM outgoing WHERE id IN ("+marks(len(ids), "?")+") AND finished_at IS NULL ORDER BY id FOR UPDATE", values(ids)...)
	if err != nil {
		return nil, nil, err
	}
	var locked []uint64
	hashes := map[uint64][]byte{}
	err = scanAll(rows, func() error {
		var id uint64
		var hash []byte
		err := rows.Scan(&id, &hash)
		locked, hashes[id] = append(locked, id), hash
		return err
	})
	return locked, hashes, err
}

func (s *Store) removeWaiting(ctx context.Context, f WaitingFilter, ids []uint64) (removed int, err error) {
	var changed map[uint64]uint64
	err = s.transaction(ctx, func(tx *sql.Tx) error {
		changed = nil
		ids, hashes, err := lockWaiting(ctx, tx, ids)
		if removed = len(ids); err != nil || removed == 0 {
			return err
		}
		where, args := f.deliveries()
		where = "d.outgoing_id IN (" + marks(len(ids), "?") + ") AND " + where
		args = append(values(ids), args...)
		for _, step := range []struct {
			query string
			args  []any
		}{
			{s.dialect.UpdateJoin("recipients r", "deliveries d", "d.id = r.delivery_id", "r.state = ?, r.reply = ?, r.server = ''", "r.state = 0 AND "+where), append([]any{Failed, removedReply}, args...)},
			{"UPDATE deliveries d SET next_attempt_at = NULL, check_at = NULL WHERE " + where, args},
		} {
			if _, err := tx.ExecContext(ctx, step.query, step.args...); err != nil {
				return err
			}
		}
		if err := s.finishOutgoing(ctx, tx, ids, hashes); err != nil {
			return err
		}
		changed, err = s.submissionsChanged(ctx, tx, ids)
		return err
	})
	if err != nil {
		return 0, err
	}
	for account, modseq := range changed {
		s.changed(ctx, account, modseq)
	}
	return removed, nil
}

// RetryWaiting makes messages due now that wait for their next attempt, and gives how many. For
// each group of them it calls tell with the deliveries, for the queue. A message that was not
// tried yet keeps its time: whoever sent it asked for that.
func (s *Store) RetryWaiting(ctx context.Context, f WaitingFilter, tell func(due []Due) error) (int, error) {
	total := 0
	err := s.eachWaiting(ctx, f, func(ids []uint64) error {
		var due []Due
		messages := map[uint64]bool{}
		if err := s.transaction(ctx, func(tx *sql.Tx) error {
			due = nil
			clear(messages)
			ids, _, err := lockWaiting(ctx, tx, ids)
			if err != nil || len(ids) == 0 {
				return err
			}
			now := s.now().Truncate(time.Millisecond)
			where, args := f.deliveries()
			rows, err := tx.QueryContext(ctx, "SELECT d.id, d.outgoing_id FROM deliveries d WHERE d.outgoing_id IN ("+marks(len(ids), "?")+") AND "+where+
				" AND d.attempts > 0 AND d.next_attempt_at > ? ORDER BY d.id FOR UPDATE", append(append(values(ids), args...), now)...)
			if err != nil {
				return err
			}
			var deliveries []uint64
			if err := scanAll(rows, func() error {
				var id, message uint64
				err := rows.Scan(&id, &message)
				due, deliveries = append(due, Due{id, now}), append(deliveries, id)
				messages[message] = true
				return err
			}); err != nil || len(deliveries) == 0 {
				return err
			}
			_, err = tx.ExecContext(ctx, "UPDATE deliveries SET next_attempt_at = ?, check_at = ? WHERE id IN ("+marks(len(deliveries), "?")+")",
				append([]any{now, now.Add(checkAfter)}, values(deliveries)...)...)
			return err
		}); err != nil {
			return err
		}
		if total += len(messages); len(due) == 0 {
			return nil
		}
		return tell(due)
	})
	return total, err
}

// claimFor is how long a server has a delivery that the administrator wants to be tried at once.
// Its other message in the queue, for the time it had before, finds it taken until then.
const claimFor = 15 * time.Minute

// ClaimDeliveries gives those of the deliveries that are due and that nobody else claimed.
func (s *Store) ClaimDeliveries(ctx context.Context, ids []uint64) ([]uint64, error) {
	if len(ids) == 0 {
		return nil, nil
	}
	var claimed []uint64
	err := s.transaction(ctx, func(tx *sql.Tx) error {
		claimed = nil
		rows, err := tx.QueryContext(ctx, "SELECT id FROM deliveries WHERE id IN ("+marks(len(ids), "?")+") AND next_attempt_at <= ? ORDER BY id FOR UPDATE",
			append(values(ids), s.now().Add(time.Second))...)
		if err != nil {
			return err
		}
		if err := scanAll(rows, func() error {
			var id uint64
			err := rows.Scan(&id)
			claimed = append(claimed, id)
			return err
		}); err != nil || len(claimed) == 0 {
			return err
		}
		until := s.now().Add(claimFor)
		_, err = tx.ExecContext(ctx, "UPDATE deliveries SET next_attempt_at = ?, check_at = ? WHERE id IN ("+marks(len(claimed), "?")+")",
			append([]any{until, until.Add(checkAfter)}, values(claimed)...)...)
		return err
	})
	return claimed, err
}

// UnclaimDelivery is for a delivery that was not tried after all, with the time to try it.
func (s *Store) UnclaimDelivery(ctx context.Context, d Due) error {
	at := d.At.UTC().Truncate(time.Millisecond)
	_, err := s.exec(ctx, "UPDATE deliveries SET next_attempt_at = ?, check_at = ? WHERE id = ? AND next_attempt_at IS NOT NULL", at, at.Add(checkAfter), d.Delivery)
	return err
}

// Waits tells whether a delivery still has to be done: it can be taken out of the queue while a
// server has it in hand.
func (s *Store) Waits(ctx context.Context, delivery uint64) (bool, error) {
	var waits bool
	err := s.db.QueryRowContext(ctx, "SELECT COUNT(*) > 0 FROM deliveries WHERE id = ? AND next_attempt_at IS NOT NULL", delivery).Scan(&waits)
	return waits, err
}
