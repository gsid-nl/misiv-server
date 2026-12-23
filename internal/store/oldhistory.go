// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/gsid-nl/misiv-server/internal/uidset"
)

const (
	// keepHistory is how long it is known what was destroyed. A client that was away for longer
	// reads everything again.
	keepHistory = 90 * 24 * time.Hour
	// markEvery is how often the MODSEQ of an account is remembered with the date.
	markEvery = 7 * 24 * time.Hour
	// refuseFirst is how long after an account got another history_from the rows go: who began to
	// read before that is ready by then.
	refuseFirst = 10 * time.Minute
)

// These are how many rows go in one transaction, because others wait for the accounts in it. Tests
// change them.
var markTogether, forgetTogether = 50, 5000

// lastMark is SQL for the MODSEQ of the last mark of the account a.
const lastMark = "COALESCE((SELECT MAX(m.modseq) FROM history_marks m WHERE m.account_id = a.id), 0)"

// MarkHistory remembers how far each account is now, once a week, when something was destroyed in
// it. ForgetOldHistory needs it, because those rows have no date. Several servers can do it at the
// same time.
func (s *Store) MarkHistory(ctx context.Context) error {
	after := uint64(0)
	for {
		rows, err := s.db.QueryContext(ctx, `SELECT a.id, a.modseq FROM accounts a WHERE a.id > ? AND a.removed_at IS NULL
			AND NOT EXISTS (SELECT 1 FROM history_marks m WHERE m.account_id = a.id AND m.marked_at > ?)
			AND (EXISTS (SELECT 1 FROM destroyed d WHERE d.account_id = a.id AND d.modseq > `+lastMark+`)
				OR EXISTS (SELECT 1 FROM mailboxes b JOIN expunged_uids e ON e.mailbox_id = b.id WHERE b.account_id = a.id AND e.modseq > `+lastMark+`))
			ORDER BY a.id LIMIT ?`, after, s.now().Add(-markEvery), markTogether)
		if err != nil {
			return err
		}
		var args []any
		if err := scanAll(rows, func() error {
			var modseq uint64
			err := rows.Scan(&after, &modseq)
			args = append(args, after, modseq, s.now())
			return err
		}); err != nil || len(args) == 0 {
			return err
		}
		// IGNORE is for an account that was removed just now, and for another server.
		if _, err := s.exec(ctx, s.dialect.Ignore("INSERT IGNORE INTO history_marks (account_id, modseq, marked_at) VALUES "+marks(len(args)/3, "(?, ?, ?)")), args...); err != nil {
			return err
		}
	}
}

// ForgetOldHistory removes what is known of everything that was destroyed long ago. First a client
// with such an old state hears that it must read everything again, and the next time the rows go.
// The UIDs in IMAP stay, but together in one row. Several servers can do it at the same time.
func (s *Store) ForgetOldHistory(ctx context.Context) error {
	after := uint64(0)
	for {
		var account, until uint64
		err := s.db.QueryRowContext(ctx, "SELECT account_id, MAX(modseq) FROM history_marks WHERE marked_at <= ? AND account_id > ? GROUP BY account_id ORDER BY account_id LIMIT 1",
			s.now().Add(-keepHistory), after).Scan(&account, &until)
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		if err := s.forget(ctx, account, until); err != nil {
			return fmt.Errorf("account %d: %w", account, err)
		}
		after = account
	}
}

// forget does that for one account, up to a MODSEQ.
func (s *Store) forget(ctx context.Context, account, until uint64) error {
	rows, err := s.db.QueryContext(ctx, "SELECT id FROM mailboxes b WHERE account_id = ? AND EXISTS (SELECT 1 FROM expunged_uids WHERE mailbox_id = b.id AND modseq <= ?)", account, until)
	if err != nil {
		return err
	}
	var mailboxes []uint64
	if err := scanAll(rows, func() error {
		var id uint64
		err := rows.Scan(&id)
		mailboxes = append(mailboxes, id)
		return err
	}); err != nil {
		return err
	}
	for _, mailbox := range mailboxes {
		for more := true; more; {
			if err := s.transaction(ctx, func(tx *sql.Tx) (err error) { more, err = s.foldExpunged(ctx, tx, mailbox, until); return err }); err != nil {
				return err
			}
		}
	}

	var last, from uint64
	if err := s.db.QueryRowContext(ctx, "SELECT COALESCE((SELECT MAX(modseq) FROM destroyed WHERE account_id = a.id AND modseq <= ?), 0), a.history_from FROM accounts a WHERE a.id = ?",
		until, account).Scan(&last, &from); err != nil {
		return ignoreNotFound(notFound(err)) // the account is gone, and so is all of it
	}
	if last > from {
		return s.transaction(ctx, func(tx *sql.Tx) error {
			if _, err := tx.ExecContext(ctx, "UPDATE accounts SET history_from = GREATEST(history_from, ?) WHERE id = ?", last, account); err != nil {
				return err
			}
			_, err := tx.ExecContext(ctx, "UPDATE history_marks SET marked_at = ? WHERE account_id = ? AND modseq <= ?", s.now().Add(refuseFirst-keepHistory), account, until)
			return err
		})
	}
	for {
		result, err := s.exec(ctx, s.dialect.DeleteSome("destroyed", "account_id = ? AND modseq <= ?", "?"), account, min(until, from), forgetTogether)
		if err != nil {
			return err
		}
		if n, err := result.RowsAffected(); err != nil {
			return err
		} else if int(n) < forgetTogether {
			break
		}
	}
	_, err = s.exec(ctx, "DELETE FROM history_marks WHERE account_id = ? AND modseq <= ?", account, until)
	return err
}

func ignoreNotFound(err error) error {
	if errors.Is(err, ErrNotFound) {
		return nil
	}
	return err
}

// expungedSet are the UIDs of a mailbox that were expunged long ago, up to a MODSEQ.
type expungedSet struct {
	modseq uint64
	uids   uidset.Set
}

// oldExpunged reads the set of a mailbox, which is empty when there is none. lock goes after the
// query.
func (s *Store) oldExpunged(ctx context.Context, from querier, mailbox uint64, lock string) (set expungedSet, err error) {
	rows, err := from.QueryContext(ctx, "SELECT modseq, uids FROM expunged_sets WHERE mailbox_id = ?"+lock, mailbox)
	if err != nil {
		return set, err
	}
	return set, scanAll(rows, func() error {
		var packed []byte
		err := rows.Scan(&set.modseq, &packed)
		if err == nil {
			set.uids, err = uidset.Unpack(packed)
		}
		return err
	})
}

// foldExpunged puts old rows of expunged_uids together in the set of the mailbox, and tells whether
// there can be more.
func (s *Store) foldExpunged(ctx context.Context, tx *sql.Tx, mailbox, until uint64) (more bool, err error) {
	rows, err := tx.QueryContext(ctx, "SELECT uid, modseq FROM expunged_uids WHERE mailbox_id = ? AND modseq <= ? ORDER BY modseq LIMIT ? FOR UPDATE", mailbox, until, forgetTogether)
	if err != nil {
		return false, err
	}
	var ranges []uidset.Range
	var last uint64
	args := []any{mailbox}
	if err := scanAll(rows, func() error {
		var uid uint32
		err := rows.Scan(&uid, &last)
		ranges, args = append(ranges, uidset.Range{First: uid, Last: uid}), append(args, uid)
		return err
	}); err != nil || len(ranges) == 0 {
		return false, err
	}
	old, err := s.oldExpunged(ctx, tx, mailbox, " FOR UPDATE")
	if err != nil {
		return false, err
	}
	all := uidset.Of(slices.Concat(old.uids, ranges)...)
	if _, err := tx.ExecContext(ctx, "INSERT INTO expunged_sets (mailbox_id, modseq, uids) VALUES (?, ?, ?)"+s.dialect.OnDuplicate("mailbox_id", "modseq = VALUES(modseq), uids = VALUES(uids)"),
		mailbox, max(old.modseq, last), all.Pack()); err != nil {
		return false, err
	}
	_, err = tx.ExecContext(ctx, "DELETE FROM expunged_uids WHERE mailbox_id = ? AND uid IN ("+marks(len(ranges), "?")+")", args...)
	return len(ranges) == forgetTogether, err
}
