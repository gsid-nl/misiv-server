// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

package store

import (
	"context"
	"database/sql"
	"errors"
	"time"

	"github.com/gsid-nl/misiv-server/internal/blob"
)

// Vacation is the answer that whoever writes to somebody who is away gets.
type Vacation struct {
	Enabled bool
	// Messages from From on and before To get it. The zero time is no limit.
	From, To time.Time
	// What is nil the server makes itself.
	Subject, Text, HTML *string
}

// answerAgain is how long the same person does not get another answer.
const answerAgain = 7 * 24 * time.Hour

const vacationColumns = "v.is_enabled, v.from_date, v.to_date, v.subject, v.text_body, v.html_body"

func (v *Vacation) scan(row *sql.Row, more ...any) error {
	var from, to sql.NullTime
	err := row.Scan(append([]any{&v.Enabled, &from, &to, &v.Subject, &v.Text, &v.HTML}, more...)...)
	v.From, v.To = from.Time, to.Time
	return err
}

// Vacation gives the answer of an account. Who never had one has an empty one.
func (s *Store) Vacation(ctx context.Context, account uint64) (v Vacation, err error) {
	err = v.scan(s.db.QueryRowContext(ctx, "SELECT "+vacationColumns+" FROM vacations v WHERE v.account_id = ?", account))
	if errors.Is(err, sql.ErrNoRows) {
		err = nil
	}
	return v, err
}

// SetVacation changes the answer of an account. Who had the one before can get this one too.
func (s *Store) SetVacation(ctx context.Context, account uint64, v Vacation) error {
	date := func(t time.Time) any {
		if t.IsZero() {
			return nil
		}
		return t.UTC().Truncate(time.Second)
	}
	return s.change(ctx, account, func(tx *sql.Tx, modseq uint64) error {
		row := []any{v.Enabled, date(v.From), date(v.To), v.Subject, v.Text, v.HTML, modseq}
		if _, err := tx.ExecContext(ctx, `INSERT INTO vacations (account_id, is_enabled, from_date, to_date, subject, text_body, html_body, modseq) VALUES (?, ?, ?, ?, ?, ?, ?, ?)`+
			s.dialect.OnDuplicate("account_id", "is_enabled = ?, from_date = ?, to_date = ?, subject = ?, text_body = ?, html_body = ?, modseq = ?"), append(append([]any{account}, row...), row...)...); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, "UPDATE accounts SET is_away = ? WHERE id = ?", v.Enabled, account); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, "DELETE FROM vacation_answers WHERE account_id = ?", account)
		return err
	})
}

// MessageWhileAway is a message for somebody who is away.
type MessageWhileAway struct {
	Vacation
	Account    uint64
	ReceivedAt time.Time
	Content    blob.File
}

// AnswerOne gives a new message for somebody who is away to answer, and tells whether there was
// one. When answer fails it stays for later.
func (s *Store) AnswerOne(ctx context.Context, answer func(MessageWhileAway) error) (worked bool, err error) {
	// Not again after a deadlock: answer was called.
	err = s.try(ctx, func(tx *sql.Tx) error {
		var id uint64
		var m MessageWhileAway
		if err := tx.QueryRowContext(ctx, "SELECT message_id, account_id FROM vacation_messages ORDER BY message_id LIMIT 1 FOR UPDATE SKIP LOCKED").Scan(&id, &m.Account); err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				err = nil
			}
			return err
		}
		worked = true
		// The rest is not in this transaction: who sends something for the account has to wait for
		// nobody who waits for this one.
		var hash []byte
		err := m.scan(s.db.QueryRowContext(ctx, "SELECT "+vacationColumns+`, m.received_at, m.blob_hash FROM messages m JOIN vacations v ON v.account_id = m.account_id
			WHERE m.id = ? AND m.account_id = ? AND v.is_enabled = 1 AND (v.from_date IS NULL OR v.from_date <= m.received_at) AND (v.to_date IS NULL OR v.to_date > m.received_at)`,
			id, m.Account), &m.ReceivedAt, &hash)
		switch {
		case errors.Is(err, sql.ErrNoRows): // it is gone, or it came before or after
		case err != nil:
			return err
		default:
			if m.Content, err = s.OpenKnownBlob(ctx, blob.ID(hash)); errors.Is(err, blob.ErrNotFound) {
				break
			} else if err != nil {
				return err
			}
			err := answer(m)
			if err = errors.Join(err, m.Content.Close()); err != nil {
				return err
			}
		}
		_, err = tx.ExecContext(ctx, "DELETE FROM vacation_messages WHERE message_id = ?", id)
		return err
	})
	return worked && err == nil, err
}

// FirstAnswer tells whether somebody can have the answer of an account, and remembers that they
// have it now. It is true once in 7 days.
func (s *Store) FirstAnswer(ctx context.Context, account uint64, sender string) (bool, error) {
	now := s.now().UTC()
	result, err := s.exec(ctx, "INSERT INTO vacation_answers (account_id, sender, answered_at) VALUES (?, ?, ?)"+
		s.dialect.OnDuplicateIf("account_id, sender", "vacation_answers", "answered_at", "vacation_answers.answered_at <= ?"), account, sender, now, now.Add(-answerAgain))
	if err != nil {
		return false, err
	}
	n, err := result.RowsAffected()
	return n > 0, err
}

// ForgetAnswer is for an answer that could not be sent after FirstAnswer.
func (s *Store) ForgetAnswer(ctx context.Context, account uint64, sender string) error {
	_, err := s.exec(ctx, "DELETE FROM vacation_answers WHERE account_id = ? AND sender = ?", account, sender)
	return err
}

// RemoveOldAnswers removes who had an answer so long ago that they can have another one.
func (s *Store) RemoveOldAnswers(ctx context.Context) error {
	_, err := s.exec(ctx, "DELETE FROM vacation_answers WHERE answered_at <= ?", s.now().UTC().Add(-answerAgain))
	return err
}

// addMessagesWhileAway keeps a message that came in for those of the accounts that are away.
func addMessagesWhileAway(ctx context.Context, tx *sql.Tx, away []uint64, hash blob.ID) error {
	if len(away) == 0 {
		return nil
	}
	_, err := tx.ExecContext(ctx, "INSERT INTO vacation_messages (message_id, account_id) SELECT MAX(id), account_id FROM messages WHERE blob_hash = ? AND account_id IN ("+marks(len(away), "?")+") GROUP BY account_id",
		append([]any{hash[:]}, values(away)...)...)
	return err
}
