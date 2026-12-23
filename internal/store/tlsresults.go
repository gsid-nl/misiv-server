// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

package store

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"slices"
	"time"
)

const (
	// tlsReportAgain is how long after it was taken a report is made again, when it is not removed
	// by then.
	tlsReportAgain = time.Hour
	// keepTLSResults is how long that goes on.
	keepTLSResults = 4 * 24 * time.Hour
	tlsResultsMax  = 200
)

// TLSResult is how the encryption went of a number of connections to a domain, on one day.
type TLSResult struct {
	Day    time.Time
	Domain string
	// Detail is what they have in common, which the store does not read. It is at most 64 KB.
	Detail   []byte
	Sessions uint32
	// SendAt is when the report of the day goes. The first one counts.
	SendAt time.Time
}

// AddTLSResults adds connections to those that are known.
func (s *Store) AddTLSResults(ctx context.Context, list []TLSResult) error {
	for part := range slices.Chunk(list, tlsResultsMax) {
		args := make([]any, 0, 6*len(part))
		for _, r := range part {
			hash := sha256.Sum256(r.Detail)
			args = append(args, r.Day.Format(time.DateOnly), r.Domain, hash[:], r.Detail, r.Sessions, r.SendAt.UTC())
		}
		if _, err := s.exec(ctx, "INSERT INTO tls_results (day, domain, detail_hash, detail, sessions, send_at) VALUES "+marks(len(part), "(?, ?, ?, ?, ?, ?)")+
			s.dialect.OnDuplicate("day, domain, detail_hash", "sessions = tls_results.sessions + VALUES(sessions)"), args...); err != nil {
			return err
		}
	}
	return nil
}

// TakeTLSResults gives all results of a day and a domain of which the report is due, and nobody
// else gets them for an hour. Remove them when the report is on its way. Without any it returns
// ErrNotFound.
func (s *Store) TakeTLSResults(ctx context.Context) (list []TLSResult, err error) {
	err = s.transaction(ctx, func(tx *sql.Tx) error {
		list = nil
		var day, domain string
		now := s.now()
		if err := tx.QueryRowContext(ctx, "SELECT CAST(day AS CHAR(10)), domain FROM tls_results WHERE send_at <= ? ORDER BY send_at LIMIT 1 FOR UPDATE", now).Scan(&day, &domain); err != nil {
			return notFound(err)
		}
		if _, err := tx.ExecContext(ctx, "UPDATE tls_results SET send_at = ? WHERE day = ? AND domain = ?", now.Add(tlsReportAgain), day, domain); err != nil {
			return err
		}
		at, err := time.Parse(time.DateOnly, day)
		if err != nil {
			return err
		}
		rows, err := tx.QueryContext(ctx, "SELECT detail, sessions FROM tls_results WHERE day = ? AND domain = ? ORDER BY sessions DESC, detail_hash", day, domain)
		if err != nil {
			return err
		}
		return scanAll(rows, func() error {
			r := TLSResult{Day: at, Domain: domain}
			err := rows.Scan(&r.Detail, &r.Sessions)
			list = append(list, r)
			return err
		})
	})
	return list, err
}

// RemoveTLSResults is for when the report of a day to a domain is on its way, or nobody wants it.
func (s *Store) RemoveTLSResults(ctx context.Context, day time.Time, domain string) error {
	_, err := s.exec(ctx, "DELETE FROM tls_results WHERE day = ? AND domain = ?", day.Format(time.DateOnly), domain)
	return err
}

// RemoveOldTLSResults removes those of which the report did not get through for days.
func (s *Store) RemoveOldTLSResults(ctx context.Context) error {
	_, err := s.exec(ctx, "DELETE FROM tls_results WHERE day < ?", s.now().Add(-keepTLSResults).Format(time.DateOnly))
	return err
}
