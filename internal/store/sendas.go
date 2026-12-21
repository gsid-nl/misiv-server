// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

package store

import (
	"context"
	"database/sql"
)

// AnyDomain in the domains an account can send as is every domain.
const AnyDomain = "*"

// maxLimit is the most recipients per hour an account can have, below the most the column holds.
const maxLimit = 1_000_000_000

// SendsAs tells whether an account can send as every address of a domain: a login of a program
// that sends for others, such as the websites of a hosting company.
func (s *Store) SendsAs(ctx context.Context, account uint64, domain string) (bool, error) {
	var yes bool
	err := s.db.QueryRowContext(ctx, "SELECT EXISTS (SELECT 1 FROM send_as WHERE account_id = ? AND domain IN (?, ?))", account, domain, AnyDomain).Scan(&yes)
	return yes, err
}

// RecipientsPerHour gives how many recipients an account can send to in an hour, 0 for no limit,
// and whether it has a limit of its own. When not, the server says (MISIV_RECIPIENTS_PER_HOUR).
func (s *Store) RecipientsPerHour(ctx context.Context, account uint64) (limit int, own bool, err error) {
	var n sql.NullInt64
	if err := s.db.QueryRowContext(ctx, "SELECT recipients_per_hour FROM accounts WHERE id = ?", account).Scan(&n); err != nil {
		return 0, false, notFound(err)
	}
	return int(n.Int64), n.Valid, nil
}

// setSendsAs puts the domains an account can send as in the place of those it had.
func setSendsAs(ctx context.Context, tx *sql.Tx, account uint64, domains []string) error {
	if _, err := tx.ExecContext(ctx, "DELETE FROM send_as WHERE account_id = ?", account); err != nil {
		return err
	}
	for _, d := range domains {
		if _, err := tx.ExecContext(ctx, "INSERT INTO send_as (account_id, domain) VALUES (?, ?)", account, d); err != nil {
			return err
		}
	}
	return nil
}
