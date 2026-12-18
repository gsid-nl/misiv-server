// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

package store

import (
	"context"

	"github.com/gsid-nl/misiv-server/internal/address"
)

// QuotaWarning is an account that is fuller than it was told, or emptier.
type QuotaWarning struct {
	Account     uint64
	Address     address.Address
	Used, Quota int64
	// Level is how full it is in percent, 0, 80 or 95, and Told the level it was told of.
	Level, Told int
}

// QuotaWarnings gives at most most accounts of which the level is another than they were told of.
func (s *Store) QuotaWarnings(ctx context.Context, most int) ([]QuotaWarning, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT c.id, a.local_part, d.name, c.used_bytes, c.quota_bytes, c.level, c.quota_warned
		FROM (SELECT id, used_bytes, quota_bytes, quota_warned,
				CASE WHEN used_bytes * 100 >= quota_bytes * 95 THEN 95 WHEN used_bytes * 100 >= quota_bytes * 80 THEN 80 ELSE 0 END AS level
			FROM accounts WHERE removed_at IS NULL AND quota_bytes > 0) c
		JOIN addresses a ON a.account_id = c.id AND a.is_primary = 1 JOIN domains d ON d.id = a.domain_id
		WHERE c.level <> c.quota_warned ORDER BY c.id LIMIT ?`, most)
	if err != nil {
		return nil, err
	}
	var list []QuotaWarning
	err = scanAll(rows, func() error {
		var w QuotaWarning
		err := rows.Scan(&w.Account, &w.Address.Local, &w.Address.Domain, &w.Used, &w.Quota, &w.Level, &w.Told)
		list = append(list, w)
		return err
	})
	return list, err
}

// QuotaWarned keeps the level that an account was told of.
func (s *Store) QuotaWarned(ctx context.Context, account uint64, level int) error {
	_, err := s.db.ExecContext(ctx, "UPDATE accounts SET quota_warned = ? WHERE id = ?", level, account)
	return err
}
