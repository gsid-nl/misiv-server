// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

package store

import (
	"context"
	"time"
)

// MTASTSPolicy gives the MTA-STS policy that is known of a domain, and the id DNS had for
// it. It returns ErrNotFound when there is none, or it expired.
func (s *Store) MTASTSPolicy(ctx context.Context, domain string) (id, policy string, err error) {
	err = s.db.QueryRowContext(ctx, "SELECT policy_id, policy FROM mta_sts_policies WHERE domain = ? AND expires_at > ?", domain, s.now()).Scan(&id, &policy)
	return id, policy, notFound(err)
}

// SaveMTASTSPolicy keeps the policy of a domain until it expires.
func (s *Store) SaveMTASTSPolicy(ctx context.Context, domain, id, policy string, expires time.Time) error {
	_, err := s.exec(ctx, `INSERT INTO mta_sts_policies (domain, policy_id, policy, expires_at) VALUES (?, ?, ?, ?)`+
		s.dialect.OnDuplicate("domain", "policy_id = VALUES(policy_id), policy = VALUES(policy), expires_at = VALUES(expires_at)"), domain, id, policy, expires.UTC())
	return err
}

// RemoveOldMTASTSPolicies removes the ones that expired.
func (s *Store) RemoveOldMTASTSPolicies(ctx context.Context) error {
	_, err := s.exec(ctx, "DELETE FROM mta_sts_policies WHERE expires_at <= ?", s.now())
	return err
}
