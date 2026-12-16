// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

package store

import (
	"context"
	"database/sql"
	"strings"

	"github.com/gsid-nl/misiv-server/internal/address"
)

// somebodyWrote is for messages in outgoing that the account wrote itself: it did not write one
// that an address of it forwarded, and one without a sender is an answer of somebody who is away.
const somebodyWrote = "o.sender <> '' AND o.forwarded_for = ''"

// rememberWrittenTo keeps whom accounts wrote to with messages that are removed from outgoing.
func rememberWrittenTo(ctx context.Context, tx *sql.Tx, outgoing []any) error {
	// In order, so that two servers that do this do not wait for each other.
	_, err := tx.ExecContext(ctx, `INSERT IGNORE INTO written_to (account_id, address) SELECT DISTINCT o.account_id, LOWER(r.address)
		FROM outgoing o JOIN deliveries d ON d.outgoing_id = o.id JOIN recipients r ON r.delivery_id = d.id
		WHERE o.id IN (`+marks(len(outgoing), "?")+") AND o.account_id IS NOT NULL AND "+somebodyWrote+" ORDER BY 1, 2", outgoing...)
	return err
}

// recentlySent is how many of the last messages of an account wroteTo looks at, besides what
// rememberWrittenTo kept: one that sends that many has others who read the answers.
const recentlySent = 10_000

// wroteTo tells whether an account ever wrote to an address. It is only asked for a message that
// would go to Junk, so whoever sends mail does not have to wait for a list to be kept.
func (s *Store) wroteTo(ctx context.Context, account uint64, a address.Address) (wrote bool, err error) {
	addr := strings.ToLower(a.String())
	err = s.db.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM written_to WHERE account_id = ? AND address = ?)
		OR EXISTS (SELECT 1 FROM (SELECT id FROM outgoing WHERE account_id = ? ORDER BY created_at DESC LIMIT ?) sent
			STRAIGHT_JOIN deliveries d ON d.outgoing_id = sent.id AND d.domain = ?
			STRAIGHT_JOIN recipients r ON r.delivery_id = d.id AND LOWER(r.address) = ?
			STRAIGHT_JOIN outgoing o ON o.id = sent.id AND `+somebodyWrote+")",
		account, addr, account, recentlySent, a.Domain, addr).Scan(&wrote)
	return wrote, err
}
