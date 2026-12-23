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
func (s *Store) rememberWrittenTo(ctx context.Context, tx *sql.Tx, outgoing []any) error {
	// In order, so that two servers that do this do not wait for each other.
	_, err := tx.ExecContext(ctx, s.dialect.Ignore(`INSERT IGNORE INTO written_to (account_id, address) SELECT DISTINCT o.account_id, `+s.dialect.Lower("r.address")+`
		FROM outgoing o JOIN deliveries d ON d.outgoing_id = o.id JOIN recipients r ON r.delivery_id = d.id
		WHERE o.id IN (`+marks(len(outgoing), "?")+") AND o.account_id IS NOT NULL AND "+somebodyWrote+" ORDER BY 1, 2"), outgoing...)
	return err
}

// trust keeps that an account took a message of somebody out of Junk, as if it wrote to them. Or it
// forgets them when it put one there.
func (s *Store) trust(ctx context.Context, tx *sql.Tx, account uint64, author address.Address, trusted bool) error {
	if author.Domain == "" {
		return nil
	}
	query := s.dialect.Ignore("INSERT IGNORE INTO written_to (account_id, address) VALUES (?, ?)")
	if !trusted {
		query = "DELETE FROM written_to WHERE account_id = ? AND address = ?"
	}
	_, err := tx.ExecContext(ctx, query, account, strings.ToLower(author.String()))
	return err
}

// recentlySent is how many of the last messages of an account trusts looks at, besides what
// rememberWrittenTo kept: one that sends that many has others who read the answers.
const recentlySent = 10_000

// trusts tells whether an account ever wrote to an address, or took mail from it out of Junk. It is
// only asked for a message that would go there, so whoever sends mail does not have to wait for a
// list to be kept.
func (s *Store) trusts(ctx context.Context, account uint64, a address.Address) (trusted bool, err error) {
	addr := strings.ToLower(a.String())
	err = s.db.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM written_to WHERE account_id = ? AND address = ?)
		OR EXISTS (SELECT 1 FROM (SELECT id FROM outgoing WHERE account_id = ? ORDER BY created_at DESC LIMIT ?) sent
			`+s.dialect.StraightJoin()+` deliveries d ON d.outgoing_id = sent.id AND d.domain = ?
			`+s.dialect.StraightJoin()+` recipients r ON r.delivery_id = d.id AND `+s.dialect.Lower("r.address")+` = ?
			`+s.dialect.StraightJoin()+` outgoing o ON o.id = sent.id AND `+somebodyWrote+")",
		account, addr, account, recentlySent, a.Domain, addr).Scan(&trusted)
	return trusted, err
}
