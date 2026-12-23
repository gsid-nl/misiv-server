// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

package store

import (
	"context"
	"database/sql"
	"fmt"
	"time"

	"github.com/gsid-nl/misiv-server/internal/address"
	"github.com/gsid-nl/misiv-server/internal/openpgp"
)

// OpenPGPKey is the public key that the server gives to whoever wants to write to an address.
type OpenPGPKey struct {
	openpgp.Key
	ChangedAt time.Time
}

// SetOpenPGPKey publishes the key of an address of an account, in the place of the one it had. It
// returns ErrNotFound when the account does not have that address.
func (s *Store) SetOpenPGPKey(ctx context.Context, account uint64, a address.Address, key openpgp.Key) error {
	return s.transaction(ctx, func(tx *sql.Tx) error {
		// The lock keeps the address with the account until the key is there, and the key goes when
		// the address does.
		var domain uint64
		if err := tx.QueryRowContext(ctx, `SELECT a.domain_id FROM addresses a JOIN domains d ON d.id = a.domain_id
			WHERE d.name = ? AND a.local_part = ? AND a.account_id = ? FOR UPDATE`, a.Domain, a.Local, account).Scan(&domain); err != nil {
			return fmt.Errorf("address %s: %w", a, notFound(err))
		}
		_, err := tx.ExecContext(ctx, "INSERT INTO openpgp_keys (domain_id, local_part, hash, content, fingerprint, changed_at) VALUES (?, ?, ?, ?, ?, ?)"+
			s.dialect.OnDuplicate("domain_id, local_part", "hash = VALUES(hash), content = VALUES(content), fingerprint = VALUES(fingerprint), changed_at = VALUES(changed_at)"),
			domain, a.Local, openpgp.Hash(a), key.Content, key.Fingerprint, s.now())
		return err
	})
}

// OpenPGPKey gives the key of an address, or ErrNotFound.
func (s *Store) OpenPGPKey(ctx context.Context, a address.Address) (OpenPGPKey, error) {
	var key OpenPGPKey
	err := s.db.QueryRowContext(ctx, `SELECT k.content, k.fingerprint, k.changed_at FROM openpgp_keys k JOIN domains d ON d.id = k.domain_id
		WHERE d.name = ? AND k.local_part = ?`, a.Domain, a.Local).Scan(&key.Content, &key.Fingerprint, &key.ChangedAt)
	if err != nil {
		err = fmt.Errorf("OpenPGP key of %s: %w", a, notFound(err))
	}
	return key, err
}

// OpenPGPKeyByHash gives a key by what openpgp.Hash makes of its address, or ErrNotFound.
func (s *Store) OpenPGPKeyByHash(ctx context.Context, domain string, hash []byte) ([]byte, error) {
	var content []byte
	err := s.db.QueryRowContext(ctx, "SELECT k.content FROM openpgp_keys k JOIN domains d ON d.id = k.domain_id WHERE d.name = ? AND k.hash = ? LIMIT 1",
		domain, hash).Scan(&content)
	return content, notFound(err)
}

// RemoveOpenPGPKey stops publishing the key of an address of an account, or returns ErrNotFound.
func (s *Store) RemoveOpenPGPKey(ctx context.Context, account uint64, a address.Address) error {
	result, err := s.exec(ctx, `DELETE FROM openpgp_keys WHERE domain_id = (SELECT id FROM domains WHERE name = ?) AND local_part = ?
		AND EXISTS (SELECT 1 FROM addresses a WHERE a.domain_id = openpgp_keys.domain_id AND a.local_part = openpgp_keys.local_part AND a.account_id = ?)`, a.Domain, a.Local, account)
	if err != nil {
		return err
	}
	if n, err := result.RowsAffected(); err != nil || n > 0 {
		return err
	}
	return fmt.Errorf("OpenPGP key of %s: %w", a, ErrNotFound)
}

// OpenPGPDomains gives the domains that have keys here.
func (s *Store) OpenPGPDomains(ctx context.Context) ([]string, error) {
	rows, err := s.db.QueryContext(ctx, "SELECT name FROM domains WHERE id IN (SELECT domain_id FROM openpgp_keys) ORDER BY name")
	if err != nil {
		return nil, err
	}
	var list []string
	err = scanAll(rows, func() error {
		var name string
		err := rows.Scan(&name)
		list = append(list, name)
		return err
	})
	return list, err
}

// HasOpenPGPKeys tells whether a domain is one of those.
func (s *Store) HasOpenPGPKeys(ctx context.Context, domain string) (has bool, err error) {
	err = s.db.QueryRowContext(ctx, "SELECT EXISTS (SELECT 1 FROM openpgp_keys k JOIN domains d ON d.id = k.domain_id WHERE d.name = ?)", domain).Scan(&has)
	return has, err
}
