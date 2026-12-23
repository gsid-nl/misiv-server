// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

package store

import (
	"context"
	"database/sql"
	"fmt"

	"github.com/gsid-nl/misiv-server/internal/address"
	"github.com/gsid-nl/misiv-server/internal/arc"
)

// AddDomain adds a domain the server receives mail for; name comes from address.Domain. Mail
// from it is signed with the keys.
func (s *Store) AddDomain(ctx context.Context, name string, keys ...arc.Key) error {
	return s.transaction(ctx, func(tx *sql.Tx) error {
		id, err := s.insert(ctx, tx, "INSERT INTO domains (name, created_at) VALUES (?, ?)", name, s.now())
		if err != nil {
			return fmt.Errorf("domain %s: %w", name, err)
		}
		for _, key := range keys {
			if err := s.addDKIMKey(ctx, tx, id, key, true); err != nil {
				return err
			}
		}
		return nil
	})
}

// NewAccount is an account to make.
type NewAccount struct {
	Address address.Address
	// Aliases are the other addresses it gets.
	Aliases []address.Address
	// Name is for people to read.
	Name string
	// PasswordHash comes from password.Hash; empty is an account without a password.
	PasswordHash string
	// Quota is in bytes; 0 is no limit.
	Quota int64
}

// The mailboxes of a new account. Clients show the ones with a role in their own language.
var defaultMailboxes = []struct{ name, role string }{
	{"Inbox", RoleInbox},
	{"Drafts", RoleDrafts},
	{"Sent", RoleSent},
	{"Archive", RoleArchive},
	{"Junk", RoleJunk},
	{"Trash", RoleTrash},
}

// AddAccount makes an account with its addresses, in domains that exist, and its mailboxes.
func (s *Store) AddAccount(ctx context.Context, a NewAccount) (uint64, error) {
	var account uint64
	err := s.transaction(ctx, func(tx *sql.Tx) error {
		var err error
		account, err = s.insert(ctx, tx,
			"INSERT INTO accounts (name, password_hash, quota_bytes, modseq, created_at) VALUES (?, ?, ?, 1, ?)",
			a.Name, sql.NullString{String: a.PasswordHash, Valid: a.PasswordHash != ""},
			sql.NullInt64{Int64: a.Quota, Valid: a.Quota != 0}, s.now())
		if err != nil {
			return err
		}
		for i, one := range append([]address.Address{a.Address}, a.Aliases...) {
			if err := s.addAddress(ctx, tx, account, one, i == 0); err != nil {
				return err
			}
			if _, err := s.addIdentity(ctx, tx, account, 1, Identity{Name: a.Name, Email: one.String()}); err != nil {
				return err
			}
		}
		for _, m := range defaultMailboxes {
			if _, err := s.addMailbox(ctx, tx, account, 1, NewMailbox{Name: m.name, Role: m.role}); err != nil {
				return err
			}
		}
		return nil
	})
	return account, err
}

// AddAddress adds an alias to an account, which can then send as that.
func (s *Store) AddAddress(ctx context.Context, account uint64, a address.Address) error {
	return s.change(ctx, account, func(tx *sql.Tx, modseq uint64) error {
		if err := s.addAddress(ctx, tx, account, a, false); err != nil {
			return err
		}
		var name string
		if err := tx.QueryRowContext(ctx, "SELECT name FROM accounts WHERE id = ?", account).Scan(&name); err != nil {
			return err
		}
		_, err := s.addIdentity(ctx, tx, account, modseq, Identity{Name: name, Email: a.String()})
		return err
	})
}

func (s *Store) addAddress(ctx context.Context, tx *sql.Tx, account uint64, a address.Address, primary bool) error {
	domain, err := domainID(ctx, tx, a.Domain)
	if err != nil {
		return err
	}
	// One that only forwards becomes an address of the account, and goes on forwarding.
	result, err := tx.ExecContext(ctx, "UPDATE addresses SET account_id = ?, is_primary = ? WHERE domain_id = ? AND local_part = ? AND account_id IS NULL",
		account, primary, domain, a.Local)
	if err != nil {
		return err
	}
	if n, err := result.RowsAffected(); err != nil || n == 1 {
		return err
	}
	if err := addRow(ctx, tx, "INSERT INTO addresses (domain_id, local_part, account_id, is_primary, created_at) VALUES (?, ?, ?, ?, ?)",
		domain, a.Local, account, primary, s.now()); err != nil {
		return fmt.Errorf("address %s: %w", a, err)
	}
	return nil
}

// FindAccount gives the account of an address, or ErrNotFound.
func (s *Store) FindAccount(ctx context.Context, a address.Address) (uint64, error) {
	var account uint64
	err := s.db.QueryRowContext(ctx, `SELECT a.account_id FROM addresses a JOIN domains d ON d.id = a.domain_id
		WHERE d.name = ? AND a.local_part = ? AND a.account_id IS NOT NULL`, a.Domain, a.Local).Scan(&account)
	return account, notFound(err)
}

// Usage gives the bytes an account uses, its quota (0 is no limit) and its MODSEQ.
func (s *Store) Usage(ctx context.Context, account uint64) (used, quota int64, modseq uint64, err error) {
	err = s.db.QueryRowContext(ctx, "SELECT used_bytes, COALESCE(quota_bytes, 0), modseq FROM accounts WHERE id = ?", account).
		Scan(&used, &quota, &modseq)
	return used, quota, modseq, notFound(err)
}
