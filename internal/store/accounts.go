// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"

	"github.com/gsid-nl/misiv-server/internal/address"
)

// AddDomain adds a domain the server receives mail for; name comes from address.Domain.
func (s *Store) AddDomain(ctx context.Context, name string) error {
	return s.transaction(ctx, func(tx *sql.Tx) error {
		if _, err := insert(ctx, tx, "INSERT INTO domains (name, created_at) VALUES (?, ?)", name, s.now()); err != nil {
			return fmt.Errorf("domain %s: %w", name, err)
		}
		return nil
	})
}

// NewAccount is an account to make.
type NewAccount struct {
	Address address.Address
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

// AddAccount makes an account with its first address, in a domain that exists, and its
// mailboxes.
func (s *Store) AddAccount(ctx context.Context, a NewAccount) (uint64, error) {
	var account uint64
	err := s.transaction(ctx, func(tx *sql.Tx) error {
		var err error
		account, err = insert(ctx, tx,
			"INSERT INTO accounts (name, password_hash, quota_bytes, modseq, created_at) VALUES (?, ?, ?, 1, ?)",
			a.Name, sql.NullString{String: a.PasswordHash, Valid: a.PasswordHash != ""},
			sql.NullInt64{Int64: a.Quota, Valid: a.Quota != 0}, s.now())
		if err != nil {
			return err
		}
		if err := s.addAddress(ctx, tx, account, a.Address, true); err != nil {
			return err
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

// AddAddress adds an alias to an account.
func (s *Store) AddAddress(ctx context.Context, account uint64, a address.Address) error {
	return s.transaction(ctx, func(tx *sql.Tx) error {
		return s.addAddress(ctx, tx, account, a, false)
	})
}

func (s *Store) addAddress(ctx context.Context, tx *sql.Tx, account uint64, a address.Address, primary bool) error {
	var domain uint64
	err := tx.QueryRowContext(ctx, "SELECT id FROM domains WHERE name = ?", a.Domain).Scan(&domain)
	if err != nil {
		return fmt.Errorf("domain %s: %w", a.Domain, notFound(err))
	}
	if _, err := insert(ctx, tx,
		"INSERT INTO addresses (domain_id, local_part, account_id, is_primary, created_at) VALUES (?, ?, ?, ?, ?)",
		domain, a.Local, account, primary, s.now()); err != nil {
		return fmt.Errorf("address %s: %w", a, err)
	}
	return nil
}

// FindAccount gives the account of an address, or ErrNotFound.
func (s *Store) FindAccount(ctx context.Context, a address.Address) (uint64, error) {
	var account uint64
	err := s.db.QueryRowContext(ctx, `SELECT a.account_id FROM addresses a JOIN domains d ON d.id = a.domain_id
		WHERE d.name = ? AND a.local_part = ?`, a.Domain, a.Local).Scan(&account)
	return account, notFound(err)
}

// FindRecipient gives the account that mail for an address goes to: ada+shop@example.com
// is ada@example.com, unless that whole address exists. It returns ErrNoDomain for a domain
// that is not ours and ErrNotFound for an address that does not exist in one that is.
func (s *Store) FindRecipient(ctx context.Context, a address.Address) (uint64, error) {
	base, _, _ := strings.Cut(a.Local, "+")
	var account sql.NullInt64
	err := s.db.QueryRowContext(ctx, `SELECT a.account_id FROM domains d
		LEFT JOIN addresses a ON a.domain_id = d.id AND a.local_part IN (?, ?)
		WHERE d.name = ? ORDER BY a.local_part = ? DESC LIMIT 1`, a.Local, base, a.Domain, a.Local).Scan(&account)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, ErrNoDomain
	}
	if err != nil {
		return 0, err
	}
	if !account.Valid {
		return 0, ErrNotFound
	}
	return uint64(account.Int64), nil
}

// CheckQuota returns ErrOverQuota when an account is full, or has no room for a message of
// this size (0 when the size is not known).
func (s *Store) CheckQuota(ctx context.Context, account uint64, size int64) error {
	used, quota, _, err := s.Usage(ctx, account)
	if err != nil {
		return err
	}
	if quota > 0 && (used >= quota || used+size > quota) {
		return ErrOverQuota
	}
	return nil
}

// Usage gives the bytes an account uses, its quota (0 is no limit) and its MODSEQ.
func (s *Store) Usage(ctx context.Context, account uint64) (used, quota int64, modseq uint64, err error) {
	err = s.db.QueryRowContext(ctx, "SELECT used_bytes, COALESCE(quota_bytes, 0), modseq FROM accounts WHERE id = ?", account).
		Scan(&used, &quota, &modseq)
	return used, quota, modseq, notFound(err)
}
