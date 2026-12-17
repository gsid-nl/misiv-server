// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

package store

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"errors"
	"fmt"

	"github.com/gsid-nl/misiv-server/internal/blob"
	"github.com/gsid-nl/misiv-server/internal/db"
)

// SieveScript is a Sieve script of an account (RFC 5228).
type SieveScript struct {
	ID   uint64
	Name string
	// Hash is the SHA-256 of the content, which is its blob ID.
	Hash   blob.ID
	Active bool
	// Content is only there when it is asked for.
	Content []byte
}

const (
	// MaxSieveScripts is how many scripts an account can have, and MaxSieveName how many
	// characters the name of one has at most.
	MaxSieveScripts = 100
	MaxSieveName    = 512
)

var (
	// ErrActive: a script that is active cannot be removed.
	ErrActive = errors.New("the script is active")
	// ErrTooManyScripts: the account has MaxSieveScripts already. It is an ErrInvalid as well.
	ErrTooManyScripts = fmt.Errorf("an account has at most %d scripts: %w", MaxSieveScripts, ErrInvalid)
)

const sieveColumns = "id, name, hash, is_active"

func (sc *SieveScript) scan(row interface{ Scan(...any) error }, more ...any) error {
	var hash []byte
	err := row.Scan(append([]any{&sc.ID, &sc.Name, &hash, &sc.Active}, more...)...)
	copy(sc.Hash[:], hash)
	return err
}

// SieveScripts gives the scripts of an account, without their content, oldest first.
func (s *Store) SieveScripts(ctx context.Context, account uint64) ([]SieveScript, error) {
	rows, err := s.db.QueryContext(ctx, "SELECT "+sieveColumns+" FROM sieve_scripts WHERE account_id = ? ORDER BY id", account)
	if err != nil {
		return nil, err
	}
	var list []SieveScript
	return list, scanAll(rows, func() error {
		var sc SieveScript
		err := sc.scan(rows)
		list = append(list, sc)
		return err
	})
}

// SieveScript gives a script of an account with its content, or ErrNotFound.
func (s *Store) SieveScript(ctx context.Context, account, id uint64) (SieveScript, error) {
	var sc SieveScript
	err := sc.scan(s.db.QueryRowContext(ctx, "SELECT "+sieveColumns+", content FROM sieve_scripts WHERE id = ? AND account_id = ?", id, account), &sc.Content)
	return sc, notFound(err)
}

// SieveScriptNamed gives a script of an account by its name, with its content, or ErrNotFound.
func (s *Store) SieveScriptNamed(ctx context.Context, account uint64, name string) (SieveScript, error) {
	var sc SieveScript
	err := sc.scan(s.db.QueryRowContext(ctx, "SELECT "+sieveColumns+", content FROM sieve_scripts WHERE account_id = ? AND name = ?", account, name), &sc.Content)
	return sc, notFound(err)
}

// ActiveSieveScript gives the active script of an account with its content, or ErrNotFound.
func (s *Store) ActiveSieveScript(ctx context.Context, account uint64) (SieveScript, error) {
	var sc SieveScript
	err := sc.scan(s.db.QueryRowContext(ctx, "SELECT "+sieveColumns+", content FROM sieve_scripts WHERE account_id = ? AND is_active = 1", account), &sc.Content)
	return sc, notFound(err)
}

func checkSieveName(name string) error {
	if name == "" || len([]rune(name)) > MaxSieveName {
		return fmt.Errorf("a script needs a name of at most %d characters: %w", MaxSieveName, ErrInvalid)
	}
	return nil
}

// AddSieveScript adds a script that is not active. It returns ErrExists when the name is
// taken, and ErrInvalid when the account has too many scripts.
func (s *Store) AddSieveScript(ctx context.Context, account uint64, name string, content []byte) (id uint64, err error) {
	if err := checkSieveName(name); err != nil {
		return 0, err
	}
	hash := sha256.Sum256(content)
	err = s.change(ctx, account, func(tx *sql.Tx, modseq uint64) error {
		var count int
		if err := tx.QueryRowContext(ctx, "SELECT COUNT(*) FROM sieve_scripts WHERE account_id = ?", account).Scan(&count); err != nil {
			return err
		}
		if count >= MaxSieveScripts {
			return ErrTooManyScripts
		}
		id, err = insert(ctx, tx, "INSERT INTO sieve_scripts (account_id, name, hash, content, created_modseq, modseq) VALUES (?, ?, ?, ?, ?, ?)",
			account, name, hash[:], content, modseq, modseq)
		return err
	})
	return id, err
}

// UpdateSieveScript renames a script when name is not empty, and changes its content when
// content is not nil.
func (s *Store) UpdateSieveScript(ctx context.Context, account, id uint64, name string, content []byte) error {
	columns, args := "modseq = ?", []any{}
	if name != "" {
		if err := checkSieveName(name); err != nil {
			return err
		}
		columns, args = columns+", name = ?", append(args, name)
	}
	if content != nil {
		hash := sha256.Sum256(content)
		columns, args = columns+", hash = ?, content = ?", append(args, hash[:], content)
	}
	return s.change(ctx, account, func(tx *sql.Tx, modseq uint64) error {
		err := one(tx.ExecContext(ctx, "UPDATE sieve_scripts SET "+columns+" WHERE id = ? AND account_id = ?", append(append([]any{modseq}, args...), id, account)...))
		if db.IsDuplicate(err) {
			return ErrExists
		}
		return err
	})
}

// DestroySieveScript removes a script. It returns ErrActive when it is the active one.
func (s *Store) DestroySieveScript(ctx context.Context, account, id uint64) error {
	return s.change(ctx, account, func(tx *sql.Tx, modseq uint64) error {
		var active bool
		err := tx.QueryRowContext(ctx, "SELECT is_active FROM sieve_scripts WHERE id = ? AND account_id = ? FOR UPDATE", id, account).Scan(&active)
		if err != nil {
			return notFound(err)
		}
		if active {
			return ErrActive
		}
		return destroyOne(ctx, tx, "DELETE FROM sieve_scripts WHERE id = ? AND account_id = ?", account, id, modseq, KindSieve)
	})
}

// ActivateSieveScript makes a script the active one, or none when id is 0.
func (s *Store) ActivateSieveScript(ctx context.Context, account, id uint64) error {
	return s.change(ctx, account, func(tx *sql.Tx, modseq uint64) error {
		if id != 0 {
			var active bool
			if err := tx.QueryRowContext(ctx, "SELECT is_active FROM sieve_scripts WHERE id = ? AND account_id = ? FOR UPDATE", id, account).Scan(&active); err != nil {
				return notFound(err)
			}
			if active {
				return errUnchanged
			}
		}
		result, err := tx.ExecContext(ctx, "UPDATE sieve_scripts SET is_active = (id = ?), modseq = ? WHERE account_id = ? AND (is_active = 1 OR id = ?)", id, modseq, account, id)
		if err != nil {
			return err
		}
		if n, err := result.RowsAffected(); err != nil || n == 0 {
			if err == nil {
				err = errUnchanged
			}
			return err
		}
		_, err = tx.ExecContext(ctx, "UPDATE accounts SET has_sieve = ? WHERE id = ?", id != 0, account)
		return err
	})
}
