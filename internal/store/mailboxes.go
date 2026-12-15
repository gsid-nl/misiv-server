// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

package store

import (
	"context"
	"database/sql"
	"fmt"
	"strings"
	"unicode"
	"unicode/utf8"

	"golang.org/x/text/unicode/norm"
)

// The roles of mailboxes, with the names of JMAP.
const (
	RoleInbox   = "inbox"
	RoleDrafts  = "drafts"
	RoleSent    = "sent"
	RoleArchive = "archive"
	RoleJunk    = "junk"
	RoleTrash   = "trash"
)

// Mailbox is a folder of an account.
type Mailbox struct {
	ID uint64
	// Parent is 0 at the top level.
	Parent uint64
	Name   string
	// Role is empty for a mailbox without one.
	Role        string
	UIDValidity uint32
	// UIDNext is the UID the next message gets.
	UIDNext uint32
	ModSeq  uint64
}

// NewMailbox is a mailbox to make.
type NewMailbox struct {
	Parent uint64
	Name   string
	Role   string
}

// AddMailbox makes a mailbox in an account.
func (s *Store) AddMailbox(ctx context.Context, account uint64, m NewMailbox) (uint64, error) {
	var id uint64
	err := s.change(ctx, account, func(tx *sql.Tx, modseq uint64) error {
		if m.Parent != 0 {
			var one int
			if err := tx.QueryRowContext(ctx, "SELECT 1 FROM mailboxes WHERE id = ? AND account_id = ?", m.Parent, account).Scan(&one); err != nil {
				return fmt.Errorf("parent mailbox: %w", notFound(err))
			}
		}
		var err error
		id, err = s.addMailbox(ctx, tx, account, modseq, m)
		return err
	})
	return id, err
}

func (s *Store) addMailbox(ctx context.Context, tx *sql.Tx, account, modseq uint64, m NewMailbox) (uint64, error) {
	name := norm.NFC.String(m.Name)
	if err := checkMailboxName(name); err != nil {
		return 0, err
	}
	// The time, so a mailbox that is made again under the same name never gets the
	// UIDVALIDITY it had; one higher when two are made within a second.
	uidvalidity, err := next(ctx, tx,
		"UPDATE accounts SET last_uidvalidity = LAST_INSERT_ID(GREATEST(last_uidvalidity + 1, ?)) WHERE id = ?",
		s.now().Unix(), account)
	if err != nil {
		return 0, err
	}
	id, err := insert(ctx, tx,
		`INSERT INTO mailboxes (account_id, parent_id, name, role, uidvalidity, created_modseq, modseq)
		VALUES (?, ?, ?, ?, ?, ?, ?)`,
		account, m.Parent, name, sql.NullString{String: m.Role, Valid: m.Role != ""}, uidvalidity, modseq, modseq)
	if err != nil {
		return 0, fmt.Errorf("mailbox %q: %w", name, err)
	}
	return id, nil
}

// checkMailboxName refuses what JMAP and IMAP cannot both show. A slash is the separator
// of IMAP.
func checkMailboxName(name string) error {
	if name == "" || !utf8.ValidString(name) || utf8.RuneCountInString(name) > 255 {
		return fmt.Errorf("mailbox name %q: %w", name, ErrInvalid)
	}
	if strings.ContainsRune(name, '/') || strings.ContainsFunc(name, unicode.IsControl) || strings.TrimSpace(name) != name {
		return fmt.Errorf("mailbox name %q: %w", name, ErrInvalid)
	}
	return nil
}

// Mailboxes lists the mailboxes of an account.
func (s *Store) Mailboxes(ctx context.Context, account uint64) ([]Mailbox, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT id, parent_id, name, COALESCE(role, ''), uidvalidity, uidnext, modseq
		FROM mailboxes WHERE account_id = ? ORDER BY id`, account)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var list []Mailbox
	for rows.Next() {
		var m Mailbox
		if err := rows.Scan(&m.ID, &m.Parent, &m.Name, &m.Role, &m.UIDValidity, &m.UIDNext, &m.ModSeq); err != nil {
			return nil, err
		}
		list = append(list, m)
	}
	return list, rows.Err()
}

// MailboxByRole gives the mailbox of an account with a role, or ErrNotFound.
func (s *Store) MailboxByRole(ctx context.Context, account uint64, role string) (uint64, error) {
	var id uint64
	err := s.db.QueryRowContext(ctx, "SELECT id FROM mailboxes WHERE account_id = ? AND role = ?", account, role).Scan(&id)
	return id, notFound(err)
}
