// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"unicode"
	"unicode/utf8"

	"golang.org/x/text/unicode/norm"

	"github.com/gsid-nl/misiv-server/internal/db"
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
	// SortOrder is where a client shows it: lower is higher up.
	SortOrder    uint32
	IsSubscribed bool
	// Total is how many messages are in it, Unseen how many of them are neither seen nor a
	// draft.
	Total, Unseen int
	// ModSeq is of the mailbox itself, CountsModSeq of the two counts.
	ModSeq, CountsModSeq uint64
}

// NewMailbox is a mailbox to make.
type NewMailbox struct {
	Parent uint64
	Name   string
	Role   string
	// SortOrder and NotSubscribed are as in Mailbox.
	SortOrder     uint32
	NotSubscribed bool
}

var (
	// ErrHasChildren: the mailbox has mailboxes in it.
	ErrHasChildren = errors.New("the mailbox has other mailboxes in it")
	// ErrHasMessages: the mailbox has messages in it.
	ErrHasMessages = errors.New("the mailbox has messages in it")
)

// MaxMailboxDepth is how deep mailboxes can be in each other.
const MaxMailboxDepth = 20

// AddMailbox makes a mailbox in an account.
func (s *Store) AddMailbox(ctx context.Context, account uint64, m NewMailbox) (uint64, error) {
	var id uint64
	err := s.change(ctx, account, func(tx *sql.Tx, modseq uint64) error {
		err := checkParent(ctx, tx, account, 0, m.Parent)
		if err != nil {
			return err
		}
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
		`INSERT INTO mailboxes (account_id, parent_id, name, role, uidvalidity, created_modseq, modseq, counts_modseq, sort_order, is_subscribed)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		account, m.Parent, name, sql.NullString{String: m.Role, Valid: m.Role != ""}, uidvalidity, modseq, modseq, modseq, m.SortOrder, !m.NotSubscribed)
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
		`SELECT id, parent_id, name, COALESCE(role, ''), uidvalidity, uidnext, modseq, counts_modseq, sort_order, is_subscribed, total, unseen
		FROM mailboxes WHERE account_id = ? ORDER BY id`, account)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var list []Mailbox
	for rows.Next() {
		var m Mailbox
		if err := rows.Scan(&m.ID, &m.Parent, &m.Name, &m.Role, &m.UIDValidity, &m.UIDNext, &m.ModSeq, &m.CountsModSeq,
			&m.SortOrder, &m.IsSubscribed, &m.Total, &m.Unseen); err != nil {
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

// checkParent tells whether a mailbox can be in parent: one of the account, and not in the
// mailbox itself.
func checkParent(ctx context.Context, tx *sql.Tx, account, mailbox, parent uint64) error {
	for depth := 1; parent != 0; depth++ {
		if parent == mailbox && mailbox != 0 || depth > MaxMailboxDepth {
			return fmt.Errorf("parent mailbox: %w", ErrInvalid)
		}
		if err := tx.QueryRowContext(ctx, "SELECT parent_id FROM mailboxes WHERE id = ? AND account_id = ?", parent, account).Scan(&parent); err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return fmt.Errorf("parent mailbox: %w", ErrInvalid)
			}
			return err
		}
	}
	return nil
}

// MailboxUpdate is a change of a mailbox; nil is what stays.
type MailboxUpdate struct {
	Name         *string
	Parent       *uint64
	Role         *string
	SortOrder    *uint32
	IsSubscribed *bool
}

// UpdateMailbox changes a mailbox.
func (s *Store) UpdateMailbox(ctx context.Context, account, id uint64, u MailboxUpdate) error {
	return s.change(ctx, account, func(tx *sql.Tx, modseq uint64) error {
		var columns []string
		var args []any
		set := func(column string, value any) {
			columns = append(columns, column+" = ?")
			args = append(args, value)
		}
		var one int
		if err := tx.QueryRowContext(ctx, "SELECT 1 FROM mailboxes WHERE id = ? AND account_id = ?", id, account).Scan(&one); err != nil {
			return notFound(err)
		}
		if u.Name != nil {
			name := norm.NFC.String(*u.Name)
			if err := checkMailboxName(name); err != nil {
				return err
			}
			set("name", name)
		}
		if u.Parent != nil {
			if err := checkParent(ctx, tx, account, id, *u.Parent); err != nil {
				return err
			}
			set("parent_id", *u.Parent)
		}
		if u.Role != nil {
			set("role", sql.NullString{String: *u.Role, Valid: *u.Role != ""})
		}
		if u.SortOrder != nil {
			set("sort_order", *u.SortOrder)
		}
		if u.IsSubscribed != nil {
			set("is_subscribed", *u.IsSubscribed)
		}
		if len(columns) == 0 {
			return errUnchanged
		}
		set("modseq", modseq)
		_, err := tx.ExecContext(ctx, "UPDATE mailboxes SET "+strings.Join(columns, ", ")+" WHERE id = ?", append(args, id)...)
		if db.IsDuplicate(err) {
			return ErrExists
		}
		return err
	})
}

// DestroyMailbox removes a mailbox. With messages in it that only works when they may go
// too: a message that is in no other mailbox is gone then. The inbox always stays.
func (s *Store) DestroyMailbox(ctx context.Context, account, id uint64, withMessages bool) error {
	return s.change(ctx, account, func(tx *sql.Tx, modseq uint64) error {
		var role string
		var children int
		if err := tx.QueryRowContext(ctx, `SELECT COALESCE(role, ''), (SELECT COUNT(*) FROM mailboxes c WHERE c.account_id = b.account_id AND c.parent_id = b.id)
			FROM mailboxes b WHERE id = ? AND account_id = ?`, id, account).Scan(&role, &children); err != nil {
			return notFound(err)
		}
		if role == RoleInbox {
			return fmt.Errorf("the inbox: %w", ErrInvalid)
		}
		if children > 0 {
			return ErrHasChildren
		}
		for {
			rows, err := tx.QueryContext(ctx, "SELECT message_id FROM mailbox_messages WHERE mailbox_id = ? ORDER BY uid LIMIT ?", id, chunk)
			if err != nil {
				return err
			}
			var ids []uint64
			if err := scanAll(rows, func() error {
				var message uint64
				err := rows.Scan(&message)
				ids = append(ids, message)
				return err
			}); err != nil {
				return err
			}
			if len(ids) == 0 {
				break
			}
			if !withMessages {
				return ErrHasMessages
			}
			if _, err := s.removeFrom(ctx, tx, account, modseq, id, ids); err != nil {
				return err
			}
		}
		if _, err := tx.ExecContext(ctx, "DELETE FROM mailboxes WHERE id = ?", id); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, "INSERT INTO destroyed (account_id, kind, object_id, modseq) VALUES (?, 'mailbox', ?, ?)", account, id, modseq)
		return err
	})
}

// ThreadCounts are how many threads have a message in a mailbox, and how many of those have
// an unseen message, also when that one is in another mailbox.
type ThreadCounts struct{ Total, Unseen int }

// ThreadCounts counts the threads of all mailboxes of an account.
func (s *Store) ThreadCounts(ctx context.Context, account uint64) (map[uint64]ThreadCounts, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT mm.mailbox_id, COUNT(DISTINCT mm.thread_id), COUNT(DISTINCT u.thread_id)
		FROM mailboxes b JOIN mailbox_messages mm ON mm.mailbox_id = b.id
		LEFT JOIN (SELECT DISTINCT um.thread_id FROM mailboxes ub JOIN mailbox_messages um ON um.mailbox_id = ub.id
			WHERE ub.account_id = ? AND um.flags & ? = 0) u ON u.thread_id = mm.thread_id
		WHERE b.account_id = ? GROUP BY mm.mailbox_id`, account, Seen|Draft, account)
	if err != nil {
		return nil, err
	}
	counts := map[uint64]ThreadCounts{}
	return counts, scanAll(rows, func() error {
		var id uint64
		var c ThreadCounts
		err := rows.Scan(&id, &c.Total, &c.Unseen)
		counts[id] = c
		return err
	})
}
