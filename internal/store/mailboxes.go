// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

package store

import (
	"cmp"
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
	// TotalThreads is how many threads have a message in it, UnseenThreads how many of those
	// have an unseen message, also when that one is in another mailbox.
	TotalThreads, UnseenThreads int
	// These are for IMAP. Deleted is how many messages with \Deleted are in it besides Total.
	// NotSeen and Bytes are of all messages: how many have no \Seen, and their sizes together.
	Deleted, NotSeen int
	Bytes            int64
	// ModSeq is of the mailbox itself, CountsModSeq of the counts.
	ModSeq, CountsModSeq uint64
}

// NewMailbox is a mailbox to make.
type NewMailbox struct {
	Parent uint64
	// Path has the names of mailboxes to make as well: the first one in Parent, every other one
	// in the one before it, and this mailbox in the last.
	Path []string
	Name string
	Role string
	// SortOrder and NotSubscribed are as in Mailbox.
	SortOrder     uint32
	NotSubscribed bool
	// uidvalidity is the one of another mail server, see ImportMailbox.
	uidvalidity uint32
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
		id = m.Parent
		add := func(m NewMailbox) (err error) {
			m.Parent = id
			if err = checkParent(ctx, tx, account, 0, m.Parent); err == nil {
				id, err = s.addMailbox(ctx, tx, account, modseq, m)
			}
			return err
		}
		for _, name := range m.Path {
			if err := add(NewMailbox{Name: name}); err != nil {
				return err
			}
		}
		return add(m)
	})
	return id, err
}

func (s *Store) addMailbox(ctx context.Context, tx *sql.Tx, account, modseq uint64, m NewMailbox) (uint64, error) {
	name := norm.NFC.String(m.Name)
	if err := CheckMailboxName(name); err != nil {
		return 0, err
	}
	if m.Parent == 0 && m.Role != RoleInbox && strings.EqualFold(name, "inbox") {
		return 0, errSecondInbox
	}
	// The time, so a mailbox that is made again under the same name never gets the
	// UIDVALIDITY it had; one higher when two are made within a second.
	uidvalidity, err := s.next(ctx, tx,
		"UPDATE accounts SET last_uidvalidity = LAST_INSERT_ID(GREATEST(last_uidvalidity + 1, ?)) WHERE id = ?",
		max(s.now().Unix(), int64(m.uidvalidity)), account)
	if err != nil {
		return 0, err
	}
	if m.uidvalidity != 0 {
		uidvalidity = uint64(m.uidvalidity)
	}
	id, err := s.insert(ctx, tx,
		`INSERT INTO mailboxes (account_id, parent_id, name, role, uidvalidity, created_modseq, modseq, counts_modseq, sort_order, is_subscribed)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		account, m.Parent, name, sql.NullString{String: m.Role, Valid: m.Role != ""}, uidvalidity, modseq, modseq, modseq, m.SortOrder, !m.NotSubscribed)
	if err != nil {
		return 0, fmt.Errorf("mailbox %q: %w", name, err)
	}
	return id, nil
}

// errSecondInbox is for a mailbox that has the name of the inbox in IMAP, and is not the inbox.
var errSecondInbox = fmt.Errorf("a second inbox: %w", ErrExists)

// CheckMailboxName refuses what JMAP and IMAP cannot both show. A slash is the separator
// of IMAP.
func CheckMailboxName(name string) error {
	if name == "" || !utf8.ValidString(name) || utf8.RuneCountInString(name) > 255 {
		return fmt.Errorf("mailbox name %q: %w", name, ErrInvalid)
	}
	if strings.ContainsRune(name, '/') || strings.ContainsFunc(name, unicode.IsControl) || strings.TrimSpace(name) != name {
		return fmt.Errorf("mailbox name %q: %w", name, ErrInvalid)
	}
	return nil
}

const mailboxColumns = `id, parent_id, name, COALESCE(role, ''), uidvalidity, uidnext, modseq, counts_modseq, sort_order, is_subscribed,
	total, unseen, total_threads, unseen_threads, deleted, not_seen, bytes`

func (m *Mailbox) scan(row interface{ Scan(...any) error }) error {
	return row.Scan(&m.ID, &m.Parent, &m.Name, &m.Role, &m.UIDValidity, &m.UIDNext, &m.ModSeq, &m.CountsModSeq, &m.SortOrder, &m.IsSubscribed,
		&m.Total, &m.Unseen, &m.TotalThreads, &m.UnseenThreads, &m.Deleted, &m.NotSeen, &m.Bytes)
}

// Mailboxes lists the mailboxes of an account.
func (s *Store) Mailboxes(ctx context.Context, account uint64) ([]Mailbox, error) {
	rows, err := s.db.QueryContext(ctx, "SELECT "+mailboxColumns+" FROM mailboxes WHERE account_id = ? ORDER BY id", account)
	if err != nil {
		return nil, err
	}
	var list []Mailbox
	return list, scanAll(rows, func() error {
		var m Mailbox
		err := m.scan(rows)
		list = append(list, m)
		return err
	})
}

// MailboxByName gives the mailbox of an account with a name in another one (0 is the top),
// or ErrNotFound.
func (s *Store) MailboxByName(ctx context.Context, account, parent uint64, name string) (uint64, error) {
	var id uint64
	err := s.db.QueryRowContext(ctx, "SELECT id FROM mailboxes WHERE account_id = ? AND parent_id = ? AND name = ?",
		account, parent, norm.NFC.String(name)).Scan(&id)
	return id, notFound(err)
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
		var name, role string
		var parent uint64
		if err := tx.QueryRowContext(ctx, "SELECT name, COALESCE(role, ''), parent_id FROM mailboxes WHERE id = ? AND account_id = ?", id, account).
			Scan(&name, &role, &parent); err != nil {
			return notFound(err)
		}
		if role != RoleInbox && *cmp.Or(u.Parent, &parent) == 0 && strings.EqualFold(norm.NFC.String(*cmp.Or(u.Name, &name)), "inbox") {
			return errSecondInbox
		}
		if u.Name != nil {
			name := norm.NFC.String(*u.Name)
			if err := CheckMailboxName(name); err != nil {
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
		// The ones with \Deleted are not in its way: nobody would see why.
		deleted, err := deletedIn(ctx, tx, id, AllUIDs)
		if err != nil {
			return err
		}
		if err := s.removeDeleted(ctx, tx, account, modseq, id, deleted, counts{}); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, "DELETE FROM mailboxes WHERE id = ?", id); err != nil {
			return err
		}
		_, err = tx.ExecContext(ctx, "INSERT INTO destroyed (account_id, kind, object_id, modseq) VALUES (?, 'mailbox', ?, ?)", account, id, modseq)
		return err
	})
}
