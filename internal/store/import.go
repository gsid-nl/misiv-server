// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"

	"golang.org/x/text/unicode/norm"

	"github.com/gsid-nl/misiv-server/internal/db"
)

// Mail from another mail server comes in with the UIDs it had there, so that mail programs keep
// what they downloaded of it.

// ImportedMailbox is a mailbox of another mail server.
type ImportedMailbox struct {
	// Parent is 0 at the top level.
	Parent uint64
	Name   string
	// Role is empty for a mailbox without one.
	Role        string
	UIDValidity uint32
	Subscribed  bool
}

// ErrUIDValidity: the mailbox has messages from before, with another UIDVALIDITY.
var ErrUIDValidity = errors.New("the mailbox has messages with another UIDVALIDITY")

// ImportMailbox finds or makes the mailbox for one of another mail server, and gives it the
// UIDVALIDITY of that one. It takes the mailbox with the role, or else with the name: when it
// never had a message, or when it has that UIDVALIDITY already, from an import before. A mailbox
// with the role gets the name as well, unless another mailbox has it. It gives the mailbox and
// its UIDNEXT.
func (s *Store) ImportMailbox(ctx context.Context, account uint64, m ImportedMailbox) (id uint64, uidnext uint32, err error) {
	name := norm.NFC.String(m.Name)
	if err := CheckMailboxName(name); err != nil {
		return 0, 0, err
	}
	if m.UIDValidity == 0 {
		return 0, 0, fmt.Errorf("UIDVALIDITY 0: %w", ErrInvalid)
	}
	err = s.change(ctx, account, func(tx *sql.Tx, modseq uint64) error {
		var (
			uidvalidity     uint32
			parent          uint64
			current         string
			subscribed      bool
			query, argument = "AND parent_id = ? AND name = ?", []any{account, m.Parent, name}
		)
		if m.Role != "" {
			query, argument = "AND role = ?", []any{account, m.Role}
		}
		err := tx.QueryRowContext(ctx, "SELECT id, uidvalidity, uidnext, parent_id, name, is_subscribed FROM mailboxes WHERE account_id = ? "+query+" FOR UPDATE",
			argument...).Scan(&id, &uidvalidity, &uidnext, &parent, &current, &subscribed)
		if errors.Is(err, sql.ErrNoRows) {
			if err := checkParent(ctx, tx, account, 0, m.Parent); err != nil {
				return err
			}
			id, err = s.addMailbox(ctx, tx, account, modseq, NewMailbox{Parent: m.Parent, Name: name, Role: m.Role,
				NotSubscribed: !m.Subscribed, uidvalidity: m.UIDValidity})
			uidnext = 1
			return err
		}
		if err != nil {
			return err
		}
		changed := false
		switch {
		case uidvalidity == m.UIDValidity:
		case uidnext == 1:
			if _, err := tx.ExecContext(ctx, "UPDATE accounts SET last_uidvalidity = GREATEST(last_uidvalidity, ?) WHERE id = ?", m.UIDValidity, account); err != nil {
				return err
			}
			if _, err := tx.ExecContext(ctx, "UPDATE mailboxes SET uidvalidity = ? WHERE id = ?", m.UIDValidity, id); err != nil {
				return err
			}
			changed = true
		default:
			return fmt.Errorf("mailbox %q has %d, not %d: %w", current, uidvalidity, m.UIDValidity, ErrUIDValidity)
		}
		if m.Role != "" && m.Role != RoleInbox && (current != name || parent != m.Parent) {
			if err := checkParent(ctx, tx, account, id, m.Parent); err != nil {
				return err
			}
			_, err := tx.ExecContext(ctx, "UPDATE mailboxes SET parent_id = ?, name = ? WHERE id = ?", m.Parent, name, id)
			if err != nil && !db.IsDuplicate(err) {
				return err
			}
			changed = changed || err == nil
		}
		if subscribed != m.Subscribed {
			if _, err := tx.ExecContext(ctx, "UPDATE mailboxes SET is_subscribed = ? WHERE id = ?", m.Subscribed, id); err != nil {
				return err
			}
			changed = true
		}
		if !changed {
			return errUnchanged
		}
		_, err = tx.ExecContext(ctx, "UPDATE mailboxes SET modseq = ? WHERE id = ?", modseq, id)
		return err
	})
	return id, uidnext, err
}

// takeUID makes uid the next UID of a mailbox, when no message had it yet.
func takeUID(ctx context.Context, tx *sql.Tx, account, mailbox uint64, uid uint32) error {
	var uidnext uint32
	if err := tx.QueryRowContext(ctx, "SELECT uidnext FROM mailboxes WHERE id = ? AND account_id = ? FOR UPDATE", mailbox, account).Scan(&uidnext); err != nil {
		return fmt.Errorf("mailbox %d: %w", mailbox, notFound(err))
	}
	if uidnext > uid {
		return fmt.Errorf("UID %d in mailbox %d: %w", uid, mailbox, ErrExists)
	}
	_, err := tx.ExecContext(ctx, "UPDATE mailboxes SET uidnext = ? WHERE id = ?", uid, mailbox)
	return err
}

// RaiseUIDNext makes the next UID of a mailbox at least uidnext: the one of the other mail
// server, whose highest UIDs can be of messages that are gone.
func (s *Store) RaiseUIDNext(ctx context.Context, account, mailbox uint64, uidnext uint32) error {
	_, err := s.exec(ctx, "UPDATE mailboxes SET uidnext = GREATEST(uidnext, ?) WHERE id = ? AND account_id = ?", uidnext, mailbox, account)
	return err
}
