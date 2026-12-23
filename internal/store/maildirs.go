// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/gsid-nl/misiv-server/internal/blob"
	"github.com/gsid-nl/misiv-server/internal/db"
)

// These are for internal/maildirsync, which keeps maildirs as the database has the accounts.

// MaildirAccount is an account whose maildir is behind.
type MaildirAccount struct {
	ID uint64
	// Path is the maildir, or empty when it was not given yet.
	Path string
	// Synced is the MODSEQ the maildir has, ModSeq that of the account.
	Synced, ModSeq uint64
}

// MaildirAccounts gives the accounts whose maildir is behind, at most limit after the account
// after. An account that was removed is not one of them: its maildir goes, see MaildirRemovals.
func (s *Store) MaildirAccounts(ctx context.Context, after uint64, limit int) ([]MaildirAccount, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT a.id, COALESCE(md.path, ''), COALESCE(md.synced_modseq, 0), a.modseq
		FROM accounts a LEFT JOIN maildirs md ON md.account_id = a.id
		WHERE a.id > ? AND a.removed_at IS NULL AND (md.account_id IS NULL OR a.modseq > md.synced_modseq) ORDER BY a.id LIMIT ?`, after, limit)
	if err != nil {
		return nil, err
	}
	var list []MaildirAccount
	return list, scanAll(rows, func() error {
		var a MaildirAccount
		err := rows.Scan(&a.ID, &a.Path, &a.Synced, &a.ModSeq)
		list = append(list, a)
		return err
	})
}

// PrimaryAddress gives the address an account was made with: the local part and the domain.
func (s *Store) PrimaryAddress(ctx context.Context, account uint64) (local, domain string, err error) {
	err = s.db.QueryRowContext(ctx, `SELECT ad.local_part, d.name FROM addresses ad JOIN domains d ON d.id = ad.domain_id
		WHERE ad.account_id = ? ORDER BY ad.is_primary DESC, ad.created_at LIMIT 1`, account).Scan(&local, &domain)
	return local, domain, notFound(err)
}

// SetMaildir says where the maildir of an account is. It keeps how far the maildir is.
func (s *Store) SetMaildir(ctx context.Context, account uint64, path string) error {
	_, err := s.exec(ctx, "INSERT INTO maildirs (account_id, path) VALUES (?, ?)"+s.dialect.OnDuplicate("account_id", "path = VALUES(path)"), account, path)
	if db.IsMissingParent(err) {
		return fmt.Errorf("account %d: %w", account, ErrNotFound)
	}
	return err
}

// MaildirRemoval is the maildir of an account that was removed.
type MaildirRemoval struct {
	ID   uint64
	Path string
	// InUse: an account that is there has this maildir now, such as a new one with the same
	// address.
	InUse bool
}

// MaildirRemovals gives at most limit maildirs of accounts that were removed.
func (s *Store) MaildirRemovals(ctx context.Context, limit int) ([]MaildirRemoval, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT r.id, r.path, EXISTS (SELECT 1 FROM maildirs md WHERE md.path = r.path)
		FROM maildir_removals r ORDER BY r.id LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	var list []MaildirRemoval
	return list, scanAll(rows, func() error {
		var r MaildirRemoval
		err := rows.Scan(&r.ID, &r.Path, &r.InUse)
		list = append(list, r)
		return err
	})
}

// MaildirRemoved says that the maildir of a removal is gone.
func (s *Store) MaildirRemoved(ctx context.Context, id uint64) error {
	_, err := s.exec(ctx, "DELETE FROM maildir_removals WHERE id = ?", id)
	return err
}

// MaildirSynced says that the maildir of an account has everything up to a MODSEQ.
func (s *Store) MaildirSynced(ctx context.Context, account, modseq uint64) error {
	_, err := s.exec(ctx, "UPDATE maildirs SET synced_modseq = GREATEST(synced_modseq, ?) WHERE account_id = ?", modseq, account)
	return err
}

// MaildirWritten says whether the server wrote in the maildir of an account: it brought it up
// to date once.
func (s *Store) MaildirWritten(ctx context.Context, account uint64) (bool, error) {
	var written bool
	err := s.db.QueryRowContext(ctx, "SELECT synced_modseq > 0 FROM maildirs WHERE account_id = ?", account).Scan(&written)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	return written, err
}

// MaildirFolders gives the directory of each mailbox in the maildir of an account.
func (s *Store) MaildirFolders(ctx context.Context, account uint64) (map[uint64]string, error) {
	rows, err := s.db.QueryContext(ctx, "SELECT mailbox_id, dir FROM maildir_folders WHERE account_id = ?", account)
	if err != nil {
		return nil, err
	}
	folders := map[uint64]string{}
	return folders, scanAll(rows, func() error {
		var mailbox uint64
		var dir string
		err := rows.Scan(&mailbox, &dir)
		folders[mailbox] = dir
		return err
	})
}

// SetMaildirFolder says which directory a mailbox has in its maildir; an empty dir with gone
// that it has none any more.
func (s *Store) SetMaildirFolder(ctx context.Context, account, mailbox uint64, dir string, gone bool) error {
	var err error
	if gone {
		_, err = s.exec(ctx, "DELETE FROM maildir_folders WHERE mailbox_id = ? AND account_id = ?", mailbox, account)
	} else {
		_, err = s.exec(ctx, "INSERT INTO maildir_folders (mailbox_id, account_id, dir) VALUES (?, ?, ?)"+s.dialect.OnDuplicate("mailbox_id", "dir = VALUES(dir)"),
			mailbox, account, dir)
	}
	return err
}

// MaildirMessage is a message in a mailbox, with what a maildir has of it.
type MaildirMessage struct {
	Mailbox uint64
	UID     uint32
	// ID is that of the message.
	ID       uint64
	Blob     blob.ID
	Size     int64
	Received time.Time
	Flags    Flags
	Keywords []string
	Deleted  bool
}

// MaildirMessages gives the messages of an account that changed after a MODSEQ, as they are now;
// after 0 all of them.
func (s *Store) MaildirMessages(ctx context.Context, account, since uint64) ([]MaildirMessage, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT mm.mailbox_id, mm.uid, mm.message_id, m.blob_hash, m.size, mm.received_at, mm.flags, mm.keywords, 0
		FROM mailboxes b JOIN mailbox_messages mm ON mm.mailbox_id = b.id JOIN messages m ON m.id = mm.message_id
		WHERE b.account_id = ? AND mm.modseq > ?
		UNION ALL
		SELECT d.mailbox_id, d.uid, d.message_id, d.blob_hash, d.size, d.received_at, d.flags, d.keywords, 1
		FROM mailboxes b JOIN deleted_messages d ON d.mailbox_id = b.id
		WHERE b.account_id = ? AND d.modseq > ?`, account, since, account, since)
	if err != nil {
		return nil, err
	}
	var list []MaildirMessage
	return list, scanAll(rows, func() error {
		var (
			m        MaildirMessage
			hash     []byte
			keywords string
		)
		err := rows.Scan(&m.Mailbox, &m.UID, &m.ID, &hash, &m.Size, &m.Received, &m.Flags, &keywords, &m.Deleted)
		m.Blob, m.Keywords = blob.ID(hash), strings.Fields(keywords)
		list = append(list, m)
		return err
	})
}

// MaildirExpunged gives the UIDs that left the mailboxes of an account after a MODSEQ, by
// mailbox. Those of more than 90 days ago are not all there any more.
func (s *Store) MaildirExpunged(ctx context.Context, account, since uint64) (map[uint64][]uint32, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT e.mailbox_id, e.uid FROM mailboxes b JOIN expunged_uids e ON e.mailbox_id = b.id
		WHERE b.account_id = ? AND e.modseq > ?`, account, since)
	if err != nil {
		return nil, err
	}
	gone := map[uint64][]uint32{}
	return gone, scanAll(rows, func() error {
		var mailbox uint64
		var uid uint32
		err := rows.Scan(&mailbox, &uid)
		gone[mailbox] = append(gone[mailbox], uid)
		return err
	})
}

// MaildirPath gives the maildir of an account, or ErrNotFound when it has none.
func (s *Store) MaildirPath(ctx context.Context, account uint64) (string, error) {
	var path string
	err := s.db.QueryRowContext(ctx, "SELECT path FROM maildirs WHERE account_id = ?", account).Scan(&path)
	return path, notFound(err)
}

// ForgetMaildir says that an account has no maildir any more, with its mail in segments.
func (s *Store) ForgetMaildir(ctx context.Context, account uint64) error {
	return s.transaction(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, "DELETE FROM maildir_folders WHERE account_id = ?", account); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, "DELETE FROM maildirs WHERE account_id = ?", account)
		return err
	})
}
