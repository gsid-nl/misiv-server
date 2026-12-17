// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

package store

import (
	"context"
	"database/sql"
	"errors"
	"os"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/gsid-nl/misiv-server/internal/blob"
	"github.com/gsid-nl/misiv-server/internal/group"
	"github.com/gsid-nl/misiv-server/internal/uidset"
)

// A large message goes to the blob store while the transaction that adds it commits, when the
// blob store is a blob.Placer: one wait for the disk instead of two. The transaction adds a row
// to unsynced_blobs, see its migration, and the caller waits for the sync after the commit.

// unsyncedAfter is how long a sync takes at most. CheckUnsynced looks at a row that is older,
// of a server that stopped or could not sync.
const unsyncedAfter = time.Minute

// bootID names this run of the machine: a row of another one is of before a crash. It is "" where
// it is not known, and the blob store then syncs before the commit, as always.
var bootID = sync.OnceValue(func() string {
	data, err := os.ReadFile("/proc/sys/kernel/random/boot_id")
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(data))
})

// synced is a row of unsynced_blobs that this server added, or tried to: it removes only its own.
type synced struct {
	hash []byte
	at   time.Time
}

// keepSynced is how many rows forgetSynced remembers at most. CheckUnsynced finds those it
// forgets, a minute later.
const keepSynced = 100_000

// placeBlob is storeBlob for a large blob when it can be placed. The transaction waits for placed;
// m.safe waits for the sync, after the commit.
func (s *Store) placeBlob(ctx context.Context, tx *sql.Tx, placer blob.Placer, m *incoming) (placed func() error, err error) {
	at := s.now().Truncate(time.Millisecond)
	// When the row is there already, the message that added it waits for this sync too, or it is
	// of before a crash, and CheckUnsynced looks at it.
	if err := holdBlob(ctx, tx, "INSERT INTO unsynced_blobs (hash, boot, created_at) VALUES (?, ?, ?)", m.ref.ID[:], s.boot, at); err != nil {
		return nil, err
	}
	place, sync := make(chan error, 1), make(chan error, 1)
	go func() {
		var safe func() error
		err := group.Try(func() (err error) {
			safe, err = placer.Place(ctx, m.content)
			return err
		})
		place <- err
		if err == nil {
			err = group.Try(safe)
		}
		sync <- err
	}()
	m.synced = func() error {
		if err := <-sync; err != nil {
			return err
		}
		s.rememberSynced(synced{m.ref.ID[:], at})
		return nil
	}
	return func() error { return <-place }, nil
}

// safe waits until the bytes of a message that was committed are safe. An error means that the
// sender must not count on the message.
func (m *incoming) safe() error {
	if m.synced == nil {
		return nil
	}
	return m.synced()
}

func (s *Store) rememberSynced(row synced) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.synced) < keepSynced {
		s.synced = append(s.synced, row)
	}
}

// ForgetSynced removes the rows of unsynced_blobs of the blobs that this server made safe, many in
// one transaction, every second until the context is done, and once more then.
func (s *Store) ForgetSynced(ctx context.Context) {
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			last, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
			defer cancel()
			s.forgetSynced(last)
			return
		case <-ticker.C:
			s.forgetSynced(ctx)
		}
	}
}

// forgetSynced does that once. What fails is found by CheckUnsynced.
func (s *Store) forgetSynced(ctx context.Context) error {
	s.mu.Lock()
	list := s.synced
	s.synced = nil
	s.mu.Unlock()
	// Always in the same order, so two servers never wait for each other.
	slices.SortFunc(list, func(a, b synced) int { return strings.Compare(string(a.hash), string(b.hash)) })
	for part := range slices.Chunk(list, 500) {
		if err := s.transaction(ctx, func(tx *sql.Tx) error {
			for _, row := range part {
				// The one this server added: when the blob was removed meanwhile, another
				// message can have added it again.
				if _, err := tx.ExecContext(ctx, "DELETE FROM unsynced_blobs WHERE hash = ? AND created_at = ?", row.hash, row.at); err != nil {
					return err
				}
			}
			return nil
		}); err != nil {
			return err
		}
	}
	return nil
}

// CheckUnsynced looks at the blobs that were maybe never synced: those of before the machine
// started again, and those older than unsyncedAfter. One that is whole is safe now. One that is
// not was never confirmed to anyone: the messages that use it are removed, as if they never came,
// and their senders send them again. It returns how many blobs were lost. Run it before the
// server takes mail, so nobody sends or reads a lost one.
func (s *Store) CheckUnsynced(ctx context.Context) (lost int, err error) {
	placer, ok := s.blobs.(blob.Placer)
	if !ok || s.boot == "" {
		return 0, nil
	}
	const old = "boot <> ? OR created_at < ?"
	for {
		before := s.now().Add(-unsyncedAfter)
		rows, err := s.db.QueryContext(ctx, "SELECT hash FROM unsynced_blobs WHERE "+old+" ORDER BY created_at LIMIT 100", s.boot, before)
		if err != nil {
			return lost, err
		}
		var hashes [][]byte
		if err := scanAll(rows, func() error {
			var hash []byte
			err := rows.Scan(&hash)
			hashes = append(hashes, hash)
			return err
		}); err != nil || len(hashes) == 0 {
			return lost, err
		}
		for _, hash := range hashes {
			// Who uses it before it is looked at: one that comes later has its own bytes.
			users, err := s.blobUsers(ctx, hash)
			if err != nil {
				return lost, err
			}
			whole, err := placer.Verify(ctx, blob.ID(hash))
			if err != nil {
				return lost, err
			}
			if !whole {
				if err := s.removeUsers(ctx, users); err != nil {
					return lost, err
				}
				lost++
			}
			if _, err := s.exec(ctx, "DELETE FROM unsynced_blobs WHERE hash = ? AND ("+old+")", hash, s.boot, before); err != nil {
				return lost, err
			}
		}
	}
}

// blobUsers are the messages that use a blob.
type blobUsers struct {
	// messages are their IDs by account.
	messages map[uint64][]uint64
	// deleted are the UIDs of those with \Deleted, by account and mailbox.
	deleted map[[2]uint64]uidset.Set
	// outgoing are the IDs of messages to send, and the accounts whose submissions they are.
	outgoing    []uint64
	submissions map[uint64][]uint64
}

func (s *Store) blobUsers(ctx context.Context, hash []byte) (u blobUsers, err error) {
	u = blobUsers{messages: map[uint64][]uint64{}, deleted: map[[2]uint64]uidset.Set{}, submissions: map[uint64][]uint64{}}
	rows, err := s.db.QueryContext(ctx, "SELECT account_id, id FROM messages WHERE blob_hash = ?", hash)
	if err != nil {
		return u, err
	}
	if err := scanAll(rows, func() error {
		var account, id uint64
		err := rows.Scan(&account, &id)
		u.messages[account] = append(u.messages[account], id)
		return err
	}); err != nil {
		return u, err
	}
	if rows, err = s.db.QueryContext(ctx, "SELECT account_id, mailbox_id, uid FROM deleted_messages WHERE blob_hash = ?", hash); err != nil {
		return u, err
	}
	if err := scanAll(rows, func() error {
		var account, mailbox uint64
		var uid uint32
		err := rows.Scan(&account, &mailbox, &uid)
		key := [2]uint64{account, mailbox}
		set := u.deleted[key]
		set.Add(uid)
		u.deleted[key] = set
		return err
	}); err != nil {
		return u, err
	}
	if rows, err = s.db.QueryContext(ctx, `SELECT o.id, b.account_id FROM outgoing o LEFT JOIN submissions b ON b.outgoing_id = o.id
		WHERE o.blob_hash = ?`, hash); err != nil {
		return u, err
	}
	err = scanAll(rows, func() error {
		var id uint64
		var account sql.NullInt64
		err := rows.Scan(&id, &account)
		u.outgoing = append(u.outgoing, id)
		if account.Valid {
			u.submissions[uint64(account.Int64)] = append(u.submissions[uint64(account.Int64)], id)
		}
		return err
	})
	return u, err
}

// removeUsers removes messages whose bytes were lost, as a client removes them.
func (s *Store) removeUsers(ctx context.Context, u blobUsers) error {
	for account, ids := range u.messages {
		if _, err := s.DestroyMessages(ctx, account, ids); err != nil && !errors.Is(err, ErrNotFound) {
			return err
		}
	}
	for key, uids := range u.deleted {
		if _, _, err := s.Expunge(ctx, key[0], key[1], uids); err != nil && !errors.Is(err, ErrNotFound) {
			return err
		}
	}
	for account, ids := range u.submissions {
		for _, id := range ids {
			if err := s.DestroySubmission(ctx, account, id); err != nil && !errors.Is(err, ErrNotFound) {
				return err
			}
		}
	}
	for _, id := range u.outgoing {
		if _, err := s.exec(ctx, "DELETE FROM outgoing WHERE id = ?", id); err != nil {
			return err
		}
	}
	return nil
}
