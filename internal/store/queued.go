// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"slices"
	"time"

	"github.com/gsid-nl/misiv-server/internal/blob"
)

// What the queue folder needs: package queuedir has the messages, and the role queue gives them
// to these.

// idBlock is how many numbers a store takes at a time.
const idBlock = 100

// OutgoingID gives the number for a new message to send, before it is added. The numbers of the
// block a store had when it stopped are never used.
func (s *Store) OutgoingID(ctx context.Context) (uint64, error) {
	s.ids.Lock()
	defer s.ids.Unlock()
	if s.ids.next == s.ids.end {
		var end uint64
		err := s.transaction(ctx, func(tx *sql.Tx) (err error) {
			end, err = s.next(ctx, tx, "UPDATE sequences SET next = LAST_INSERT_ID(next + ?) WHERE name = 'outgoing'", idBlock)
			return err
		})
		if err != nil {
			return 0, err
		}
		s.ids.next, s.ids.end = end-idBlock, end
	}
	s.ids.next++
	return s.ids.next - 1, nil
}

// number gives o its number when it has none yet. It is done before a transaction: OutgoingID
// may need a connection of its own.
func (s *Store) number(ctx context.Context, o *NewOutgoing) (err error) {
	if o.ID == 0 {
		o.ID, err = s.OutgoingID(ctx)
	}
	return err
}

// Judge tells which accounts take a message for spam, as Deliver does, before it goes to the
// queue folder: DeliverQueued gets what it says. scores is how sure the filter of each account
// that looked at it is, for the log.
func (s *Store) Judge(ctx context.Context, to Route, role string, content *blob.Spool) (junk, scores map[uint64]float64, err error) {
	if role != RoleInbox || to.Trusted || len(to.Accounts) == 0 {
		return nil, nil, nil
	}
	shared, err := s.sharedFilter(ctx)
	if err != nil {
		return nil, nil, err
	}
	if !shared && len(to.Taught) == 0 {
		return nil, nil, nil
	}
	accounts := slices.Clone(to.Accounts)
	slices.Sort(accounts)
	message, err := s.read(content)
	if err != nil {
		return nil, nil, err
	}
	return s.judge(ctx, to, slices.Compact(accounts), message)
}

// DeliverQueued is Deliver for a message from the queue folder, with the name of its file:
// Judge said what is junk, and adopted tells that its file is a blob already (see Adopt). It
// gives ErrExists for a file that was taken in before: the server stopped before it was removed.
func (s *Store) DeliverQueued(ctx context.Context, name string, adopted bool, to Route, role string, content *blob.Spool, receivedAt time.Time,
	forwards []NewOutgoing, junk map[uint64]float64) (Arrival, error) {
	if name == "" {
		return Arrival{}, fmt.Errorf("%w: a queue file without its name", ErrInvalid)
	}
	return s.deliver(ctx, to, role, content, receivedAt, forwards, junk, name, adopted)
}

// keepTaken is how long the names of queue files that were taken in are kept.
const keepTaken = 7 * 24 * time.Hour

// RemoveOldTaken forgets the names of queue files that were taken in long ago.
func (s *Store) RemoveOldTaken(ctx context.Context) error {
	_, err := s.exec(ctx, s.dialect.DeleteSome("queue_taken", "taken_at < ?", "10000"), time.Now().Add(-keepTaken))
	return err
}

// Adopter is a blob store that can take a file as it is, as blob.Disk does.
type Adopter interface {
	Adopt(path string, id blob.ID) error
	SyncAdopted() error
}

// adopts tells whether the blob store takes the files of the queue folder as they are. When it
// does not, such as WarrenFS, the bytes of a message from there go to it as those of any other.
func (s *Store) adopts() bool {
	_, ok := s.blobs.(Adopter)
	return ok
}

// ErrNoAdopt: the blob store cannot take a file as it is.
var ErrNoAdopt = errors.New("the blob store cannot take a file of the queue folder as it is")

// Adopt makes a file of the queue folder the blob id, see blob.Disk.Adopt.
func (s *Store) Adopt(path string, id blob.ID) error {
	a, ok := s.blobs.(Adopter)
	if !ok {
		return ErrNoAdopt
	}
	return a.Adopt(path, id)
}

// fileAdopter is a blob store that can also take the files of a maildir as they are.
type fileAdopter interface {
	Adopter
	AdoptLF(path string, id blob.ID) error
}

// adoptFile makes a file of a maildir the blob of a message that was read from it: as it is when
// its lines end in CRLF already, and otherwise as a file whose lines end in LF.
func (s *Store) adoptFile(name string, m *incoming) error {
	a, ok := s.blobs.(fileAdopter)
	if !ok {
		return fmt.Errorf("%w: only files can be shared with a maildir", ErrNoAdopt)
	}
	info, err := os.Stat(name)
	if err != nil {
		return err
	}
	// A CR before every LF that has none is all that the copy changed.
	if info.Size() == m.ref.Size {
		err = a.Adopt(name, m.ref.ID)
	} else {
		err = a.AdoptLF(name, m.ref.ID)
	}
	if err != nil {
		return fmt.Errorf("%s: %w", name, err)
	}
	m.placed = true
	return nil
}

// Defers tells whether the blob store writes the bytes of a message from the queue folder that it
// did not adopt without waiting for the disk, see blob.Deferrer: SyncAdopted makes them safe,
// before the message leaves the queue folder.
func (s *Store) Defers() bool {
	_, ok := s.blobs.(blob.Deferrer)
	return ok
}

// placeQueued gives the blob of a message from the queue folder its place before the transaction
// that adds the message, where the queue folder keeps its bytes safe until SyncAdopted: the blob
// store adopted its file, or writes the bytes without waiting for the disk. Otherwise they go to
// the blob store with the message, as those of any other.
func (s *Store) placeQueued(ctx context.Context, m *incoming, adopted bool) error {
	if adopted {
		m.placed = true
		return nil
	}
	d, ok := s.blobs.(blob.Deferrer)
	if !ok || m.content == nil {
		return nil
	}
	if t, ok := d.(blob.TxDeferrer); ok {
		record, err := t.PlaceDeferred(ctx, m.content)
		if err != nil {
			return fmt.Errorf("blob %s: %w", m.ref.ID, err)
		}
		m.placed, m.record = true, record
		return nil
	}
	if err := d.PutDeferred(ctx, m.content); err != nil {
		return fmt.Errorf("blob %s: %w", m.ref.ID, err)
	}
	m.placed = true
	return nil
}

// SyncAdopted makes what Adopt did safe, see blob.Disk.SyncAdopted, and what placeQueued wrote,
// see blob.Deferrer.
func (s *Store) SyncAdopted() error {
	a, adopts := s.blobs.(Adopter)
	d, defers := s.blobs.(blob.Deferrer)
	if !adopts && !defers {
		return ErrNoAdopt
	}
	var errs []error
	if adopts {
		errs = append(errs, a.SyncAdopted())
	}
	if defers {
		errs = append(errs, d.SyncDeferred())
	}
	return errors.Join(errs...)
}

// Durable tells how long after a commit the database has it on its disk at the latest: 0 when
// every commit waits for that.
func (s *Store) Durable(ctx context.Context) (time.Duration, error) {
	if s.dialect.Postgres() {
		// Without synchronous_commit the WAL writer has it there after three of its delays.
		var commit string
		var delay int
		err := s.db.QueryRowContext(ctx, "SELECT current_setting('synchronous_commit'), (SELECT CAST(setting AS INT) FROM pg_settings WHERE name = 'wal_writer_delay')").Scan(&commit, &delay)
		if err != nil || commit != "off" {
			return 0, err
		}
		return time.Duration(3*delay)*time.Millisecond + time.Second, nil
	}
	var each, timeout int
	err := s.db.QueryRowContext(ctx, "SELECT @@innodb_flush_log_at_trx_commit, @@innodb_flush_log_at_timeout").Scan(&each, &timeout)
	if err != nil || each == 1 || each == 3 {
		return 0, err
	}
	// Once a timeout it is written, and then synced: two of them, and a moment.
	return time.Duration(2*max(timeout, 1))*time.Second + time.Second, nil
}
