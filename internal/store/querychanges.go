// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

package store

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
)

// QueryChanges is what happened to the result of a Query. Who takes Removed out of the old result
// and then puts Added in it, the lowest place first, has the new one.
type QueryChanges struct {
	// Removed are messages that can have been in the old result. One that still is in it, but can
	// have another place now, is in both.
	Removed []uint64
	Added   []Placed
	// Total is how many there are now, when the Query asks for that.
	Total int
	State State
}

// Placed is a message with its place in a result.
type Placed struct {
	ID    uint64
	Index int
}

// MaxQueryChanges is the most that QueryChanges gives.
const MaxQueryChanges = 5000

var (
	// ErrManyChanges: there are more changes than was asked for.
	ErrManyChanges = errors.New("too many changes")
	// ErrBusy: the account changed each time while it was read.
	ErrBusy = errors.New("the account keeps changing")
)

// Steady runs read until nothing of the account changes meanwhile, so what it reads belongs to
// the state that Steady gives. After a few times it gives up, and steady is false.
func (s *Store) Steady(ctx context.Context, account uint64, read func(now State) error) (now State, steady bool, err error) {
	if now, err = s.State(ctx, account); err != nil {
		return now, false, err
	}
	for range 4 {
		if err := read(now); err != nil {
			return now, false, err
		}
		after, err := s.State(ctx, account)
		if err != nil || after == now {
			return now, err == nil, err
		}
		now = after
	}
	return now, false, nil
}

// dependsOn tells what can change a result apart from messages that come and go: updates are
// changes of a message, and threads are those of the others in its thread.
func (request Query) dependsOn() (updates, threads bool) {
	if request.Filter != nil {
		eachCondition(request.Filter, func(c Condition) {
			if c.AllInThreadHave != "" || c.SomeInThreadHave != "" || c.NoneInThreadHave != "" {
				updates, threads = true, true
			}
			updates = updates || c.Mailbox != 0 || len(c.NotMailboxes) > 0 || c.HasKeyword != "" || c.NotKeyword != ""
		})
	}
	for _, key := range request.Sort {
		updates = updates || key.By == "hasKeyword"
	}
	return updates, threads || request.CollapseThreads
}

// QueryChanges gives what happened to the result of a Query after a state: at most limit
// changes, or ErrManyChanges. It returns ErrInvalid for a state it can not do that for. When the
// result only depends on what never changes in a message, upTo can be the last one that somebody
// has of it; what is after that is left out. The places and the limit of the Query do nothing.
func (s *Store) QueryChanges(ctx context.Context, account uint64, request Query, since State, upTo uint64, limit int) (result QueryChanges, err error) {
	updates, threads := request.dependsOn()
	if updates {
		upTo = 0
	}
	limit = min(limit, MaxQueryChanges)
	if _, from, err := s.history(ctx, account); err != nil || since.ModSeq < from {
		return result, cmp.Or(err, errTooOld)
	}
	now, steady, err := s.Steady(ctx, account, func(now State) error {
		if since.Until != 0 || since.ModSeq > now.ModSeq {
			return fmt.Errorf("the state %s: %w", since, ErrInvalid)
		}
		result = QueryChanges{}
		before, here, err := s.touched(ctx, account, since.ModSeq, updates, threads)
		if err != nil {
			return err
		}
		if result.Removed = before; len(before) > limit {
			return ErrManyChanges
		}
		if len(here) == 0 && !request.CountTotal {
			return nil
		}
		q, err := s.search(ctx, account, request)
		if errors.Is(err, ErrNotFound) {
			return nil // the mailbox is not there, so nothing is in it
		}
		if err != nil {
			return err
		}
		if request.CountTotal {
			if result.Total, err = q.count(ctx); err != nil {
				return err
			}
		}
		if len(here) == 0 {
			return nil
		}
		// Of a thread every message is in here, so of those that are shown one by one the first is
		// as well.
		count, err := q.count(ctx, here...)
		if err != nil || count == 0 {
			return err
		}
		if len(before)+count > limit {
			return ErrManyChanges
		}
		index := 0
		return q.each(ctx, 200, func(id uint64) bool {
			if _, found := slices.BinarySearch(here, id); found {
				result.Added = append(result.Added, Placed{id, index})
			}
			index++
			return len(result.Added) < count && id != upTo
		})
	})
	if err == nil && !steady {
		err = ErrBusy
	}
	result.State = now
	return result, err
}

// touched gives the messages that can have another place in a result than they had at a MODSEQ:
// those that can have been there before, and those that are there now, in the order of their IDs.
// Of those that were there all the time, only with updates. With threads it gives all messages in
// the same threads as well.
func (s *Store) touched(ctx context.Context, account, since uint64, updates, threads bool) (before, now []uint64, err error) {
	after := since
	if updates {
		after = 0
	}
	// One more than is allowed, so it shows.
	const most = MaxQueryChanges + 1
	rows, err := s.find(ctx, true, `(SELECT id, CASE WHEN created_modseq <= ? THEN 1 ELSE 0 END AS known, 1 AS here, thread_id FROM messages WHERE account_id = ? AND modseq > ? AND created_modseq > ? LIMIT ?)
		UNION ALL (SELECT object_id, 1, 0, COALESCE(thread_id, 0) FROM destroyed WHERE account_id = ? AND modseq > ? AND kind IN (?, ?) LIMIT ?)`,
		since, account, since, after, most, account, since, KindMessage, kindReturned, most)
	if err != nil {
		return nil, nil, err
	}
	was, is, in := map[uint64]bool{}, map[uint64]bool{}, map[uint64]bool{}
	read := func() error {
		var id, thread uint64
		var known, here bool
		err := rows.Scan(&id, &known, &here, &thread)
		if known {
			was[id] = true
		}
		if here {
			is[id] = true
		}
		in[thread] = true
		return err
	}
	if err := scanAll(rows, read); err != nil {
		return nil, nil, err
	}
	if len(was) >= most || len(is) >= most {
		return nil, nil, ErrManyChanges
	}
	if threads && len(in) > 0 {
		list := slices.Collect(maps.Keys(in))
		rows, err = s.db.QueryContext(ctx, "SELECT id, created_modseq <= ?, 1, thread_id FROM messages WHERE account_id = ? AND thread_id IN ("+marks(len(list), "?")+") LIMIT ?",
			append(append([]any{since, account}, values(list)...), 2*most)...)
		if err != nil {
			return nil, nil, err
		}
		if err := scanAll(rows, read); err != nil {
			return nil, nil, err
		}
		if len(is) >= most {
			return nil, nil, ErrManyChanges
		}
	}
	return slices.Sorted(maps.Keys(was)), slices.Sorted(maps.Keys(is)), nil
}
