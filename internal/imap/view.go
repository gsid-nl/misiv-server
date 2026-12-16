// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

package imap

import (
	"slices"

	"github.com/gsid-nl/misiv-server/internal/uidset"
)

// view is what a client knows to be in the mailbox that it has open: the UIDs, each with a
// sequence number, which is its place. Without gaps it is one range, however large the
// mailbox is.
type view struct {
	uids uidset.Set
	// before is how many messages come before each range of uids.
	before []uint32
}

func newView(uids uidset.Set) view {
	v := view{uids: uids, before: make([]uint32, len(uids))}
	n := uint32(0)
	for i, r := range uids {
		v.before[i] = n
		n += uint32(r.Len())
	}
	return v
}

// count is how many messages there are, and so the last sequence number.
func (v *view) count() uint32 {
	last := len(v.uids) - 1
	if last < 0 {
		return 0
	}
	return v.before[last] + uint32(v.uids[last].Len())
}

// seq gives the sequence number of a UID, or 0 when it is not there.
func (v *view) seq(uid uint32) uint32 {
	i, found := slices.BinarySearchFunc(v.uids, uid, func(r uidset.Range, uid uint32) int {
		switch {
		case r.Last < uid:
			return -1
		case r.First > uid:
			return 1
		}
		return 0
	})
	if !found {
		return 0
	}
	return v.before[i] + uid - v.uids[i].First + 1
}

// uid gives the UID with a sequence number, which must be one there is.
func (v *view) uid(seq uint32) uint32 {
	// The last range with fewer messages before it.
	i, _ := slices.BinarySearch(v.before, seq)
	i--
	return v.uids[i].First + seq - v.before[i] - 1
}

// add adds a UID that is higher than the others.
func (v *view) add(uid uint32) {
	n, ranges := v.count(), len(v.uids)
	if v.uids.Add(uid); len(v.uids) > ranges {
		v.before = append(v.before, n)
	}
}

func (v *view) remove(uids uidset.Set) { *v = newView(v.uids.Without(uids)) }

// seqs gives the sequence numbers of the messages with these UIDs. UIDs that are not there
// are skipped.
func (v *view) seqs(uids uidset.Set) uidset.Set {
	here := v.uids.Intersect(uids)
	ranges := make([]uidset.Range, len(here))
	for i, r := range here {
		first := v.seq(r.First)
		ranges[i] = uidset.Range{First: first, Last: first + r.Last - r.First}
	}
	return uidset.Of(ranges...)
}

// cover gives UIDs for sequence numbers: the same messages, in as few ranges as possible. A
// UID in them that is not in the view is not in the mailbox either.
func (v *view) cover(seqs uidset.Set) uidset.Set {
	uids := make(uidset.Set, len(seqs))
	for i, r := range seqs {
		uids[i] = uidset.Range{First: v.uid(r.First), Last: v.uid(r.Last)}
	}
	return uids
}
