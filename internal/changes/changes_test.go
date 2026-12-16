// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

package changes

import (
	"slices"
	"testing"
)

func TestHub(t *testing.T) {
	h := NewHub()
	one, stopOne := h.Subscribe(1)
	two, stopTwo := h.Subscribe(2)
	defer stopTwo()

	h.Changed(1)
	h.Changed(1)
	select {
	case <-one:
	default:
		t.Error("no signal")
	}
	select {
	case <-one:
		t.Error("two changes that were not read are two signals")
	case <-two:
		t.Error("a signal for another account")
	default:
	}
	stopOne()
	stopOne()
	h.Changed(1)
	select {
	case <-one:
		t.Error("a signal after stop")
	default:
	}
	if left := h.Watched(); !slices.Equal(left, []uint64{2}) {
		t.Errorf("accounts %d are left", left)
	}
}
