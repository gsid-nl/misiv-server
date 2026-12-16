// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

package group

import (
	"strings"
	"sync/atomic"
	"testing"
)

func TestGroup(t *testing.T) {
	var g Group
	var done atomic.Int32
	for i := range 10 {
		g.Go(func() {
			done.Add(1)
			if i == 3 {
				panic("a bug")
			}
		})
	}
	defer func() {
		if p := recover(); p == nil || !strings.Contains(p.(error).Error(), "a bug") || done.Load() != 10 {
			t.Errorf("got %v after %d", p, done.Load())
		}
	}()
	g.Wait()
}
