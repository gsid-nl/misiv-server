// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

package group

import (
	"errors"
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

func TestTry(t *testing.T) {
	failed := errors.New("failed")
	for _, want := range []error{nil, failed} {
		if err := Try(func() error { return want }); err != want {
			t.Errorf("got %v, want %v", err, want)
		}
	}
	err := Try(func() error {
		var g Group
		g.Go(func() { deep() })
		g.Wait()
		return nil
	})
	var crash *Crash
	if !errors.As(err, &crash) || !strings.Contains(err.Error(), "nil map") || !strings.Contains(string(crash.Stack), "group.deep") {
		t.Errorf("got %v", err)
	}
}

func deep() {
	var m map[string]int
	m["a bug"] = 1
}
