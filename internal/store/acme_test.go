// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

package store

import (
	"errors"
	"testing"
)

func TestACMEFiles(t *testing.T) {
	f := newFixture(t)
	if _, err := f.ACMEFile(f.ctx, "account"); !errors.Is(err, ErrNotFound) {
		t.Errorf("nothing: %v", err)
	}
	for _, content := range []string{"one", "two", "two"} {
		if err := f.PutACMEFile(f.ctx, "account", []byte(content)); err != nil {
			t.Fatal(err)
		}
		if got, err := f.ACMEFile(f.ctx, "account"); err != nil || string(got) != content {
			t.Errorf("got %q, %v", got, err)
		}
	}
	for range 2 {
		if err := f.RemoveACMEFile(f.ctx, "account"); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := f.ACMEFile(f.ctx, "account"); !errors.Is(err, ErrNotFound) {
		t.Errorf("after removing: %v", err)
	}
}
