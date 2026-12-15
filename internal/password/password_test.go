// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

package password

import (
	"errors"
	"testing"
)

func TestPassword(t *testing.T) {
	hash := Hash("correct horse")
	if hash == Hash("correct horse") {
		t.Error("two hashes of one password are the same")
	}
	if ok, err := Verify(hash, "correct horse"); !ok || err != nil {
		t.Errorf("the password: %v, %v", ok, err)
	}
	if ok, err := Verify(hash, "battery staple"); ok || err != nil {
		t.Errorf("another password: %v, %v", ok, err)
	}
	for _, bad := range []string{"", "plain", "$2y$10$abc", "$argon2id$v=19$m=1,t=0,p=1$AAAA$AAAA", "$argon2id$v=19$m=19456,t=2,p=1$AAAA$"} {
		if ok, err := Verify(bad, "plain"); ok || !errors.Is(err, ErrFormat) {
			t.Errorf("%q: %v, %v", bad, ok, err)
		}
	}
}
