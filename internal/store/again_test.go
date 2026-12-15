// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

package store

import (
	"errors"
	"testing"

	"github.com/go-sql-driver/mysql"
)

// A deadlock is nobody's fault: the database asks to try again.
func TestAgain(t *testing.T) {
	deadlock, other := &mysql.MySQLError{Number: 1213}, errors.New("other")
	for name, test := range map[string]struct {
		errs  []error
		tries int
		want  error
	}{
		"no error":         {[]error{nil}, 1, nil},
		"a deadlock":       {[]error{deadlock, deadlock, nil}, 3, nil},
		"another error":    {[]error{deadlock, other, nil}, 2, other},
		"always deadlocks": {[]error{deadlock, deadlock, deadlock, deadlock, deadlock, nil}, 5, deadlock},
	} {
		tries := 0
		err := again(func() error { tries++; return test.errs[tries-1] })
		if tries != test.tries || !errors.Is(err, test.want) {
			t.Errorf("%s: %d tries, %v", name, tries, err)
		}
	}
}
