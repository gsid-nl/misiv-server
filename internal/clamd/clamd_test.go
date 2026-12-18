// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

package clamd

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/gsid-nl/misiv-server/internal/testclamd"
)

func TestScan(t *testing.T) {
	c, err := New(testclamd.New(t))
	if err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		content, virus string
		fails          bool
	}{
		{"Hello", "", false},
		{strings.Repeat("x", 3*chunk+5) + "EICAR", "Eicar-Signature", false},
		{"", "", false},
		{"BROKEN", "", true},
	} {
		virus, err := c.Scan(t.Context(), strings.NewReader(test.content))
		if virus != test.virus || (err != nil) != test.fails {
			t.Errorf("%.20q: %q, %v", test.content, virus, err)
		}
	}
	gone, _ := New(filepath.Join(t.TempDir(), "nothing"))
	if _, err := gone.Scan(t.Context(), strings.NewReader("Hello")); err == nil {
		t.Error("no error without clamd")
	}
}

func TestNew(t *testing.T) {
	for addr, network := range map[string]string{"/run/clamav/clamd.ctl": "unix", "127.0.0.1:3310": "tcp", "[::1]:3310": "tcp", "clamd": "", "a:b:c": ""} {
		c, err := New(addr)
		if network == "" && err == nil || network != "" && (err != nil || c.network != network) {
			t.Errorf("%s: %+v, %v", addr, c, err)
		}
	}
}
