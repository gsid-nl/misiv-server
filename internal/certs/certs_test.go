// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

package certs

import (
	"crypto/x509"
	"log/slog"
	"os"
	"testing"
	"time"

	"github.com/gsid-nl/misiv-server/internal/testcert"
)

func TestReload(t *testing.T) {
	dir := t.TempDir()
	cert, key := testcert.Write(t, dir, "old.example.com")
	f := &files{cert: cert, key: key, log: slog.New(slog.DiscardHandler)}
	if err := f.read(); err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	name := func(after time.Duration) string {
		c, err := x509.ParseCertificate(f.get(now.Add(after)).Certificate[0])
		if err != nil {
			t.Fatal(err)
		}
		return c.Subject.CommonName
	}
	touch := func(at time.Time) {
		for _, file := range []string{cert, key} {
			if err := os.Chtimes(file, at, at); err != nil {
				t.Fatal(err)
			}
		}
	}
	if got := name(0); got != "old.example.com" {
		t.Errorf("at the start: %s", got)
	}
	// Half written files: the old certificate stays.
	if err := os.WriteFile(cert, []byte("half"), 0o600); err != nil {
		t.Fatal(err)
	}
	touch(now.Add(time.Second))
	if got := name(2 * time.Minute); got != "old.example.com" {
		t.Errorf("with a broken file: %s", got)
	}
	testcert.Write(t, dir, "new.example.com")
	touch(now.Add(2 * time.Second))
	if got := name(2*time.Minute + time.Second); got != "old.example.com" {
		t.Errorf("it looks at the files more than once a minute")
	}
	if got := name(4 * time.Minute); got != "new.example.com" {
		t.Errorf("after the renewal: %s", got)
	}
	if _, err := Load(cert, cert, f.log); err == nil {
		t.Error("a key that is not one is accepted")
	}
}
