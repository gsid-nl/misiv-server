// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

// Package testblobs gives tests the blob store that MISIV_TEST_MAIL_STORE asks for.
package testblobs

import (
	"database/sql"
	"log/slog"
	"os"
	"testing"

	"github.com/gsid-nl/misiv-server/internal/blob"
	"github.com/gsid-nl/misiv-server/internal/segstore"
)

// New gives the blob store of a test: a file per message in dir, or with
// MISIV_TEST_MAIL_STORE=segments segments in dir, with their places in database.
func New(t testing.TB, database *sql.DB, dir string) blob.Store {
	t.Helper()
	if os.Getenv("MISIV_TEST_MAIL_STORE") == "segments" {
		s, err := segstore.New(database, dir, "test", slog.New(slog.DiscardHandler))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { s.Close() })
		return s
	}
	d, err := blob.NewDisk(dir)
	if err != nil {
		t.Fatal(err)
	}
	return d
}
