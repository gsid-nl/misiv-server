// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

package db

import (
	"context"
	"database/sql"
	"embed"
	"fmt"
	"io/fs"
	"log/slog"
	"slices"
	"strconv"
	"strings"
	"time"
)

// The migrations, NNNN_name.sql: statements that end with a semicolon at the end of a
// line, and lines of comment that start with "--". Append-only. DDL commits by itself, so a
// migration that stopped halfway runs again from its start. For that they use IF NOT EXISTS
// where they can. A column or key that exists already, or one to drop that is gone, is not an
// error: MySQL has no IF NOT EXISTS for those.
//
//go:embed migrations/*.sql
var embedded embed.FS

type migration struct {
	version int
	name    string
	body    string
}

// Migrate runs every migration that has not run on this database yet, in order. A lock
// keeps two servers that start at the same time from doing it together.
func Migrate(ctx context.Context, database *sql.DB, log *slog.Logger) error {
	files, err := fs.Sub(embedded, "migrations")
	if err != nil {
		return err
	}
	list, err := readMigrations(files)
	if err != nil {
		return err
	}
	conn, err := database.Conn(ctx)
	if err != nil {
		return err
	}
	defer conn.Close()

	// A lock's name is of the whole server and has at most 64 characters.
	const lock = "LEFT(CONCAT('misiv-server.', DATABASE()), 64)"
	var locked sql.NullInt64
	if err := conn.QueryRowContext(ctx, "SELECT GET_LOCK("+lock+", 60)").Scan(&locked); err != nil {
		return err
	}
	if locked.Int64 != 1 {
		return fmt.Errorf("migrations: another server holds the lock for over a minute")
	}
	defer conn.ExecContext(context.WithoutCancel(ctx), "DO RELEASE_LOCK("+lock+")")

	if _, err := conn.ExecContext(ctx, `CREATE TABLE IF NOT EXISTS schema_migrations (
		version INT UNSIGNED NOT NULL,
		name VARCHAR(255) NOT NULL,
		applied_at DATETIME(3) NOT NULL,
		PRIMARY KEY (version)
	) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin`); err != nil {
		return err
	}
	var applied int
	if err := conn.QueryRowContext(ctx, "SELECT COALESCE(MAX(version), 0) FROM schema_migrations").Scan(&applied); err != nil {
		return err
	}
	if newest := list[len(list)-1].version; applied > newest {
		return fmt.Errorf("migrations: the database is at version %d and this server knows up to %d: it was upgraded by a newer server", applied, newest)
	}
	for _, m := range list {
		if m.version <= applied {
			continue
		}
		for i, statement := range statements(m.body) {
			if _, err := conn.ExecContext(ctx, statement); err != nil && !doneBefore(err) {
				return fmt.Errorf("migration %s, statement %d: %w", m.name, i+1, err)
			}
		}
		if _, err := conn.ExecContext(ctx, "INSERT INTO schema_migrations (version, name, applied_at) VALUES (?, ?, ?)",
			m.version, m.name, time.Now().UTC()); err != nil {
			return err
		}
		log.Info("migration applied", "migration", m.name)
	}
	return nil
}

// readMigrations lists the migrations in order. Their numbers run from 1 without gaps, so
// the highest one that ran says which ones did.
func readMigrations(files fs.FS) ([]migration, error) {
	names, err := fs.Glob(files, "*.sql")
	if err != nil {
		return nil, err
	}
	slices.Sort(names)
	var list []migration
	for i, name := range names {
		number, _, _ := strings.Cut(name, "_")
		version, err := strconv.Atoi(number)
		if err != nil || len(number) != 4 || version != i+1 {
			return nil, fmt.Errorf("migration %s: expected number %04d", name, i+1)
		}
		body, err := fs.ReadFile(files, name)
		if err != nil {
			return nil, err
		}
		list = append(list, migration{version: version, name: name, body: string(body)})
	}
	if len(list) == 0 {
		return nil, fmt.Errorf("no migrations")
	}
	return list, nil
}

func statements(body string) []string {
	var list []string
	var current strings.Builder
	for line := range strings.Lines(body) {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "--") {
			continue
		}
		current.WriteString(line)
		if strings.HasSuffix(trimmed, ";") {
			list = append(list, strings.TrimSuffix(strings.TrimSpace(current.String()), ";"))
			current.Reset()
		}
	}
	if rest := strings.TrimSpace(current.String()); rest != "" {
		list = append(list, rest)
	}
	return list
}

// doneBefore tells whether a statement failed because it was done already, by a server that stopped
// before the end of the migration: the column, the key or the foreign key is there, or is gone.
func doneBefore(err error) bool {
	for _, number := range []uint16{1060, 1061, 1091, 1826} {
		if isError(err, number) {
			return true
		}
	}
	// MariaDB has no number of its own for a foreign key that is there.
	return isError(err, 1005) && strings.Contains(err.Error(), "errno: 121 ")
}
