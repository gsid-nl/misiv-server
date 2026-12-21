// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

package db

import (
	"database/sql"
	"errors"
	"net/url"
	"strconv"
	"time"

	"github.com/go-sql-driver/mysql"
	_ "github.com/jackc/pgx/v5/stdlib" // registers pgx
	_ "modernc.org/sqlite"             // registers sqlite
)

// Dialect is what differs between the kinds of database.
type Dialect struct {
	// Name is mysql (also for MariaDB), postgres or sqlite.
	Name string
}

// Mark gives the placeholder for the nth value of a statement, counted from 1.
func (d Dialect) Mark(n int) string {
	if d.Name == "postgres" {
		return "$" + strconv.Itoa(n)
	}
	return "?"
}

// OpenOther connects to another database that the server only reads from, such as that of a
// control panel: mysql://user:password@host/name (or mariadb://), postgres://user:password@host/name
// (or postgresql://, with the parameters of PostgreSQL), or sqlite:///path/to/file, which is opened
// read-only. It does not connect yet. Its errors never hold the URL, which has the password in it.
func OpenOther(databaseURL string) (*sql.DB, Dialect, error) {
	u, err := url.Parse(databaseURL)
	if err != nil {
		return nil, Dialect{}, errors.New("database URL: not a valid URL (percent-encode the password)")
	}
	var database *sql.DB
	var dialect Dialect
	switch u.Scheme {
	case "mysql", "mariadb":
		dialect.Name = "mysql"
		cfg, err := ParseURL(databaseURL)
		if err != nil {
			return nil, dialect, err
		}
		connector, err := mysql.NewConnector(cfg)
		if err != nil {
			return nil, dialect, err
		}
		database = sql.OpenDB(connector)
	case "postgres", "postgresql":
		dialect.Name = "postgres"
		if database, err = sql.Open("pgx", databaseURL); err != nil {
			return nil, dialect, errors.New("database URL: not one of PostgreSQL")
		}
	case "sqlite":
		dialect.Name = "sqlite"
		path := u.Path
		if path == "" {
			path = u.Opaque
		}
		if path == "" {
			return nil, dialect, errors.New("database URL: expected sqlite:///path/to/file")
		}
		file := url.URL{Scheme: "file", Path: path, RawQuery: "mode=ro&_pragma=busy_timeout(5000)"}
		if database, err = sql.Open("sqlite", file.String()); err != nil {
			return nil, dialect, err
		}
	default:
		return nil, dialect, errors.New("database URL: expected mysql://, postgres:// or sqlite:///path")
	}
	database.SetMaxOpenConns(4)
	database.SetMaxIdleConns(2)
	database.SetConnMaxLifetime(5 * time.Minute)
	return database, dialect, nil
}
