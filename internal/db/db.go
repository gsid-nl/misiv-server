// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

// Package db opens the MariaDB or MySQL database and keeps its schema up to date.
package db

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"fmt"
	"net"
	"net/url"
	"strings"
	"time"

	"github.com/go-sql-driver/mysql"
)

// Open connects to the database at a mysql:// (MariaDB or MySQL) or postgres:// URL. Times are
// UTC on both sides.
func Open(ctx context.Context, databaseURL string, maxConnections int) (*sql.DB, error) {
	database, err := open(databaseURL)
	if err != nil {
		return nil, err
	}
	database.SetMaxOpenConns(maxConnections)
	database.SetMaxIdleConns(maxConnections / 2)
	database.SetConnMaxLifetime(5 * time.Minute)
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	if err := database.PingContext(ctx); err != nil {
		database.Close()
		return nil, fmt.Errorf("database: %w", err)
	}
	return database, nil
}

// open makes the pool of connections for a mysql:// or a postgres:// URL.
func open(databaseURL string) (*sql.DB, error) {
	if strings.HasPrefix(databaseURL, "postgres://") || strings.HasPrefix(databaseURL, "postgresql://") {
		return openPostgres(databaseURL)
	}
	cfg, err := ParseURL(databaseURL)
	if err != nil {
		return nil, err
	}
	connector, err := mysql.NewConnector(cfg)
	if err != nil {
		return nil, err
	}
	return sql.OpenDB(readCommitted{connector}), nil
}

// DialectOf tells which kind of database a pool that Open made is for.
func DialectOf(database *sql.DB) Dialect {
	if database == nil {
		return Dialect{Name: "mysql"}
	}
	if _, ok := database.Driver().(pgDriver); ok {
		return Dialect{Name: "postgres"}
	}
	return Dialect{Name: "mysql"}
}

// readCommitted sets the isolation level of every connection. The store locks the row of an
// account before it reads what it changes, so it needs to see what was committed up to then.
// With the default, REPEATABLE READ, MariaDB 11.6 and newer instead break off a transaction
// that locks a row somebody else changed since it began.
type readCommitted struct{ driver.Connector }

func (c readCommitted) Connect(ctx context.Context) (driver.Conn, error) {
	conn, err := c.Connector.Connect(ctx)
	if err != nil {
		return nil, err
	}
	// A statement and not a parameter of the connection: the variable has another name in
	// MariaDB 10.11 than in MySQL.
	if _, err := conn.(driver.ExecerContext).ExecContext(ctx, "SET SESSION TRANSACTION ISOLATION LEVEL READ COMMITTED", nil); err != nil {
		conn.Close()
		return nil, err
	}
	return conn, nil
}

// ParseURL turns mysql://user:password@host:port/name into the configuration of the
// driver. ?socket=/path connects over a Unix socket instead of TCP. Its errors never hold
// the URL, which has the password in it.
func ParseURL(databaseURL string) (*mysql.Config, error) {
	u, err := url.Parse(databaseURL)
	if err != nil {
		return nil, errors.New("database URL: not a valid URL (percent-encode the password)")
	}
	if u.Scheme != "mysql" && u.Scheme != "mariadb" {
		return nil, errors.New("database URL: expected mysql://user:password@host:port/name")
	}
	cfg := mysql.NewConfig()
	cfg.User = u.User.Username()
	cfg.Passwd, _ = u.User.Password()
	cfg.DBName = strings.TrimPrefix(u.Path, "/")
	if cfg.DBName == "" {
		return nil, errors.New("database URL: the name of the database is missing")
	}
	for name, values := range u.Query() {
		if name != "socket" {
			return nil, fmt.Errorf("database URL: unknown parameter %q", name)
		}
		cfg.Net, cfg.Addr = "unix", values[0]
	}
	if cfg.Net != "unix" {
		port := u.Port()
		if port == "" {
			port = "3306"
		}
		cfg.Net, cfg.Addr = "tcp", net.JoinHostPort(u.Hostname(), port)
	}
	cfg.ParseTime = true
	cfg.Loc = time.UTC
	cfg.Collation = "utf8mb4_bin"
	// One round trip for a statement instead of three. The driver escapes the values, which
	// is safe in UTF-8.
	cfg.InterpolateParams = true
	cfg.Params = map[string]string{
		"time_zone": "'+00:00'",
		// Whatever the server's default: a value that does not fit is an error.
		"sql_mode": "'STRICT_ALL_TABLES,NO_ZERO_DATE,NO_ZERO_IN_DATE,ERROR_FOR_DIVISION_BY_ZERO'",
	}
	return cfg, nil
}

// IsDuplicate tells whether err is a violation of a unique key.
func IsDuplicate(err error) bool { return isError(err, 1062) || pgCode(err) == "23505" }

// IsConflict tells whether err means that the database broke off the transaction because of
// another one, and that it can be run again: a deadlock, or a row that changed meanwhile.
func IsConflict(err error) bool {
	return isError(err, 1213) || isError(err, 1020) || pgCode(err) == "40001" || pgCode(err) == "40P01"
}

// IsReferenced tells whether err means that a row was not deleted because another table
// refers to it.
func IsReferenced(err error) bool { return isError(err, 1451) || pgCode(err) == "23503" }

// IsMissingParent tells whether a statement failed because the row a foreign key points to is
// not there.
func IsMissingParent(err error) bool { return isError(err, 1452) || pgCode(err) == "23503" }

func isError(err error, number uint16) bool {
	var e *mysql.MySQLError
	return errors.As(err, &e) && e.Number == number
}
