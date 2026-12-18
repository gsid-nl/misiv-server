// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

package managesieve

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/base64"
	"fmt"
	"log/slog"
	"net"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gsid-nl/misiv-server/internal/address"
	"github.com/gsid-nl/misiv-server/internal/auth"
	"github.com/gsid-nl/misiv-server/internal/certs"
	"github.com/gsid-nl/misiv-server/internal/changes"
	"github.com/gsid-nl/misiv-server/internal/password"
	"github.com/gsid-nl/misiv-server/internal/store"
	"github.com/gsid-nl/misiv-server/internal/testblobs"
	"github.com/gsid-nl/misiv-server/internal/testcert"
	"github.com/gsid-nl/misiv-server/internal/testdb"
)

type client struct {
	t    *testing.T
	conn net.Conn
	in   *bufio.Reader
}

// until reads lines up to the one with OK, NO or BYE, and gives them all.
func (c *client) until() string {
	c.t.Helper()
	var lines []string
	for {
		c.conn.SetReadDeadline(time.Now().Add(5 * time.Second))
		line, err := c.in.ReadString('\n')
		if err != nil {
			c.t.Fatalf("after %q: %v", lines, err)
		}
		lines = append(lines, strings.TrimRight(line, "\r\n"))
		if strings.HasPrefix(line, "OK") || strings.HasPrefix(line, "NO") || strings.HasPrefix(line, "BYE") {
			return strings.Join(lines, "\n")
		}
	}
}

func (c *client) send(line string) string {
	c.t.Helper()
	fmt.Fprintf(c.conn, "%s\r\n", line)
	return c.until()
}

func (c *client) expect(line, want string) {
	c.t.Helper()
	if got := c.send(line); !strings.Contains(got, want) {
		c.t.Errorf("%s:\n got %s\nwant %s", line, got, want)
	}
}

func TestManageSieve(t *testing.T) {
	dir := t.TempDir()
	ctx, stop := context.WithCancel(context.Background())
	database := testdb.New(t)
	disk := testblobs.New(t, database, filepath.Join(dir, "blobs"))
	s := store.New(database, disk, changes.NewHub())
	if err := s.AddDomain(ctx, "example.com"); err != nil {
		t.Fatal(err)
	}
	ada, err := s.AddAccount(ctx, store.NewAccount{Address: address.Address{Local: "ada", Domain: "example.com"}, PasswordHash: password.Hash("secret")})
	if err != nil {
		t.Fatal(err)
	}
	log := slog.New(slog.NewTextHandler(t.Output(), &slog.HandlerOptions{Level: slog.LevelError}))
	cert, key := testcert.Write(t, dir, "mail.example.com")
	config, err := certs.Load(cert, key, log)
	if err != nil {
		t.Fatal(err)
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var running sync.WaitGroup
	running.Go(func() {
		Serve(ctx, listener, Options{TLS: config, Auth: auth.New(s, log), Store: s, Log: log, MaxConnections: 10, MaxConnectionsPerIP: 10})
	})
	t.Cleanup(func() { stop(); running.Wait() })

	raw, err := net.Dial("tcp", listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	c := &client{t: t, conn: raw, in: bufio.NewReader(raw)}
	if hello := c.until(); !strings.Contains(hello, `"SASL" ""`) || !strings.Contains(hello, `"STARTTLS"`) || !strings.Contains(hello, `"SIEVE" "body comparator-i;ascii-numeric`) {
		t.Errorf("hello %s", hello)
	}
	login := base64.StdEncoding.EncodeToString([]byte("\x00ada@example.com\x00secret"))
	c.expect(`AUTHENTICATE "PLAIN" "`+login+`"`, `NO (ENCRYPT-NEEDED)`)
	c.expect(`LISTSCRIPTS`, `NO "Log in first"`)
	c.expect(`STARTTLS`, `OK "Begin"`)
	secure := tls.Client(raw, &tls.Config{InsecureSkipVerify: true})
	c.conn, c.in = secure, bufio.NewReader(secure)
	if hello := c.until(); !strings.Contains(hello, `"SASL" "PLAIN"`) || strings.Contains(hello, "STARTTLS") {
		t.Errorf("hello after STARTTLS %s", hello)
	}
	c.expect(`AUTHENTICATE "PLAIN" "`+base64.StdEncoding.EncodeToString([]byte("\x00ada@example.com\x00wrong"))+`"`, `NO "Wrong address or password"`)
	// The challenge is the empty string.
	fmt.Fprintf(c.conn, "AUTHENTICATE \"PLAIN\"\r\n")
	if got, err := c.in.ReadString('\n'); err != nil || got != "\"\"\r\n" {
		t.Fatalf("challenge %q %v", got, err)
	}
	c.expect(`{`+fmt.Sprint(len(login))+"+}\r\n"+login, `OK "Welcome"`)
	c.expect(`CAPABILITY`, `"OWNER" "ada@example.com"`)

	script := "require \"fileinto\";\r\nif header :contains \"subject\" \"[list]\" {\r\n  fileinto \"Lists\";\r\n}\r\n"
	c.expect(fmt.Sprintf("PUTSCRIPT \"main\" {%d+}\r\n%s", len(script), script), `OK "Stored"`)
	c.expect(`PUTSCRIPT "bad" "fileinto \"x\";"`, `NO "line 1: fileinto needs require \"fileinto\""`)
	c.expect(`CHECKSCRIPT "keep;"`, `OK`)
	c.expect(`HAVESPACE "main" 2000000`, `NO (QUOTA/MAXSIZE)`)
	c.expect(`HAVESPACE "other" 100`, `OK`)
	c.expect(`PUTSCRIPT "other" "discard;"`, `OK`)
	c.expect(`SETACTIVE "main"`, `OK`)
	c.expect(`SETACTIVE "nope"`, `NO (NONEXISTENT)`)
	c.expect(`LISTSCRIPTS`, "\"main\" ACTIVE\n\"other\"\nOK")
	c.expect(`GETSCRIPT "main"`, fmt.Sprintf("{%d}\n%s\nOK", len(script), strings.ReplaceAll(script, "\r\n", "\n")))
	c.expect(`DELETESCRIPT "main"`, `NO (ACTIVE)`)
	c.expect(`RENAMESCRIPT "other" "main"`, `NO (ALREADYEXISTS)`)
	c.expect(`RENAMESCRIPT "other" "second"`, `OK`)
	c.expect(`DELETESCRIPT "other"`, `NO (NONEXISTENT)`)
	c.expect(`SETACTIVE ""`, `OK`)
	c.expect(`DELETESCRIPT "main"`, `OK`)
	c.expect(`NOOP "x"`, `OK (TAG "x")`)
	c.expect(`FROBNICATE`, `NO`)
	if active, err := s.ActiveSieveScript(ctx, ada); err == nil {
		t.Errorf("active %+v", active)
	}
	if list, err := s.SieveScripts(ctx, ada); err != nil || len(list) != 1 || list[0].Name != "second" {
		t.Errorf("scripts %+v %v", list, err)
	}
	c.expect(`LOGOUT`, `OK`)
}
