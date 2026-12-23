// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/gsid-nl/misiv-server/internal/db"
	"github.com/gsid-nl/misiv-server/internal/testdb"
)

// The commands and the server as an administrator uses them, with a configuration file.
func TestServer(t *testing.T) {
	database := testdb.New(t)
	var name string
	query := "SELECT DATABASE()"
	if db.DialectOf(database).Postgres() {
		query = "SELECT current_database()"
	}
	if err := database.QueryRow(query).Scan(&name); err != nil {
		t.Fatal(err)
	}
	u, err := url.Parse(os.Getenv("MISIV_TEST_DATABASE_URL"))
	if err != nil {
		t.Fatal(err)
	}
	u.Path = "/" + name
	free := func() string {
		listener, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer listener.Close()
		return listener.Addr().String()
	}
	addr, adminAddr := free(), free()
	dir := t.TempDir()
	conf := filepath.Join(dir, "misiv-server.conf")
	lines := "MISIV_DATABASE_URL=" + u.String() + "\nMISIV_DATA_DIR=" + dir + "\nMISIV_HTTP_LISTEN=" + addr + "\nMISIV_LOG_LEVEL=error" +
		"\nMISIV_HOSTNAME=mx.example.com\nMISIV_SMTP_LISTEN=127.0.0.1:0\nMISIV_JMAP_LISTEN=127.0.0.1:0\nMISIV_ADMIN_LISTEN=" + adminAddr + "\nMISIV_IMAP_LISTEN=127.0.0.1:0\nMISIV_IMAP_TLS_LISTEN=\nMISIV_MANAGESIEVE_LISTEN=127.0.0.1:0\n"
	if store := os.Getenv("MISIV_TEST_MAIL_STORE"); store != "" {
		lines += "MISIV_MAIL_STORE=" + store + "\n"
	}
	if err := os.WriteFile(conf, []byte(lines), 0o600); err != nil {
		t.Fatal(err)
	}

	openpgpKey, err := os.ReadFile("../../internal/openpgp/testdata/ada.asc")
	if err != nil {
		t.Fatal(err)
	}

	ctx, stop := context.WithCancel(context.Background())
	defer stop()
	command := func(in string, args ...string) error {
		return run(ctx, append([]string{"--config", conf}, args...), strings.NewReader(in), io.Discard)
	}
	for _, test := range []struct {
		in   string
		args []string
		want string // empty when it must work
	}{
		{"", []string{"migrate"}, ""},
		{"", []string{"domain:add", "Example.com"}, ""},
		{"", []string{"domain:add", "example.com"}, "already exists"},
		{"short\n", []string{"account:add", "ada@example.com"}, "at least 8 characters"},
		{"correct horse\n", []string{"account:add", "ada@example.com", "Ada Lovelace"}, ""},
		{"correct horse\n", []string{"account:add", "ada@example.org"}, "domain example.org: not found"},
		{"", []string{"address:add", "ada@example.com", "info@example.com"}, ""},
		{"", []string{"address:add", "bob@example.com", "sales@example.com"}, "address bob@example.com: not found"},
		{"", []string{"address:add", "ada@example.com"}, "wrong number of arguments"},
		{"", []string{"address:add", "ada@example.com", "old@example.com"}, ""},
		{"", []string{"account:remove", "old@example.com"}, "is an alias of the account ada@example.com"},
		{"", []string{"address:remove", "old@example.com"}, ""},
		{"", []string{"address:remove", "ada@example.com"}, "is the first address of the account"},
		{"", []string{"domain:remove", "example.com"}, "still in use"},
		{"", []string{"domain:add", "example.net"}, ""},
		{"correct horse\n", []string{"account:add", "bob@example.net"}, ""},
		{"short\n", []string{"account:password", "bob@example.net"}, "at least 8 characters"},
		{"battery staple\n", []string{"account:password", "bob@example.net"}, ""},
		{"battery staple\n", []string{"account:password", "eve@example.net"}, "account eve@example.net: not found"},
		{"", []string{"account:remove", "bob@example.net"}, ""},
		{"", []string{"domain:remove", "example.net"}, ""},
		{"", []string{"key:add", "old panel"}, ""},
		{"", []string{"key:add", "old panel"}, "already exists"},
		{"", []string{"key:remove", "old panel"}, ""},
		{"", []string{"key:remove", "old panel"}, "not found"},
		{"", []string{"forward:add", "Info@example.com", "Ada@example.org"}, ""},
		{"", []string{"forward:add", "info@example.com", "ada@example.org"}, ""},
		{"", []string{"forward:add", "info@example.com", "ada@example.org"}, "already exists"},
		{"", []string{"forward:remove", "info@example.com", "ada@example.org"}, ""},
		{"", []string{"forward:add", "sales@example.com", "ada@example.com"}, ""},
		{"", []string{"forward:add", "sales@example.org", "ada@example.com"}, "domain example.org: not found"},
		{"", []string{"forward:add", "sales@example.com", "ada"}, "not complete"},
		{"", []string{"forward:keep", "info@example.com", "maybe"}, "say yes or no"},
		{"", []string{"forward:keep", "sales@example.com", "no"}, "has no mailbox"},
		{"hello", []string{"openpgp:add", "ada@example.com"}, "not a public OpenPGP key"},
		{string(openpgpKey), []string{"openpgp:add", "info@example.com"}, "no user ID with this address"},
		{string(openpgpKey), []string{"openpgp:add", "eve@example.com"}, "not found"},
		{string(openpgpKey), []string{"openpgp:add", "ada@example.com"}, ""},
		{"", []string{"openpgp:remove", "ada@example.com"}, ""},
		{"", []string{"openpgp:remove", "ada@example.com"}, "not found"},
		{"", []string{"spam:learn", "ada@example.com"}, ""},
		{"", []string{"spam:learn", "eve@example.com"}, "not found"},
		{string(openpgpKey), []string{"openpgp:add", "Ada@example.com"}, ""},
		{"", []string{"domain:catch-all", "example.com", "info@example.com"}, ""},
		{"", []string{"domain:catch-all", "example.com", "eve@example.com"}, "not found"},
		{"", []string{"domain:catch-all", "example.org", "ada@example.com"}, "not found"},
		{"", []string{"domain:catch-all", "example.com", "none"}, ""},
		{"", []string{"domain:add", "example.org"}, ""},
		{"", []string{"domain:alias", "Example.org", "example.com"}, ""},
		{"", []string{"domain:alias", "example.com", "example.org"}, "cannot be an alias"},
		{"", []string{"domain:alias", "example.org", "unknown.example"}, "not found"},
		{"", []string{"domain:alias", "example.org", "localhost"}, "not valid"},
		{"", []string{"domain:alias", "example.org", "none"}, ""},
		{"", []string{"domain:remove", "example.org"}, ""},
		{"", []string{"account:send-as", "ada@example.com", "Shop.example,*"}, ""},
		{"", []string{"account:send-as", "ada@example.com", "localhost"}, "not valid"},
		{"", []string{"account:send-as", "eve@example.com", "*"}, "not found"},
		{"", []string{"account:limit", "ada@example.com", "1000"}, ""},
		{"", []string{"account:limit", "ada@example.com", "-1"}, "not a number"},
		{"", []string{"account:limit", "ada@example.com", "default"}, ""},
		{"", []string{"account:send-as", "ada@example.com", "none"}, ""},
		{"", []string{"queue:list"}, ""},
		{"", []string{"stats"}, ""},
		{"", []string{"stats", "Example.com"}, ""},
		{"", []string{"stats", "example.org"}, "not found"},
		{"", []string{"queue:list", "example.org"}, ""},
		{"", []string{"queue:list", "eve@example.com"}, "not found"},
		{"", []string{"queue:remove"}, "wrong number of arguments"},
		{"", []string{"queue:remove", "ada@example.com"}, ""},
		{"", []string{"queue:retry", "12"}, "MISIV_LESSORMQ_URL is not set"},
		{"", []string{"frobnicate"}, "unknown command"},
	} {
		err := command(test.in, test.args...)
		if test.want == "" && err != nil || test.want != "" && (err == nil || !strings.Contains(err.Error(), test.want)) {
			t.Errorf("%q: got %v, want %q", test.args, err, test.want)
		}
	}

	for _, test := range []struct{ keep, want string }{
		{"yes", "info@example.com to Ada@example.org, its own mailbox\nsales@example.com to ada@example.com\n"},
		{"no", "info@example.com to Ada@example.org\nsales@example.com to ada@example.com\n"},
	} {
		if err := command("", "forward:keep", "info@example.com", test.keep); err != nil {
			t.Fatal(err)
		}
		var list bytes.Buffer
		if err := run(ctx, []string{"--config", conf, "forward:list", "Example.com"}, nil, &list); err != nil || list.String() != test.want {
			t.Errorf("forwards with keep %s: %q, %v", test.keep, list.String(), err)
		}
	}

	var first, second bytes.Buffer
	for _, out := range []*bytes.Buffer{&first, &second} {
		if err := run(ctx, []string{"--config", conf, "domain:dns", "Example.com"}, nil, out); err != nil {
			t.Fatal(err)
		}
	}
	rsaKey := regexp.MustCompile(`(?m)^rsa-\d{6}\._domainkey\.example\.com\. 3600 IN TXT "v=DKIM1; k=rsa; p=[^"]{237}" "[^"]{50,255}"$`)
	if !rsaKey.MatchString(first.String()) || !strings.Contains(first.String(), "\nexample.com. 3600 IN MX 10 mx.example.com.\n") ||
		!strings.Contains(first.String(), "\nopenpgpkey.example.com. 3600 IN CNAME mx.example.com.\n") || first.String() != second.String() {
		t.Errorf("DNS records: %s", first.String())
	}

	var key, keys bytes.Buffer
	if err := errors.Join(run(ctx, []string{"--config", conf, "key:add", "panel"}, nil, &key), run(ctx, []string{"--config", conf, "key:list"}, nil, &keys)); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(keys.String(), "panel, made ") || !strings.HasSuffix(keys.String(), ", never used\n") {
		t.Errorf("keys: %q", keys.String())
	}

	stopped := make(chan error, 1)
	go func() { stopped <- command("", "serve") }()
	body := ""
	for range 100 {
		res, err := http.Get("http://" + addr + "/healthz")
		if err == nil {
			got, _ := io.ReadAll(res.Body)
			res.Body.Close()
			body = res.Status + " " + strings.TrimSpace(string(got))
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if body != "200 OK ok" {
		t.Errorf("healthz: %q", body)
	}
	// systemctl reload: the settings again, and the server goes on.
	if err := syscall.Kill(os.Getpid(), syscall.SIGHUP); err != nil {
		t.Fatal(err)
	}
	time.Sleep(100 * time.Millisecond)
	r, _ := http.NewRequest("GET", "http://"+adminAddr+"/v1/accounts/info@example.com", nil)
	r.Header.Set("Authorization", "Bearer "+strings.TrimSpace(key.String()))
	if res, err := http.DefaultClient.Do(r); err != nil {
		t.Error(err)
	} else {
		got, _ := io.ReadAll(res.Body)
		res.Body.Close()
		if res.StatusCode != http.StatusOK || !strings.Contains(string(got), `"name":"Ada Lovelace"`) {
			t.Errorf("the administration API: %s %s", res.Status, got)
		}
	}
	stop()
	select {
	case err := <-stopped:
		if err != nil {
			t.Errorf("stopping: %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the server does not stop")
	}

	t.Setenv("MISIV_ROLES", "worker,teapot")
	if err := run(context.Background(), []string{"--config", conf}, nil, io.Discard); err == nil || !strings.Contains(err.Error(), `unknown role "teapot"`) {
		t.Errorf("an unknown role: %v", err)
	}
}

func TestVersionNeedsNoConfiguration(t *testing.T) {
	var out bytes.Buffer
	if err := run(context.Background(), []string{"version"}, nil, &out); err != nil || out.String() != "dev\n" {
		t.Errorf("%q, %v", out.String(), err)
	}
}

// config:check needs no database, and says what is wrong in the file.
func TestConfigCheck(t *testing.T) {
	conf := filepath.Join(t.TempDir(), "misiv-server.conf")
	for content, want := range map[string]string{
		"MISIV_DATABASE_URL=mysql://nobody@127.0.0.1:1/none\n":                              "",
		"MISIV_DATABASE_URL=mysql://nobody@127.0.0.1:1/none\nMISIV_BLOKLISTS=zen.example\n": "unknown setting MISIV_BLOKLISTS",
	} {
		if err := os.WriteFile(conf, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		err := run(context.Background(), []string{"--config", conf, "config:check"}, nil, io.Discard)
		if want == "" && err != nil || want != "" && (err == nil || !strings.Contains(err.Error(), want)) {
			t.Errorf("%q: %v, want %q", content, err, want)
		}
	}
}
