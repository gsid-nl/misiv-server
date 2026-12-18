// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

package config

import (
	"log/slog"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/gsid-nl/misiv-server/internal/certs"
)

func write(t *testing.T, content string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "misiv-server.conf")
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestLoad(t *testing.T) {
	path := write(t, `
# a comment
MISIV_DATABASE_URL = "mysql://misiv:a#b=c@127.0.0.1/misiv"
MISIV_ROLES = smtp-in, imap,imap
MISIV_LOG_LEVEL=warn
MISIV_TRUSTED_ARC_SEALERS=Google.com, example.org
MISIV_BLOCKLISTS=zen.spamhaus.org
MISIV_DOMAIN_BLOCKLISTS=dbl.spamhaus.org,multi.surbl.org
MISIV_HOSTNAME=mail.example.com
MISIV_ACME=letsencrypt
MISIV_OUTGOING_ADDRESS=192.0.2.5, 2001:db8::5
`)
	t.Setenv("MISIV_LOG_LEVEL", "debug")
	c, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if c.DatabaseURL != "mysql://misiv:a#b=c@127.0.0.1/misiv" {
		t.Errorf("database url: %q", c.DatabaseURL)
	}
	if !slices.Equal(c.Roles, []string{"smtp-in", "imap"}) {
		t.Errorf("roles: %q", c.Roles)
	}
	if !slices.Equal(c.TrustedARCSealers, []string{"google.com", "example.org"}) {
		t.Errorf("trusted sealers: %q", c.TrustedARCSealers)
	}
	if !slices.Equal(c.Blocklists, []string{"zen.spamhaus.org"}) || c.JunkBlocklists != nil || !slices.Equal(c.DomainBlocklists, []string{"dbl.spamhaus.org", "multi.surbl.org"}) {
		t.Errorf("blocklists: %q, %q and %q", c.Blocklists, c.JunkBlocklists, c.DomainBlocklists)
	}
	if !slices.Equal(c.OutgoingAddresses, []netip.Addr{netip.MustParseAddr("192.0.2.5"), netip.MustParseAddr("2001:db8::5")}) {
		t.Errorf("outgoing addresses: %v", c.OutgoingAddresses)
	}
	if c.ACME != certs.LetsEncrypt {
		t.Errorf("authority: %q", c.ACME)
	}
	if c.LogLevel != slog.LevelDebug {
		t.Errorf("the environment does not override the file: %v", c.LogLevel)
	}
	if c.DataDir != "/var/lib/misiv-server" || c.DatabaseMaxConnections != 100 {
		t.Errorf("defaults: %+v", c)
	}
}

func TestLoadRefuses(t *testing.T) {
	const db = "MISIV_DATABASE_URL=mysql://misiv@127.0.0.1/misiv\n"
	for name, test := range map[string]struct{ file, want string }{
		"no database":     {"", "MISIV_DATABASE_URL is not set"},
		"unknown setting": {db + "MISIV_ROLE=imap", ":2: unknown setting MISIV_ROLE"},
		"set twice":       {db + db, "set twice"},
		"no value":        {db + "MISIV_ROLES", "expected NAME=value"},
		"empty role":      {db + "MISIV_ROLES=imap,,jmap", "empty role"},
		"relative path":   {db + "MISIV_DATA_DIR=data", "not an absolute path"},
		"hostname":        {db + "MISIV_HOSTNAME=mail", "MISIV_HOSTNAME"},
		"no key":          {db + "MISIV_TLS_CERTIFICATE=/etc/ssl/mail.pem", "set both or none"},
		"no token":        {db + "MISIV_WARRENFS_URL=http://127.0.0.1:7480", "MISIV_WARRENFS_URL and MISIV_WARRENFS_TOKEN belong together"},
		"mail store":      {db + "MISIV_MAIL_STORE=mbox", "not files, segments or maildir"},
		"maildir where":   {db + "MISIV_MAIL_STORE=maildir", "needs MISIV_MAILDIR"},
		"maildir alone":   {db + "MISIV_MAILDIR=/var/vmail/%d/%n", "only for MISIV_MAIL_STORE=maildir"},
		"segments where":  {db + "MISIV_MAIL_STORE=segments\nMISIV_WARRENFS_URL=http://127.0.0.1:7480\nMISIV_WARRENFS_TOKEN=t", "not in WarrenFS yet"},
		"two ways":        {db + "MISIV_HOSTNAME=mail.example.com\nMISIV_ACME=letsencrypt\nMISIV_TLS_CERTIFICATE=/a.pem\nMISIV_TLS_KEY=/b.pem", "one of them is enough"},
		"no name":         {db + "MISIV_ACME=letsencrypt", "MISIV_ACME needs MISIV_HOSTNAME"},
		"authority":       {db + "MISIV_HOSTNAME=mail.example.com\nMISIV_ACME=yes", "not letsencrypt or an https address"},
		"message size":    {db + "MISIV_MAX_MESSAGE_MB=0", "not a number from 1 to 1024"},
		"blocklist":       {db + "MISIV_JUNK_BLOCKLISTS=bl.example.com,no", "MISIV_JUNK_BLOCKLISTS"},
		"a name":          {db + "MISIV_OUTGOING_ADDRESS=192.0.2.5,mail.example.com", "\"mail.example.com\" is not an IP address"},
		"any address":     {db + "MISIV_OUTGOING_ADDRESS=0.0.0.0", "not an IP address"},
		"log level":       {db + "MISIV_LOG_LEVEL=loud", "not debug, info, warn or error"},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := Load(write(t, test.file))
			if err == nil || !strings.Contains(err.Error(), test.want) {
				t.Errorf("got %v, want %q", err, test.want)
			}
		})
	}
	if _, err := Load("/nonexistent/misiv-server.conf"); err == nil {
		t.Error("a file that was asked for and is missing is not an error")
	}
}
