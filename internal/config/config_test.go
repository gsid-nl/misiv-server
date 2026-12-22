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
	"time"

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
MISIV_TRUSTED_NETWORKS=127.0.0.1, ::1, 10.1.2.3/8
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
	if want := []netip.Prefix{netip.MustParsePrefix("127.0.0.1/32"), netip.MustParsePrefix("::1/128"), netip.MustParsePrefix("10.0.0.0/8")}; !slices.Equal(c.TrustedNetworks, want) {
		t.Errorf("trusted networks: %v", c.TrustedNetworks)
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
		"dkim selector":   {db + "MISIV_DKIM_KEY=/etc/misiv-server/dkim.pem", "MISIV_DKIM_KEY and MISIV_DKIM_SELECTOR belong together"},
		"dkim name":       {db + "MISIV_DKIM_KEY=/etc/misiv-server/dkim.pem\nMISIV_DKIM_SELECTOR=vcp1._domainkey..x", "is not a selector"},
		"mail store":      {db + "MISIV_MAIL_STORE=mbox", "not files, segments or maildir"},
		"maildir where":   {db + "MISIV_MAIL_STORE=maildir", "needs MISIV_MAILDIR"},
		"maildir alone":   {db + "MISIV_MAILDIR=/var/vmail/%d/%n", "only for MISIV_MAIL_STORE=maildir"},
		"backup of files": {db + "MISIV_MAILDIR_BACKUP=/mailbackup/%d/%n", "for MISIV_MAIL_STORE=segments"},
		"backup for all":  {db + "MISIV_MAIL_STORE=segments\nMISIV_MAILDIR_BACKUP=/mailbackup", "with %n or %u in it"},
		"s3 key":          {db + "MISIV_MAIL_STORE=segments\nMISIV_S3_ENDPOINT=http://127.0.0.1:9000", "needs MISIV_S3_ACCESS_KEY and MISIV_S3_SECRET_KEY"},
		"s3 files":        {db + "MISIV_S3_ENDPOINT=http://127.0.0.1:9000\nMISIV_S3_ACCESS_KEY=a\nMISIV_S3_SECRET_KEY=b", "for MISIV_MAIL_STORE=segments"},
		"s3 and warrenfs": {db + "MISIV_MAIL_STORE=segments\nMISIV_S3_ENDPOINT=http://127.0.0.1:9000\nMISIV_S3_ACCESS_KEY=a\nMISIV_S3_SECRET_KEY=b\nMISIV_WARRENFS_URL=http://127.0.0.1:7480\nMISIV_WARRENFS_TOKEN=t", "go to one of them"},
		"cache size":      {db + "MISIV_MAIL_STORE=segments\nMISIV_WARRENFS_URL=http://127.0.0.1:7480\nMISIV_WARRENFS_TOKEN=t\nMISIV_SEGMENT_CACHE=lots", "not all or a size"},
		"cache alone":     {db + "MISIV_MAIL_STORE=segments\nMISIV_SEGMENT_CACHE=10G", "with MISIV_S3_ENDPOINT or MISIV_WARRENFS_URL"},
		"two ways":        {db + "MISIV_HOSTNAME=mail.example.com\nMISIV_ACME=letsencrypt\nMISIV_TLS_CERTIFICATE=/a.pem\nMISIV_TLS_KEY=/b.pem", "one of them is enough"},
		"no name":         {db + "MISIV_ACME=letsencrypt", "MISIV_ACME needs MISIV_HOSTNAME"},
		"authority":       {db + "MISIV_HOSTNAME=mail.example.com\nMISIV_ACME=yes", "not letsencrypt or an https address"},
		"message size":    {db + "MISIV_MAX_MESSAGE_MB=0", "not a number from 1 to 1024"},
		"blocklist":       {db + "MISIV_JUNK_BLOCKLISTS=bl.example.com,no", "MISIV_JUNK_BLOCKLISTS"},
		"a name":          {db + "MISIV_OUTGOING_ADDRESS=192.0.2.5,mail.example.com", "\"mail.example.com\" is not an IP address"},
		"any address":     {db + "MISIV_OUTGOING_ADDRESS=0.0.0.0", "not an IP address"},
		"trusted name":    {db + "MISIV_TRUSTED_NETWORKS=localhost", "\"localhost\" is neither an IP address nor a network"},
		"log level":       {db + "MISIV_LOG_LEVEL=loud", "not debug, info, warn or error"},
		"directory where": {db + "MISIV_DIRECTORY_ACCOUNTS_TABLE=mail_user", "MISIV_DIRECTORY_ACCOUNTS_TABLE is set, but MISIV_DIRECTORY_URL is not"},
		"directory kind":  {db + "MISIV_DIRECTORY_URL=oracle://panel@db/panel", "expected mysql://, postgres:// or sqlite:///path"},
		"no accounts":     {db + "MISIV_DIRECTORY_URL=sqlite:///var/lib/panel.db", "MISIV_DIRECTORY_ACCOUNTS_TABLE is not set"},
		"no address":      {db + "MISIV_DIRECTORY_URL=sqlite:///var/lib/panel.db\nMISIV_DIRECTORY_ACCOUNTS_TABLE=mail_user", "MISIV_DIRECTORY_ACCOUNTS_ADDRESS is not set"},
		"not a table":     {db + "MISIV_DIRECTORY_URL=sqlite:///var/lib/panel.db\nMISIV_DIRECTORY_ACCOUNTS_TABLE=mail_user; DROP\nMISIV_DIRECTORY_ACCOUNTS_ADDRESS=email", "is not the name of a table"},
		"no destination":  {db + "MISIV_DIRECTORY_URL=sqlite:///var/lib/panel.db\nMISIV_DIRECTORY_ACCOUNTS_TABLE=mail_user\nMISIV_DIRECTORY_ACCOUNTS_ADDRESS=email\nMISIV_DIRECTORY_ALIASES_TABLE=mail_alias\nMISIV_DIRECTORY_ALIASES_ADDRESS=source", "MISIV_DIRECTORY_ALIASES_DESTINATION is not set"},
		"interval":        {db + "MISIV_DIRECTORY_URL=sqlite:///var/lib/panel.db\nMISIV_DIRECTORY_ACCOUNTS_TABLE=mail_user\nMISIV_DIRECTORY_ACCOUNTS_ADDRESS=email\nMISIV_DIRECTORY_INTERVAL=1s", "not a time of at least 10s"},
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

func TestSegmentsRemote(t *testing.T) {
	c, err := Load(write(t, `MISIV_DATABASE_URL=mysql://misiv@127.0.0.1/misiv
MISIV_MAIL_STORE=segments
MISIV_S3_ENDPOINT=https://s3.example.com
MISIV_S3_ACCESS_KEY=key
MISIV_S3_SECRET_KEY=secret
MISIV_SEGMENT_CACHE=50G
`))
	if err != nil {
		t.Fatal(err)
	}
	if c.S3Endpoint != "https://s3.example.com" || c.S3Bucket != "misiv" || c.S3Region != "us-east-1" || c.S3AccessKey != "key" || c.S3SecretKey != "secret" {
		t.Errorf("s3: %+v", c)
	}
	if c.SegmentCache != 50<<30 {
		t.Errorf("cache: %d", c.SegmentCache)
	}
	if c, err := Load(write(t, "MISIV_DATABASE_URL=mysql://misiv@127.0.0.1/misiv\n")); err != nil || c.SegmentCache != -1 {
		t.Errorf("cache by default: %d, %v", c.SegmentCache, err)
	}
	for value, want := range map[string]int64{"0": 0, "123": 123, "4k": 4 << 10, "2M": 2 << 20, "1T": 1 << 40} {
		if got, ok := parseSize(value); !ok || got != want {
			t.Errorf("%s: %d, %v", value, got, ok)
		}
	}
	for _, value := range []string{"", "G", "-1", "1.5G", "9999999999T"} {
		if _, ok := parseSize(value); ok {
			t.Errorf("%q is a size", value)
		}
	}
}

func TestDirectory(t *testing.T) {
	c, err := Load(write(t, `MISIV_DATABASE_URL=mysql://misiv@127.0.0.1/misiv
MISIV_DIRECTORY_URL=mysql://vantagemail:pw@localhost/vantage_cp
MISIV_DIRECTORY_DOMAINS_TABLE=mail_domain
MISIV_DIRECTORY_DOMAINS_NAME=domain_name
MISIV_DIRECTORY_DOMAINS_WHERE=active = 1
MISIV_DIRECTORY_ACCOUNTS_TABLE=vantage_cp.mail_user
MISIV_DIRECTORY_ACCOUNTS_ADDRESS=email
MISIV_DIRECTORY_ACCOUNTS_QUOTA="quota_mb * 1048576"
MISIV_DIRECTORY_ACCOUNTS_SUSPENDED=NOT active
MISIV_DIRECTORY_ALIASES_TABLE=mail_alias
MISIV_DIRECTORY_ALIASES_ADDRESS=source
MISIV_DIRECTORY_ALIASES_DESTINATION=destination
`))
	if err != nil {
		t.Fatal(err)
	}
	d := c.Directory
	if d.URL == "" || d.Interval != time.Minute || d.Domains != (DirectoryDomains{"mail_domain", "domain_name", "active = 1"}) ||
		d.Accounts.Table != "vantage_cp.mail_user" || d.Accounts.Quota != "quota_mb * 1048576" || d.Accounts.Suspended != "NOT active" || d.Accounts.Password != "" ||
		d.Aliases != (DirectoryAliases{"mail_alias", "source", "destination", ""}) {
		t.Errorf("%+v", d)
	}
}

// Changed names the settings that differ, also one that went back to its default.
func TestChanged(t *testing.T) {
	old, err := Load(write(t, "MISIV_DATABASE_URL=mysql://a@b/c\nMISIV_BLOCKLISTS=zen.spamhaus.org\nMISIV_MAX_MESSAGE_MB=20\n"))
	if err != nil {
		t.Fatal(err)
	}
	same, err := Load(write(t, "MISIV_MAX_MESSAGE_MB=20\nMISIV_BLOCKLISTS=zen.spamhaus.org\nMISIV_DATABASE_URL=mysql://a@b/c\n"))
	if err != nil {
		t.Fatal(err)
	}
	if changed := old.Changed(same); changed != nil {
		t.Errorf("the same settings in another order: %q changed", changed)
	}
	t.Setenv("MISIV_HOSTNAME", "mail.example.com")
	other, err := Load(write(t, "MISIV_DATABASE_URL=mysql://a@b/c\nMISIV_BLOCKLISTS=bl.example.org\n"))
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{"MISIV_BLOCKLISTS", "MISIV_HOSTNAME", "MISIV_MAX_MESSAGE_MB"}; !slices.Equal(old.Changed(other), want) {
		t.Errorf("changed: %q, want %q", old.Changed(other), want)
	}
}
