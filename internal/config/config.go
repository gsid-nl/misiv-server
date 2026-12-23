// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

// Package config reads the configuration: a file of NAME=value lines, overridden by
// environment variables with the same names.
package config

import (
	"bufio"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"maps"
	"math"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/gsid-nl/misiv-server/internal/address"
	"github.com/gsid-nl/misiv-server/internal/certs"
)

// DefaultFile is read when it exists and no --config is given.
const DefaultFile = "/etc/misiv-server/misiv-server.conf"

// Config is the configuration of one server.
type Config struct {
	// DatabaseURL is the MariaDB or MySQL database: mysql://user:password@host:3306/name, or
	// with ?socket=/run/mysqld/mysqld.sock. Or PostgreSQL: postgres://user:password@host/name.
	DatabaseURL string
	// DatabaseMaxConnections bounds the connection pool.
	DatabaseMaxConnections int
	// DataDir holds the messages (blobs/), messages being received (spool/) and the queue folder
	// (queue/): one file system, so a file there becomes a blob as it is.
	DataDir string
	// WarrenFSURL, WarrenFSBucket and WarrenFSToken are a WarrenFS that keeps the messages instead
	// of blobs/ in DataDir: its address, the app bucket and the token of that app.
	WarrenFSURL, WarrenFSBucket, WarrenFSToken string
	// S3Endpoint, S3Bucket, S3Region, S3AccessKey and S3SecretKey are an S3 store that keeps a
	// copy of the sealed segments, with MailStore segments: its address, such as
	// https://s3.eu-central-1.amazonaws.com, the bucket, the region and the key to it.
	S3Endpoint, S3Bucket, S3Region, S3AccessKey, S3SecretKey string
	// SegmentCache is how many bytes of segments that are in S3 or WarrenFS stay on the disk as
	// well, the newest; -1 keeps all of them (MISIV_SEGMENT_CACHE, all or a size such as 50G).
	SegmentCache int64
	// MailStore is how DataDir keeps the messages: files (a file per message, in blobs/),
	// segments (per account, in store/; docs/mailstore.md) or maildir (files, which the maildirs
	// of Dovecot share).
	MailStore string
	// Maildir is where the maildir of an account is with MailStore maildir, such as
	// /var/vmail/%d/%n: %d is the domain, %n the part before the @, %u the whole address.
	Maildir string
	// MaildirBackup is where the maildir of an account goes once its messages are in segments,
	// after MailStore was maildir, such as /mailbackup/%d/%n: so the files of the maildir no longer
	// keep the bytes of the mail on the disk. Empty: the maildirs stay where they are.
	MaildirBackup string
	// QueueLog: messages that come in are written in the log of the queue folder, many with one
	// sync, instead of a file each (MISIV_QUEUE_LOG, on or off).
	QueueLog bool
	// HTTPListen is the address of the HTTP server, with /healthz.
	HTTPListen string
	// Hostname is the name of this server in the MX records; the server greets with it.
	Hostname string
	// SMTPListen is the address mail from other servers comes in on.
	SMTPListen string
	// SMTPMaxConnections and SMTPMaxConnectionsPerIP bound the connections from other
	// servers at one time.
	SMTPMaxConnections, SMTPMaxConnectionsPerIP int
	// SubmissionListen and SubmissionTLSListen are the addresses mail programs send on, with
	// STARTTLS and encrypted from the start. Empty is not at all.
	SubmissionListen, SubmissionTLSListen string
	// IMAPListen and IMAPTLSListen are the same for reading mail.
	IMAPListen, IMAPTLSListen string
	// IMAPMaxConnections and IMAPMaxConnectionsPerIP bound the connections of IMAP at one time.
	// A mail program keeps some open all day.
	IMAPMaxConnections, IMAPMaxConnectionsPerIP int
	// ManageSieveListen is where mail programs change Sieve scripts, with STARTTLS. Empty is
	// not at all.
	ManageSieveListen string
	// RecipientsPerHour is how many recipients an account can send to in one hour; 0 is no
	// limit.
	RecipientsPerHour int
	// SendmailAccount is the account that programs on this machine send as, and that gets the mail
	// for its users, such as root. Nil: they cannot send.
	SendmailAccount *address.Address
	// LessorMQURL and LessorMQKey are the server with the queue for outgoing mail. Without it
	// nobody can send.
	LessorMQURL, LessorMQKey string
	// Relay is the server all mail for others goes to: smtp://user:password@host:587, or
	// smtps. Empty is to the servers of the recipients.
	Relay string
	// OutgoingAddresses are those of this server that mail for others comes from. Without any the
	// system decides.
	OutgoingAddresses []netip.Addr
	// DeliveriesAtOnce is how many deliveries are in hand at one time, and
	// ConnectionsPerDestination how many connections one other mail server gets.
	DeliveriesAtOnce, ConnectionsPerDestination int
	// JMAPListen is the address for mail clients over HTTP: with TLS, unless it is only for
	// this machine, where a reverse proxy does that.
	JMAPListen string
	// AdminListen is the address for control panels, in the same way.
	AdminListen string
	// TLSCertificate and TLSKey are files in PEM; empty is a server without TLS, unless ACME is
	// set.
	TLSCertificate, TLSKey string
	// TLSDir is a directory with a folder for each certificate of other names, with
	// fullchain.pem and privkey.pem: a client gets the one for the name it asks for. Empty is
	// none.
	TLSDir string
	// DKIMKey is a file with a private key in PEM, and DKIMSelector its selector, to sign the mail of
	// every domain that has no key of its own that signs, as a control panel that publishes one key
	// for all its domains does. A new domain then gets no keys of its own. Empty is none.
	DKIMKey, DKIMSelector string
	// ACME is the directory of an authority that the server gets its certificate from by itself.
	// Empty is none.
	ACME string
	// Blocklists are lists in DNS. Mail from a server on one of them is refused, and from one on
	// JunkBlocklists it is spam. Mail with a domain in it that is on one of DomainBlocklists is too.
	Blocklists, JunkBlocklists, DomainBlocklists []string
	// FilterURL is another spam filter, which speaks the protocol of rspamd. Empty is none.
	FilterURL, FilterPassword string
	// NewDomainDays: mail from a domain that was registered fewer days ago is spam. YoungDomainDays:
	// for such mail the own filter needs less to take it for spam. 0 is not at all.
	NewDomainDays, YoungDomainDays int
	// SpamHistoryDays is how long what smtp-in judged of each message is kept, for the spam history
	// of the admin API. 0 keeps nothing.
	SpamHistoryDays int
	// Attachments is what happens to mail with an attachment that can harm a computer: refuse,
	// junk or accept.
	Attachments string
	// Clamd is the socket or the host:port of ClamAV, which looks at mail for viruses. Empty is
	// none.
	Clamd string
	// MaxMessageBytes is the size of the largest message that is accepted.
	MaxMessageBytes int64
	// TrustedARCSealers are domains whose servers are believed when they forward a message
	// and say that it passed DMARC.
	TrustedARCSealers []string
	// TrustedNetworks send mail on port 25 as this machine does: it is not refused for SPF,
	// DKIM or DMARC and the spam filter does not judge it. Only for addresses here.
	TrustedNetworks []netip.Prefix
	// Roles are the parts of the server this process runs; empty means all of them.
	Roles []string
	// LogLevel is debug, info, warn or error.
	LogLevel slog.Level
	// Directory is another database that the domains, accounts and aliases come from, such as
	// that of a control panel; its URL is empty when there is none (docs/directory.md).
	Directory Directory

	// values are the settings as they were read, by their names, for Changed.
	values map[string]string
}

// Changed gives the names of the settings that o has otherwise than c, sorted. It compares
// them as they were written, so "a,b" and "a, b" are different.
func (c Config) Changed(o Config) []string {
	var names []string
	for name := range defaults {
		if c.values[name] != o.values[name] {
			names = append(names, name)
		}
	}
	slices.Sort(names)
	return names
}

// Directory says where the domains, accounts and aliases are in another database: in which tables,
// and what each column has. A field is an SQL expression for a row of its table, such as email,
// quota_mb * 1048576 or disablesmtp = 'y'; empty is one that the table does not have. Where is a
// condition for the rows, empty for all of them.
type Directory struct {
	// URL is the database: mysql://, postgres:// or sqlite:///path, best with a user that can
	// only read.
	URL string
	// Interval is how often all of it is read again. An address that the server does not have,
	// and a wrong password, make it ask at once.
	Interval time.Duration
	// Domains are those the server receives mail for. Without a table they are those of the
	// accounts and aliases.
	Domains  DirectoryDomains
	Accounts DirectoryAccounts
	// Aliases are addresses that send their mail to others: an account here makes it an alias of
	// that account, otherwise it forwards. A Destination is a list, with commas, spaces or lines
	// between the addresses. An Address of @domain is the catch-all of that domain.
	Aliases DirectoryAliases
}

// DirectoryDomains is the table of the domains.
type DirectoryDomains struct{ Table, Name, Where string }

// DirectoryAccounts is the table of the accounts. Password is a hash as Dovecot has it, such as
// {BLF-CRYPT}$2y$..., or of crypt(3). Quota is in bytes, 0 is no limit. Suspended, NoReceiving,
// NoSending and NoReading are true or false, 1 or 0, y or n. Forward is a list of addresses that
// the mail goes to as well, and Keep tells whether the account keeps a copy then.
type DirectoryAccounts struct {
	Table, Address, Password, Name, Quota, Suspended, NoReceiving, NoSending, NoReading, Forward, Keep, Where string
}

// DirectoryAliases is the table of the aliases.
type DirectoryAliases struct{ Table, Address, Destination, Where string }

// The settings, by the name they have in the file and in the environment.
const (
	databaseURL            = "MISIV_DATABASE_URL"
	databaseMaxConnections = "MISIV_DATABASE_MAX_CONNECTIONS"
	dataDir                = "MISIV_DATA_DIR"
	warrenFSURL            = "MISIV_WARRENFS_URL"
	warrenFSBucket         = "MISIV_WARRENFS_BUCKET"
	warrenFSToken          = "MISIV_WARRENFS_TOKEN"
	s3Endpoint             = "MISIV_S3_ENDPOINT"
	s3Bucket               = "MISIV_S3_BUCKET"
	s3Region               = "MISIV_S3_REGION"
	s3AccessKey            = "MISIV_S3_ACCESS_KEY"
	s3SecretKey            = "MISIV_S3_SECRET_KEY"
	segmentCache           = "MISIV_SEGMENT_CACHE"
	mailStore              = "MISIV_MAIL_STORE"
	maildirPath            = "MISIV_MAILDIR"
	maildirBackup          = "MISIV_MAILDIR_BACKUP"
	queueLog               = "MISIV_QUEUE_LOG"
	httpListen             = "MISIV_HTTP_LISTEN"
	hostname               = "MISIV_HOSTNAME"
	smtpListen             = "MISIV_SMTP_LISTEN"
	smtpMaxConnections     = "MISIV_SMTP_MAX_CONNECTIONS"
	smtpMaxPerIP           = "MISIV_SMTP_MAX_CONNECTIONS_PER_IP"
	submissionListen       = "MISIV_SUBMISSION_LISTEN"
	submissionTLSListen    = "MISIV_SUBMISSION_TLS_LISTEN"
	imapListen             = "MISIV_IMAP_LISTEN"
	imapTLSListen          = "MISIV_IMAP_TLS_LISTEN"
	imapMaxConnections     = "MISIV_IMAP_MAX_CONNECTIONS"
	imapMaxPerIP           = "MISIV_IMAP_MAX_CONNECTIONS_PER_IP"
	manageSieveListen      = "MISIV_MANAGESIEVE_LISTEN"
	recipientsPerHour      = "MISIV_RECIPIENTS_PER_HOUR"
	sendmailAccount        = "MISIV_SENDMAIL_ACCOUNT"
	lessorMQURL            = "MISIV_LESSORMQ_URL"
	lessorMQKey            = "MISIV_LESSORMQ_KEY"
	relay                  = "MISIV_RELAY"
	outgoingAddress        = "MISIV_OUTGOING_ADDRESS"
	deliveriesAtOnce       = "MISIV_DELIVERIES_AT_ONCE"
	perDestination         = "MISIV_CONNECTIONS_PER_DESTINATION"
	jmapListen             = "MISIV_JMAP_LISTEN"
	adminListen            = "MISIV_ADMIN_LISTEN"
	tlsCertificate         = "MISIV_TLS_CERTIFICATE"
	tlsKey                 = "MISIV_TLS_KEY"
	tlsDir                 = "MISIV_TLS_DIR"
	dkimKey                = "MISIV_DKIM_KEY"
	dkimSelector           = "MISIV_DKIM_SELECTOR"
	acme                   = "MISIV_ACME"
	maxMessageMB           = "MISIV_MAX_MESSAGE_MB"
	trustedARCSealers      = "MISIV_TRUSTED_ARC_SEALERS"
	trustedNetworks        = "MISIV_TRUSTED_NETWORKS"
	blocklists             = "MISIV_BLOCKLISTS"
	junkBlocklists         = "MISIV_JUNK_BLOCKLISTS"
	domainBlocklists       = "MISIV_DOMAIN_BLOCKLISTS"
	filterURL              = "MISIV_FILTER_URL"
	filterPassword         = "MISIV_FILTER_PASSWORD"
	newDomainDays          = "MISIV_NEW_DOMAIN_DAYS"
	youngDomainDays        = "MISIV_YOUNG_DOMAIN_DAYS"
	spamHistoryDays        = "MISIV_SPAM_HISTORY_DAYS"
	attachments            = "MISIV_ATTACHMENTS"
	clamdAddr              = "MISIV_CLAMD"
	roles                  = "MISIV_ROLES"
	logLevel               = "MISIV_LOG_LEVEL"
	directoryURL           = "MISIV_DIRECTORY_URL"
	directoryInterval      = "MISIV_DIRECTORY_INTERVAL"
)

// directoryFields are the settings of the tables of the directory, by their names.
func directoryFields(d *Directory) map[string]*string {
	return map[string]*string{
		"MISIV_DIRECTORY_DOMAINS_TABLE":         &d.Domains.Table,
		"MISIV_DIRECTORY_DOMAINS_NAME":          &d.Domains.Name,
		"MISIV_DIRECTORY_DOMAINS_WHERE":         &d.Domains.Where,
		"MISIV_DIRECTORY_ACCOUNTS_TABLE":        &d.Accounts.Table,
		"MISIV_DIRECTORY_ACCOUNTS_ADDRESS":      &d.Accounts.Address,
		"MISIV_DIRECTORY_ACCOUNTS_PASSWORD":     &d.Accounts.Password,
		"MISIV_DIRECTORY_ACCOUNTS_NAME":         &d.Accounts.Name,
		"MISIV_DIRECTORY_ACCOUNTS_QUOTA":        &d.Accounts.Quota,
		"MISIV_DIRECTORY_ACCOUNTS_SUSPENDED":    &d.Accounts.Suspended,
		"MISIV_DIRECTORY_ACCOUNTS_NO_RECEIVING": &d.Accounts.NoReceiving,
		"MISIV_DIRECTORY_ACCOUNTS_NO_SENDING":   &d.Accounts.NoSending,
		"MISIV_DIRECTORY_ACCOUNTS_NO_READING":   &d.Accounts.NoReading,
		"MISIV_DIRECTORY_ACCOUNTS_FORWARD":      &d.Accounts.Forward,
		"MISIV_DIRECTORY_ACCOUNTS_KEEP":         &d.Accounts.Keep,
		"MISIV_DIRECTORY_ACCOUNTS_WHERE":        &d.Accounts.Where,
		"MISIV_DIRECTORY_ALIASES_TABLE":         &d.Aliases.Table,
		"MISIV_DIRECTORY_ALIASES_ADDRESS":       &d.Aliases.Address,
		"MISIV_DIRECTORY_ALIASES_DESTINATION":   &d.Aliases.Destination,
		"MISIV_DIRECTORY_ALIASES_WHERE":         &d.Aliases.Where,
	}
}

func init() {
	for name := range directoryFields(&Directory{}) {
		defaults[name] = ""
	}
}

var defaults = map[string]string{
	databaseURL:            "",
	databaseMaxConnections: "100",
	dataDir:                "/var/lib/misiv-server",
	httpListen:             "127.0.0.1:8092",
	hostname:               "",
	smtpListen:             ":25",
	smtpMaxConnections:     "1000",
	smtpMaxPerIP:           "50",
	submissionListen:       ":587",
	submissionTLSListen:    ":465",
	imapListen:             ":143",
	imapTLSListen:          ":993",
	imapMaxConnections:     "20000",
	imapMaxPerIP:           "500",
	manageSieveListen:      ":4190",
	recipientsPerHour:      "1000",
	sendmailAccount:        "",
	lessorMQURL:            "",
	lessorMQKey:            "",
	warrenFSURL:            "",
	warrenFSBucket:         "misiv",
	warrenFSToken:          "",
	s3Endpoint:             "",
	s3Bucket:               "misiv",
	s3Region:               "us-east-1",
	s3AccessKey:            "",
	s3SecretKey:            "",
	segmentCache:           "all",
	mailStore:              "files",
	maildirPath:            "",
	maildirBackup:          "",
	queueLog:               "on",
	relay:                  "",
	outgoingAddress:        "",
	deliveriesAtOnce:       "500",
	perDestination:         "20",
	jmapListen:             ":443",
	adminListen:            "127.0.0.1:8091",
	tlsCertificate:         "",
	tlsKey:                 "",
	tlsDir:                 "",
	dkimKey:                "",
	dkimSelector:           "",
	acme:                   "",
	maxMessageMB:           "50",
	trustedARCSealers:      "",
	trustedNetworks:        "",
	blocklists:             "",
	domainBlocklists:       "",
	junkBlocklists:         "",
	filterURL:              "",
	filterPassword:         "",
	newDomainDays:          "0",
	youngDomainDays:        "0",
	spamHistoryDays:        "7",
	attachments:            "refuse",
	clamdAddr:              "",
	roles:                  "all",
	logLevel:               "info",
	directoryURL:           "",
	directoryInterval:      "1m",
}

// Load reads the file at path, or DefaultFile when path is empty and that file exists,
// and then the environment.
func Load(path string) (Config, error) {
	values := map[string]string{}
	for name, value := range defaults {
		values[name] = value
	}
	file := path
	if file == "" {
		file = DefaultFile
	}
	if err := readFile(file, values); err != nil && (path != "" || !errors.Is(err, fs.ErrNotExist)) {
		return Config{}, err
	}
	for name := range defaults {
		if value, set := os.LookupEnv(name); set {
			values[name] = value
		}
	}
	return parse(values)
}

// readFile adds the NAME=value lines of a file to values. Blank lines and lines that start
// with # are skipped; a value in matching quotes loses them, and nothing else in it is
// special.
func readFile(path string, values map[string]string) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	seen := map[string]bool{}
	scanner := bufio.NewScanner(f)
	for n := 1; scanner.Scan(); n++ {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		name, value, ok := strings.Cut(line, "=")
		name, value = strings.TrimSpace(name), strings.TrimSpace(value)
		if !ok {
			return fmt.Errorf("%s:%d: expected NAME=value", path, n)
		}
		if _, known := defaults[name]; !known {
			return fmt.Errorf("%s:%d: unknown setting %s", path, n, name)
		}
		if seen[name] {
			return fmt.Errorf("%s:%d: %s is set twice", path, n, name)
		}
		seen[name] = true
		if len(value) >= 2 && (value[0] == '"' || value[0] == '\'') && value[len(value)-1] == value[0] {
			value = value[1 : len(value)-1]
		}
		values[name] = value
	}
	if err := scanner.Err(); err != nil {
		return fmt.Errorf("%s: %w", path, err)
	}
	return nil
}

func parse(values map[string]string) (Config, error) {
	c := Config{
		DatabaseURL: values[databaseURL],
		DataDir:     values[dataDir],
		HTTPListen:  values[httpListen],
		Hostname:    values[hostname],
		SMTPListen:  values[smtpListen],
		JMAPListen:  values[jmapListen],
		AdminListen: values[adminListen],

		SubmissionListen:    values[submissionListen],
		SubmissionTLSListen: values[submissionTLSListen],
		IMAPListen:          values[imapListen],
		IMAPTLSListen:       values[imapTLSListen],
		ManageSieveListen:   values[manageSieveListen],
		LessorMQURL:         values[lessorMQURL],
		LessorMQKey:         values[lessorMQKey],
		WarrenFSURL:         values[warrenFSURL],
		WarrenFSBucket:      values[warrenFSBucket],
		WarrenFSToken:       values[warrenFSToken],
		S3Endpoint:          values[s3Endpoint],
		S3Bucket:            values[s3Bucket],
		S3Region:            values[s3Region],
		S3AccessKey:         values[s3AccessKey],
		S3SecretKey:         values[s3SecretKey],
		MailStore:           values[mailStore],
		Maildir:             values[maildirPath],
		MaildirBackup:       values[maildirBackup],
		QueueLog:            values[queueLog] == "on",
		Relay:               values[relay],
		FilterURL:           values[filterURL],
		FilterPassword:      values[filterPassword],
		Attachments:         values[attachments],
		Clamd:               values[clamdAddr],

		TLSCertificate: values[tlsCertificate],
		TLSKey:         values[tlsKey],
		TLSDir:         values[tlsDir],

		values: values,
	}
	if c.DatabaseURL == "" {
		return c, fmt.Errorf("%s is not set", databaseURL)
	}
	if !filepath.IsAbs(c.DataDir) {
		return c, fmt.Errorf("%s: %q is not an absolute path", dataDir, c.DataDir)
	}
	var err error
	for _, n := range []struct {
		name  string
		least int
		value *int
	}{
		{databaseMaxConnections, 2, &c.DatabaseMaxConnections},
		{smtpMaxConnections, 1, &c.SMTPMaxConnections},
		{smtpMaxPerIP, 1, &c.SMTPMaxConnectionsPerIP},
		{imapMaxConnections, 1, &c.IMAPMaxConnections},
		{imapMaxPerIP, 1, &c.IMAPMaxConnectionsPerIP},
		{recipientsPerHour, 0, &c.RecipientsPerHour},
		{newDomainDays, 0, &c.NewDomainDays},
		{youngDomainDays, 0, &c.YoungDomainDays},
		{spamHistoryDays, 0, &c.SpamHistoryDays},
		{deliveriesAtOnce, 1, &c.DeliveriesAtOnce},
		{perDestination, 1, &c.ConnectionsPerDestination},
	} {
		if *n.value, err = strconv.Atoi(values[n.name]); err != nil || *n.value < n.least {
			return c, fmt.Errorf("%s: %q is not a number of at least %d", n.name, values[n.name], n.least)
		}
	}
	if c.Hostname != "" {
		if c.Hostname, err = address.Domain(c.Hostname); err != nil {
			return c, fmt.Errorf("%s: %w", hostname, err)
		}
	}
	if (c.TLSCertificate == "") != (c.TLSKey == "") {
		return c, fmt.Errorf("%s and %s belong together: set both or none", tlsCertificate, tlsKey)
	}
	c.DKIMKey, c.DKIMSelector = values[dkimKey], values[dkimSelector]
	if (c.DKIMKey == "") != (c.DKIMSelector == "") {
		return c, fmt.Errorf("%s and %s belong together: set both or none", dkimKey, dkimSelector)
	}
	if c.DKIMSelector != "" && !selectorPattern.MatchString(c.DKIMSelector) {
		return c, fmt.Errorf("%s: %q is not a selector", dkimSelector, c.DKIMSelector)
	}
	for s := range strings.SplitSeq(values[trustedNetworks], ",") {
		if s = strings.TrimSpace(s); s == "" {
			continue
		}
		network, err := netip.ParsePrefix(s)
		if ip, aerr := netip.ParseAddr(s); aerr == nil && ip.Zone() == "" {
			network, err = ip.Unmap().Prefix(ip.Unmap().BitLen())
		}
		if err != nil {
			return c, fmt.Errorf("%s: %q is neither an IP address nor a network", trustedNetworks, s)
		}
		c.TrustedNetworks = append(c.TrustedNetworks, network.Masked())
	}
	for s := range strings.SplitSeq(values[outgoingAddress], ",") {
		if s = strings.TrimSpace(s); s == "" {
			continue
		}
		ip, err := netip.ParseAddr(s)
		if err != nil || ip.IsUnspecified() || ip.Zone() != "" {
			return c, fmt.Errorf("%s: %q is not an IP address", outgoingAddress, s)
		}
		c.OutgoingAddresses = append(c.OutgoingAddresses, ip.Unmap())
	}
	if c.ACME, err = directory(values[acme]); err != nil {
		return c, err
	}
	if c.ACME != "" && c.TLSCertificate != "" {
		return c, fmt.Errorf("%s and %s are both set: one of them is enough", acme, tlsCertificate)
	}
	if c.ACME != "" && c.Hostname == "" {
		return c, fmt.Errorf("%s needs %s, the name that the certificate is for", acme, hostname)
	}
	if s := values[sendmailAccount]; s != "" {
		a, err := address.Parse(s)
		if err != nil {
			return c, fmt.Errorf("%s: %w", sendmailAccount, err)
		}
		c.SendmailAccount = &a
	}
	if (c.LessorMQURL == "") != (c.LessorMQKey == "") {
		return c, fmt.Errorf("%s and %s belong together: set both or none", lessorMQURL, lessorMQKey)
	}
	if (c.WarrenFSURL == "") != (c.WarrenFSToken == "") {
		return c, fmt.Errorf("%s and %s belong together: set both or none", warrenFSURL, warrenFSToken)
	}
	cache, cacheOK := parseSize(values[segmentCache])
	c.SegmentCache = cache
	switch {
	case values[queueLog] != "on" && values[queueLog] != "off":
		return c, fmt.Errorf("%s: %q is not on or off", queueLog, values[queueLog])
	case c.Attachments != "refuse" && c.Attachments != "junk" && c.Attachments != "accept":
		return c, fmt.Errorf("%s: %q is not refuse, junk or accept", attachments, c.Attachments)
	case c.MailStore != "files" && c.MailStore != "segments" && c.MailStore != "maildir":
		return c, fmt.Errorf("%s: %q is not files, segments or maildir", mailStore, c.MailStore)
	case c.S3Endpoint != "" && (c.S3AccessKey == "" || c.S3SecretKey == ""):
		return c, fmt.Errorf("%s needs %s and %s", s3Endpoint, s3AccessKey, s3SecretKey)
	case c.S3Endpoint != "" && c.MailStore != "segments":
		return c, fmt.Errorf("%s is for %s=segments: it keeps the sealed segments", s3Endpoint, mailStore)
	case c.S3Endpoint != "" && c.WarrenFSURL != "":
		return c, fmt.Errorf("%s and %s: the segments go to one of them", s3Endpoint, warrenFSURL)
	case !cacheOK:
		return c, fmt.Errorf("%s: %q is not all or a size such as 50G", segmentCache, values[segmentCache])
	case c.SegmentCache >= 0 && (c.MailStore != "segments" || c.S3Endpoint == "" && c.WarrenFSURL == ""):
		return c, fmt.Errorf("%s is for %s=segments with %s or %s", segmentCache, mailStore, s3Endpoint, warrenFSURL)
	case c.MailStore == "maildir" && c.WarrenFSURL != "":
		return c, fmt.Errorf("%s=maildir and %s: a maildir links the files of the messages, which are on the disk then", mailStore, warrenFSURL)
	case c.MailStore == "maildir" && !filepath.IsAbs(c.Maildir):
		return c, fmt.Errorf("%s=maildir needs %s: where the maildir of an account is, such as /var/vmail/%%d/%%n", mailStore, maildirPath)
	case c.MailStore != "maildir" && c.Maildir != "":
		return c, fmt.Errorf("%s is only for %s=maildir", maildirPath, mailStore)
	case c.MaildirBackup != "" && c.MailStore != "segments":
		return c, fmt.Errorf("%s is for %s=segments: where a maildir goes once its mail is in segments", maildirBackup, mailStore)
	case c.MaildirBackup != "" && (!filepath.IsAbs(c.MaildirBackup) || !strings.Contains(c.MaildirBackup, "%n") && !strings.Contains(c.MaildirBackup, "%u")):
		return c, fmt.Errorf("%s: %q is not a path with %%n or %%u in it, such as /mailbackup/%%d/%%n", maildirBackup, c.MaildirBackup)
	}
	mb, err := strconv.ParseInt(values[maxMessageMB], 10, 64)
	if err != nil || mb < 1 || mb > 1024 {
		return c, fmt.Errorf("%s: %q is not a number from 1 to 1024", maxMessageMB, values[maxMessageMB])
	}
	c.MaxMessageBytes = mb << 20
	if err := c.LogLevel.UnmarshalText([]byte(values[logLevel])); err != nil {
		return c, fmt.Errorf("%s: %q is not debug, info, warn or error", logLevel, values[logLevel])
	}
	for name, list := range map[string]*[]string{
		trustedARCSealers: &c.TrustedARCSealers, blocklists: &c.Blocklists, junkBlocklists: &c.JunkBlocklists, domainBlocklists: &c.DomainBlocklists,
	} {
		if *list, err = domains(values[name]); err != nil {
			return c, fmt.Errorf("%s: %w", name, err)
		}
	}
	if c.Directory, err = parseDirectory(values); err != nil {
		return c, err
	}
	if list := strings.TrimSpace(values[roles]); list != "all" {
		for _, role := range strings.Split(list, ",") {
			role = strings.TrimSpace(role)
			if role == "" {
				return c, fmt.Errorf("%s: %q has an empty role", roles, list)
			}
			if !slices.Contains(c.Roles, role) {
				c.Roles = append(c.Roles, role)
			}
		}
	}
	return c, nil
}

// table is the name of a table, maybe with that of its database or schema in front.
// selectorPattern is a DKIM selector: labels of a domain name (RFC 6376, 3.1).
var selectorPattern = regexp.MustCompile(`^[A-Za-z0-9_]([A-Za-z0-9_-]{0,61}[A-Za-z0-9_])?(\.[A-Za-z0-9_]([A-Za-z0-9_-]{0,61}[A-Za-z0-9_])?)*$`)

var table = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_$]*(\.[A-Za-z_][A-Za-z0-9_$]*)?$`)

// parseDirectory reads the settings of the directory, and checks that they belong together.
func parseDirectory(values map[string]string) (Directory, error) {
	d := Directory{URL: values[directoryURL]}
	fields := directoryFields(&d)
	for name, field := range fields {
		*field = strings.TrimSpace(values[name])
	}
	if d.URL == "" {
		for _, name := range slices.Sorted(maps.Keys(fields)) {
			if *fields[name] != "" {
				return d, fmt.Errorf("%s is set, but %s is not: the database it is in", name, directoryURL)
			}
		}
		return d, nil
	}
	u, err := url.Parse(d.URL)
	if err != nil {
		return d, fmt.Errorf("%s: not a valid URL (percent-encode the password)", directoryURL)
	}
	switch u.Scheme {
	case "mysql", "mariadb", "postgres", "postgresql", "sqlite":
	default:
		return d, fmt.Errorf("%s: expected mysql://, postgres:// or sqlite:///path", directoryURL)
	}
	if d.Interval, err = time.ParseDuration(values[directoryInterval]); err != nil || d.Interval < 10*time.Second {
		return d, fmt.Errorf("%s: %q is not a time of at least 10s, such as 1m", directoryInterval, values[directoryInterval])
	}
	for _, t := range []struct {
		prefix, table string
		needs         []string
		has           bool
	}{
		{"MISIV_DIRECTORY_DOMAINS_", d.Domains.Table, []string{"NAME"}, d.Domains != DirectoryDomains{}},
		{"MISIV_DIRECTORY_ACCOUNTS_", d.Accounts.Table, []string{"ADDRESS"}, true},
		{"MISIV_DIRECTORY_ALIASES_", d.Aliases.Table, []string{"ADDRESS", "DESTINATION"}, d.Aliases != DirectoryAliases{}},
	} {
		if !t.has {
			continue
		}
		if t.table == "" {
			return d, fmt.Errorf("%sTABLE is not set", t.prefix)
		}
		if !table.MatchString(t.table) {
			return d, fmt.Errorf("%sTABLE: %q is not the name of a table", t.prefix, t.table)
		}
		for _, field := range t.needs {
			if *fields[t.prefix+field] == "" {
				return d, fmt.Errorf("%s%s is not set: the column of %s", t.prefix, field, t.table)
			}
		}
	}
	return d, nil
}

// directory reads where to get certificates: letsencrypt, or the directory of another authority.
func directory(s string) (string, error) {
	if s == "" {
		return "", nil
	}
	if s == "letsencrypt" {
		return certs.LetsEncrypt, nil
	}
	if u, err := url.Parse(s); err != nil || u.Scheme != "https" || u.Host == "" {
		return "", fmt.Errorf("%s: %q is not letsencrypt or an https address", acme, s)
	}
	return s, nil
}

// domains reads domain names with commas between them.
func domains(s string) ([]string, error) {
	var list []string
	for name := range strings.SplitSeq(s, ",") {
		if name = strings.TrimSpace(name); name == "" {
			continue
		}
		domain, err := address.Domain(name)
		if err != nil {
			return nil, err
		}
		list = append(list, domain)
	}
	return list, nil
}

// parseSize reads all (-1) or a number of bytes with K, M, G or T after it.
func parseSize(value string) (int64, bool) {
	if value == "all" {
		return -1, true
	}
	shift := 0
	if n := len(value); n > 0 {
		switch value[n-1] {
		case 'K', 'k':
			shift = 10
		case 'M', 'm':
			shift = 20
		case 'G', 'g':
			shift = 30
		case 'T', 't':
			shift = 40
		}
		if shift > 0 {
			value = value[:n-1]
		}
	}
	n, err := strconv.ParseInt(value, 10, 64)
	if err != nil || n < 0 || n > math.MaxInt64>>shift {
		return 0, false
	}
	return n << shift, true
}
