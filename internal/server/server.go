// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

// Package server runs the roles of one server in one process.
package server

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"golang.org/x/crypto/acme/autocert"
	"golang.org/x/sync/errgroup"

	"github.com/gsid-nl/misiv-server/internal/admin"
	"github.com/gsid-nl/misiv-server/internal/arc"
	"github.com/gsid-nl/misiv-server/internal/auth"
	"github.com/gsid-nl/misiv-server/internal/blob"
	"github.com/gsid-nl/misiv-server/internal/blocked"
	"github.com/gsid-nl/misiv-server/internal/blocklist"
	"github.com/gsid-nl/misiv-server/internal/certs"
	"github.com/gsid-nl/misiv-server/internal/changes"
	"github.com/gsid-nl/misiv-server/internal/clamd"
	"github.com/gsid-nl/misiv-server/internal/clients"
	"github.com/gsid-nl/misiv-server/internal/config"
	"github.com/gsid-nl/misiv-server/internal/db"
	"github.com/gsid-nl/misiv-server/internal/delivery"
	"github.com/gsid-nl/misiv-server/internal/directory"
	"github.com/gsid-nl/misiv-server/internal/filter"
	"github.com/gsid-nl/misiv-server/internal/imap"
	"github.com/gsid-nl/misiv-server/internal/jmap"
	"github.com/gsid-nl/misiv-server/internal/localmail"
	"github.com/gsid-nl/misiv-server/internal/mailauth"
	"github.com/gsid-nl/misiv-server/internal/maildirsync"
	"github.com/gsid-nl/misiv-server/internal/managesieve"
	"github.com/gsid-nl/misiv-server/internal/mx"
	"github.com/gsid-nl/misiv-server/internal/objstore"
	"github.com/gsid-nl/misiv-server/internal/openpgp"
	"github.com/gsid-nl/misiv-server/internal/outbox"
	"github.com/gsid-nl/misiv-server/internal/queue"
	"github.com/gsid-nl/misiv-server/internal/queuedir"
	"github.com/gsid-nl/misiv-server/internal/queueworker"
	"github.com/gsid-nl/misiv-server/internal/rdap"
	"github.com/gsid-nl/misiv-server/internal/segstore"
	"github.com/gsid-nl/misiv-server/internal/sievefilter"
	"github.com/gsid-nl/misiv-server/internal/smtpin"
	"github.com/gsid-nl/misiv-server/internal/spamhistory"
	"github.com/gsid-nl/misiv-server/internal/stats"
	"github.com/gsid-nl/misiv-server/internal/store"
	"github.com/gsid-nl/misiv-server/internal/submission"
	"github.com/gsid-nl/misiv-server/internal/systemd"
	"github.com/gsid-nl/misiv-server/internal/tlsreport"
	"github.com/gsid-nl/misiv-server/internal/webpush"
	"github.com/gsid-nl/misiv-server/internal/worker"
)

// Server is what the roles share.
type Server struct {
	Store   *store.Store
	Hub     *changes.Hub
	config  config.Config
	version string
	log     *slog.Logger
	spooler *blob.Spooler
	// folder is the queue folder, where every message goes first.
	folder *queuedir.Dir
	// auth is one for all protocols, so a login in one is known in the others.
	auth func() *auth.Authenticator
	// issuer is nil on a server that does not get its certificate by itself.
	issuer *certs.Issuer
	// certificates has those of other names, or is nil.
	certificates *certs.Dir
	// pushKey is what this installation signs push messages with.
	pushKey *webpush.Key
	// queue and outbox are nil on a server that does not send mail.
	queue  *queue.Queue
	outbox *outbox.Outbox
	// direct is nil when the role delivery runs in another process.
	direct *delivery.Direct
	// sieve runs the Sieve scripts of the accounts, for smtp-in and delivery.
	sieve *sievefilter.Filter
	// maildirs is nil unless MISIV_MAIL_STORE is maildir, segments unless it is segments.
	maildirs *maildirsync.Sync
	segments *segstore.Store
	// directory is where the domains, accounts and aliases come from, or nil.
	directory *directory.Directory
	close     func() error
	// receiving has the options of smtp-in for the next connection, or nil without that role.
	receiving atomic.Pointer[smtpin.Options]
	// applied are the settings of the last time they were read; config those it started with.
	// current is applied as well, for whoever reads it while they are read again.
	applied config.Config
	current atomic.Pointer[config.Config]
}

// Reload is how a running server reads its settings again.
type Reload struct {
	// Signal says when: SIGHUP, which systemctl reload sends.
	Signal <-chan os.Signal
	// Load reads the settings.
	Load func() (config.Config, error)
	// Level is that of the log, which is one of them.
	Level *slog.LevelVar
}

// live are the settings that change when they are read again. The others count after a restart.
var live = []string{
	"MISIV_LOG_LEVEL", "MISIV_BLOCKLISTS", "MISIV_JUNK_BLOCKLISTS", "MISIV_DOMAIN_BLOCKLISTS", "MISIV_TRUSTED_NETWORKS",
	"MISIV_TRUSTED_ARC_SEALERS", "MISIV_ATTACHMENTS", "MISIV_CLAMD", "MISIV_RECIPIENTS_PER_HOUR", "MISIV_DKIM_KEY",
	"MISIV_DKIM_SELECTOR", "MISIV_NEW_DOMAIN_DAYS", "MISIV_YOUNG_DOMAIN_DAYS",
}

// A role is a part of the server that can run in a process of its own, on another server.
// start opens what it listens on and returns the function that runs it. That one returns
// nil once the context is done; an error stops the whole process, so that systemd starts it
// again.
type role struct {
	name  string
	start func(s *Server) (run func(ctx context.Context) error, err error)
	// sends: it has nothing to do on a server that does not send mail.
	sends bool
	// listens: others connect to it, so it needs the certificate.
	listens bool
}

var roles = []role{
	{name: "smtp-in", start: startSMTPIn, listens: true},
	{name: "submission", start: startSubmission, sends: true, listens: true},
	{name: "jmap", start: startJMAP, listens: true},
	{name: "imap", start: startIMAP, listens: true},
	{name: "managesieve", start: startManageSieve, listens: true},
	{name: "admin", start: startAdmin, listens: true},
	{name: "queue", start: startQueue},
	{name: "delivery", start: startDelivery, sends: true},
	{name: "worker", start: startWorker},
}

// watchOthers is how often the server looks for changes by the other servers that use the
// database, for clients that wait for news.
const watchOthers = 5 * time.Second

var (
	errHostname = errors.New("MISIV_HOSTNAME is not set: it is the name of this server in the MX records")
	errNoTLS    = errors.New("MISIV_ACME, MISIV_TLS_CERTIFICATE and MISIV_TLS_DIR are not set, and passwords are not read without encryption")
)

// encryption gives the configuration of TLS, or nil when there is no certificate.
func (s *Server) encryption() (*tls.Config, error) {
	var c *tls.Config
	switch {
	case s.issuer != nil:
		c = s.issuer.Config()
	case s.config.TLSCertificate != "":
		var err error
		if c, err = certs.Load(s.config.TLSCertificate, s.config.TLSKey, s.log); err != nil {
			return nil, err
		}
	}
	return s.withOthers(c), nil
}

// withOthers adds the certificates of MISIV_TLS_DIR, for clients that ask for one of their names.
func (s *Server) withOthers(c *tls.Config) *tls.Config {
	if s.certificates == nil {
		return c
	}
	return certs.WithDir(c, s.certificates, s.config.Hostname)
}

// acmeCache keeps in the database what comes from ACME, for all servers that use it.
type acmeCache struct{ store *store.Store }

func (c acmeCache) Get(ctx context.Context, name string) ([]byte, error) {
	content, err := c.store.ACMEFile(ctx, name)
	if errors.Is(err, store.ErrNotFound) {
		err = autocert.ErrCacheMiss
	}
	return content, err
}

func (c acmeCache) Put(ctx context.Context, name string, content []byte) error {
	return c.store.PutACMEFile(ctx, name, content)
}

func (c acmeCache) Delete(ctx context.Context, name string) error {
	return c.store.RemoveACMEFile(ctx, name)
}

func startSMTPIn(s *Server) (func(context.Context) error, error) {
	if s.config.Hostname == "" {
		return nil, errHostname
	}
	options := smtpin.Options{
		Hostname: s.config.Hostname, MaxMessageBytes: s.config.MaxMessageBytes, Spooler: s.spooler, Folder: s.folder,
		Store: s.Store, Log: s.log.With("role", "smtp-in"), Outbox: s.outbox, DNS: net.DefaultResolver, Sieve: s.sieveFilter(),
		MaxConnections: s.config.SMTPMaxConnections, MaxConnectionsPerIP: s.config.SMTPMaxConnectionsPerIP,
		SpamHistory: s.config.SpamHistoryDays > 0, Now: s.receiving.Load,
	}
	if err := receive(&options, s.config); err != nil {
		return nil, err
	}
	var err error
	if options.Filter, err = s.filter(); err != nil {
		return nil, err
	}
	if options.TLS, err = s.encryption(); err != nil {
		return nil, err
	}
	if options.TLS == nil {
		s.log.Warn("MISIV_ACME, MISIV_TLS_CERTIFICATE and MISIV_TLS_DIR are not set: mail comes in without encryption")
	}
	listener, err := listen("MISIV_SMTP_LISTEN", s.config.SMTPListen)
	if err != nil {
		return nil, err
	}
	s.receiving.Store(&options)
	return func(ctx context.Context) error { return smtpin.Serve(ctx, listener, options) }, nil
}

// receive sets the options of smtp-in that change when the settings are read again.
func receive(o *smtpin.Options, c config.Config) error {
	o.Checker = mailauth.New(net.DefaultResolver, c.TrustedARCSealers...)
	o.Trusted = c.TrustedNetworks
	lists := blocklist.Lists{Refuse: c.Blocklists, Junk: c.JunkBlocklists, Domains: c.DomainBlocklists}
	checker := blocklist.New(net.DefaultResolver, lists, o.Log)
	o.Listed, o.DomainsListed = nil, nil
	if len(lists.Refuse)+len(lists.Junk) > 0 {
		o.Listed = checker.Look
	}
	if len(lists.Domains) > 0 {
		o.DomainsListed = checker.LookDomains
	}
	day := 24 * time.Hour
	o.Registered, o.NewDomain, o.YoungDomain = nil, time.Duration(c.NewDomainDays)*day, time.Duration(c.YoungDomainDays)*day
	if c.NewDomainDays > 0 || c.YoungDomainDays > 0 {
		if o.Registries == nil {
			o.Registries = rdap.New(o.Log)
		}
		o.Registered = o.Registries.Registered
	}
	o.Attachments, o.Clamd = c.Attachments, nil
	if c.Clamd != "" {
		var err error
		if o.Clamd, err = clamd.New(c.Clamd); err != nil {
			return fmt.Errorf("MISIV_CLAMD: %w", err)
		}
	}
	return nil
}

// reloads reads the settings again at every signal, until the context is done.
func (s *Server) reloads(ctx context.Context, r Reload) {
	for {
		select {
		case <-ctx.Done():
			return
		case <-r.Signal:
			s.reload(r)
		}
	}
}

// reload reads the settings again, and changes what can change while the server runs. When it
// cannot use them, nothing changes.
func (s *Server) reload(r Reload) {
	c, err := r.Load()
	if err == nil {
		err = s.apply(c, r.Level)
	}
	if err != nil {
		s.log.Error("the settings are not read again, the server goes on with those it had", "error", err)
		return
	}
	changed, later := []string{}, []string(nil)
	for _, name := range s.applied.Changed(c) {
		if slices.Contains(live, name) {
			changed = append(changed, name)
		}
	}
	for _, name := range s.config.Changed(c) {
		if !slices.Contains(live, name) {
			later = append(later, name)
		}
	}
	s.applied = c
	s.current.Store(&c)
	s.log.Info("settings read again", "changed", changed)
	if len(later) > 0 {
		s.log.Warn("settings changed that count after a restart", "settings", later)
	}
}

// apply changes what can change while the server runs. The DKIM key is read again too, as its
// file can have changed.
func (s *Server) apply(c config.Config, level *slog.LevelVar) error {
	var receiving *smtpin.Options
	if p := s.receiving.Load(); p != nil {
		o := *p
		if err := receive(&o, c); err != nil {
			return err
		}
		receiving = &o
	}
	var key *arc.Key
	if c.DKIMKey != "" {
		k, err := platformKey(c.DKIMKey, c.DKIMSelector)
		if err != nil {
			return err
		}
		key = &k
	}
	if level != nil {
		level.Set(c.LogLevel)
	}
	if receiving != nil {
		s.receiving.Store(receiving)
	}
	if key != nil {
		s.Store.SetPlatformKey(*key)
	} else {
		s.Store.RemovePlatformKey()
	}
	if s.outbox != nil {
		s.outbox.SetRecipientsPerHour(c.RecipientsPerHour)
	}
	return nil
}

// scanner judges messages for the admin API as smtp-in does: with the options of smtp-in when it
// runs in this process, which change when the settings are read again, or else with its own.
func (s *Server) scanner(log *slog.Logger) (func(context.Context, smtpin.ScanRequest) (smtpin.ScanResult, error), error) {
	own := smtpin.Options{Hostname: s.config.Hostname, MaxMessageBytes: s.config.MaxMessageBytes, Spooler: s.spooler, Store: s.Store, DNS: net.DefaultResolver, Log: log}
	if err := receive(&own, s.config); err != nil {
		return nil, err
	}
	var err error
	if own.Filter, err = s.filter(); err != nil {
		return nil, err
	}
	return func(ctx context.Context, r smtpin.ScanRequest) (smtpin.ScanResult, error) {
		o := &own
		if p := s.receiving.Load(); p != nil {
			o = p
		}
		return o.Scan(ctx, r)
	}, nil
}

// filter gives the spam filter besides this server, or nil.
func (s *Server) filter() (*filter.Client, error) {
	if s.config.FilterURL == "" {
		return nil, nil
	}
	c, err := filter.New(s.config.FilterURL, s.config.FilterPassword)
	if err != nil {
		err = fmt.Errorf("MISIV_FILTER_URL: %w", err)
	}
	return c, err
}

func startQueue(s *Server) (func(context.Context) error, error) {
	w := queueworker.New(queueworker.Options{Dir: s.folder, Store: s.Store, Outbox: s.outbox, Log: s.log.With("role", "queue")})
	return w.Run, nil
}

func startWorker(s *Server) (func(context.Context) error, error) {
	other, err := s.filter()
	if err != nil {
		return nil, err
	}
	options := webpush.Options{Key: s.pushKey}
	if s.config.Hostname != "" {
		options.Contact = "https://" + s.config.Hostname
	}
	log := s.log.With("role", "worker")
	pusher := jmap.Pusher{Store: s.Store, Client: webpush.New(options), Log: log}
	var reporter *tlsreport.Reporter
	if s.outbox != nil {
		resolver, err := mx.SystemResolver()
		if err != nil {
			return nil, err
		}
		reporter = tlsreport.NewReporter(tlsreport.Options{Hostname: s.config.Hostname, Store: s.Store, DNS: resolver, Outbox: s.outbox, Spooler: s.spooler, Log: log})
	}
	return func(ctx context.Context) error {
		group, ctx := errgroup.WithContext(ctx)
		group.Go(func() error {
			return worker.Run(ctx, worker.Options{Store: s.Store, Filter: other, Outbox: s.outbox, Spooler: s.spooler, Hostname: s.config.Hostname, Maildirs: s.maildirs, Segments: s.upkeep(),
				KeepSpamHistory: time.Duration(s.config.SpamHistoryDays) * 24 * time.Hour, Log: s.log})
		})
		group.Go(func() error { return pusher.Run(ctx) })
		if s.directory != nil {
			group.Go(func() error { s.directory.Run(ctx); return nil })
		}
		if reporter != nil {
			group.Go(func() error { reporter.Run(ctx); return nil })
		}
		return group.Wait()
	}, nil
}

func loopback(listener net.Listener) bool {
	addr, ok := listener.Addr().(*net.TCPAddr)
	return ok && addr.IP.IsLoopback()
}

func startSubmission(s *Server) (func(context.Context) error, error) {
	options := submission.Options{
		Hostname: s.config.Hostname, MaxMessageBytes: s.config.MaxMessageBytes, Auth: s.auth(), Outbox: s.outbox, Spooler: s.spooler,
		Log: s.log.With("role", "submission"), MaxConnections: s.config.SMTPMaxConnections, MaxConnectionsPerIP: s.config.SMTPMaxConnectionsPerIP,
	}
	run, err := s.forPrograms("MISIV_SUBMISSION", s.config.SubmissionListen, s.config.SubmissionTLSListen,
		func(ctx context.Context, listener net.Listener, immediate bool, encryption *tls.Config) error {
			options := options
			options.TLS = encryption
			return submission.Serve(ctx, listener, immediate, options)
		})
	if err != nil || s.config.SendmailAccount == nil {
		return run, err
	}
	listener, err := localmail.Listen(localmail.Socket)
	if err != nil {
		return nil, fmt.Errorf("MISIV_SENDMAIL_ACCOUNT: %w", err)
	}
	return func(ctx context.Context) error {
		group, ctx := errgroup.WithContext(ctx)
		group.Go(func() error { return run(ctx) })
		group.Go(func() error {
			return localmail.Serve(ctx, listener, localmail.Options{
				Account: *s.config.SendmailAccount, Hostname: s.config.Hostname, MaxMessageBytes: s.config.MaxMessageBytes,
				Store: s.Store, Outbox: s.outbox, Spooler: s.spooler, Log: options.Log,
			})
		})
		return group.Wait()
	}, nil
}

func startIMAP(s *Server) (func(context.Context) error, error) {
	options := imap.Options{
		Hostname: s.config.Hostname, MaxMessageBytes: s.config.MaxMessageBytes, Auth: s.auth(), Store: s.Store, Hub: s.Hub, Spooler: s.spooler,
		Log: s.log.With("role", "imap"), MaxConnections: s.config.IMAPMaxConnections, MaxConnectionsPerIP: s.config.IMAPMaxConnectionsPerIP,
	}
	return s.forPrograms("MISIV_IMAP", s.config.IMAPListen, s.config.IMAPTLSListen,
		func(ctx context.Context, listener net.Listener, immediate bool, encryption *tls.Config) error {
			options := options
			options.TLS = encryption
			return imap.Serve(ctx, listener, immediate, options)
		})
}

// sieveFilter gives the one that runs the Sieve scripts. The roles start one after the other.
func (s *Server) sieveFilter() *sievefilter.Filter {
	if s.sieve == nil {
		s.sieve = &sievefilter.Filter{Store: s.Store, Hostname: s.config.Hostname, Log: s.log.With("part", "sieve")}
	}
	return s.sieve
}

func startManageSieve(s *Server) (func(context.Context) error, error) {
	options := managesieve.Options{
		Auth: s.auth(), Store: s.Store, Log: s.log.With("role", "managesieve"),
		MaxConnections: s.config.IMAPMaxConnections, MaxConnectionsPerIP: s.config.IMAPMaxConnectionsPerIP,
	}
	return s.forPrograms("MISIV_MANAGESIEVE", s.config.ManageSieveListen, "",
		func(ctx context.Context, listener net.Listener, _ bool, encryption *tls.Config) error {
			options := options
			options.TLS = encryption
			return managesieve.Serve(ctx, listener, options)
		})
}

// forPrograms listens on the two addresses of a protocol that mail programs log in with:
// starttls, and encrypted from the start. setting is how the names of their settings begin.
func (s *Server) forPrograms(setting, starttls, encrypted string,
	serve func(ctx context.Context, listener net.Listener, immediate bool, encryption *tls.Config) error) (func(context.Context) error, error) {
	encryption, err := s.encryption()
	if err != nil {
		return nil, err
	}
	var runs []func(context.Context) error
	listen := func(address string, immediate bool) error {
		if address == "" {
			return nil
		}
		name := setting + "_LISTEN"
		if immediate {
			name = setting + "_TLS_LISTEN"
		}
		listener, err := listen(name, address)
		if err != nil {
			return err
		}
		if encryption == nil && (immediate || !loopback(listener)) {
			advice := fmt.Sprintf("leave %s_TLS_LISTEN empty and make %s_LISTEN an address of this machine only", setting, setting)
			if encrypted == "" {
				advice = fmt.Sprintf("make %s_LISTEN an address of this machine only, or empty", setting)
			}
			return errors.Join(fmt.Errorf("%w on %s: set one of them, or %s", errNoTLS, address, advice), listener.Close())
		}
		runs = append(runs, func(ctx context.Context) error { return serve(ctx, listener, immediate, encryption) })
		return nil
	}
	if err := errors.Join(listen(starttls, false), listen(encrypted, true)); err != nil {
		return nil, err
	}
	return func(ctx context.Context) error {
		group, ctx := errgroup.WithContext(ctx)
		for _, run := range runs {
			group.Go(func() error { return run(ctx) })
		}
		return group.Wait()
	}, nil
}

func startDelivery(s *Server) (func(context.Context) error, error) {
	log := s.log.With("role", "delivery")
	resolver, err := mx.SystemResolver()
	if err != nil {
		return nil, err
	}
	connector := mx.New(s.config.Hostname, resolver, s.Store, log)
	if s.config.Relay != "" {
		if connector.Relay, err = mx.ParseRelay(s.config.Relay); err != nil {
			return nil, fmt.Errorf("MISIV_RELAY: %w", err)
		}
	}
	if len(s.config.OutgoingAddresses) > 0 {
		if err := connector.SendFrom(s.config.OutgoingAddresses); err != nil {
			return nil, fmt.Errorf("MISIV_OUTGOING_ADDRESS: %w", err)
		}
	}
	collector := tlsreport.NewCollector(s.config.Hostname, resolver, s.Store, log)
	connector.Report = collector.Add
	return func(ctx context.Context) error {
		// It ends after the last connection.
		collect, stop := context.WithCancel(context.WithoutCancel(ctx))
		var collecting sync.WaitGroup
		collecting.Go(func() { collector.Run(collect) })
		defer collecting.Wait()
		defer stop()
		return delivery.Run(ctx, delivery.Options{
			Hostname: s.config.Hostname, Store: s.Store, Queue: s.queue, Connector: connector, OneDestination: connector.Relay != nil, Direct: s.direct,
			Outbox: s.outbox, Spooler: s.spooler, Log: log, AtOnce: s.config.DeliveriesAtOnce, PerDestination: s.config.ConnectionsPerDestination,
			Sieve: s.sieveFilter(),
		})
	}, nil
}

// listen listens on the address of a setting. When another program has the port, the error says
// which setting to change: a web server has 443 often, and other services one of 8080 and up.
func listen(setting, address string) (net.Listener, error) {
	listener, err := net.Listen("tcp", address)
	switch {
	case errors.Is(err, syscall.EADDRINUSE):
		advice := ""
		if _, port, _ := net.SplitHostPort(address); port == "443" {
			advice = ", such as a web server: see \"A web server on port 443\" in docs/install.md"
		}
		return nil, fmt.Errorf("%s=%s: another program has this port already%s. Give %s another address", setting, address, advice, setting)
	case err != nil:
		return nil, fmt.Errorf("%s=%s: %w", setting, address, err)
	}
	return listener, nil
}

// forHTTP listens for HTTP on the address in a setting: with encryption, unless it is an address
// of this machine only.
func (s *Server) forHTTP(setting, address string, log *slog.Logger) (listener net.Listener, encryption *tls.Config, err error) {
	if listener, err = listen(setting, address); err != nil {
		return nil, nil, err
	}
	if loopback(listener) {
		log.Info("only for this machine, so without encryption: put a reverse proxy in front of it for others", "address", listener.Addr().String())
		return listener, nil, nil
	}
	if encryption, err = s.encryption(); err == nil && encryption == nil {
		err = fmt.Errorf("%w: set one of them, or make %s an address of this machine only, for a reverse proxy", errNoTLS, setting)
	}
	if err != nil {
		return nil, nil, errors.Join(err, listener.Close())
	}
	return listener, encryption, nil
}

func startAdmin(s *Server) (func(context.Context) error, error) {
	if s.config.Hostname == "" {
		return nil, errHostname
	}
	log := s.log.With("role", "admin")
	listener, encryption, err := s.forHTTP("MISIV_ADMIN_LISTEN", s.config.AdminListen, log)
	if err != nil {
		return nil, err
	}
	scan, err := s.scanner(log)
	if err != nil {
		return nil, err
	}
	options := admin.Options{Store: s.Store, Hostname: s.config.Hostname, Version: s.version, Sends: s.outbox != nil, Folder: s.folder, Scan: scan, Spooler: s.spooler,
		Spam: s.spamSettings, Log: log}
	if s.directory != nil {
		has := s.directory.Has()
		options.Directory = &has
	}
	if s.queue != nil {
		options.Queue = s.queue
	}
	handler := admin.New(options)
	return func(ctx context.Context) error { return serveHTTP(ctx, listener, encryption, handler, log) }, nil
}

func startJMAP(s *Server) (func(context.Context) error, error) {
	log := s.log.With("role", "jmap")
	listener, encryption, err := s.forHTTP("MISIV_JMAP_LISTEN", s.config.JMAPListen, log)
	if err != nil {
		return nil, err
	}
	if s.issuer != nil {
		if encryption == nil {
			return nil, errors.Join(errors.New("MISIV_ACME needs MISIV_JMAP_LISTEN on port 443 for everybody, because the authority looks there: use MISIV_TLS_CERTIFICATE behind a reverse proxy"), listener.Close())
		}
		encryption = s.withOthers(s.issuer.HTTPSConfig())
		if err := s.certifyKeyDirectories(); err != nil {
			return nil, errors.Join(err, listener.Close())
		}
	}
	handler := jmap.New(jmap.Options{
		Store: s.Store, Hub: s.Hub, Auth: s.auth(), Spooler: s.spooler, Outbox: s.outbox, Folder: s.folder, PushKey: s.pushKey.Public(),
		MaxUploadBytes: s.config.MaxMessageBytes, Log: log,
	})
	return func(ctx context.Context) error { return jmap.Serve(ctx, listener, encryption, handler) }, nil
}

// certifyKeyDirectories gets certificates for the names that others ask for OpenPGP keys.
func (s *Server) certifyKeyDirectories() error {
	resolver, err := mx.SystemResolver()
	if err != nil {
		return err
	}
	s.issuer.Also(func(ctx context.Context) ([]string, error) {
		names, err := s.Store.OpenPGPDomains(ctx)
		for i, domain := range names {
			names[i] = openpgp.Host(domain)
		}
		return names, err
	}, func(ctx context.Context, name string) ([]netip.Addr, error) {
		list, _, err := resolver.Addresses(ctx, name)
		return list, err
	})
	return nil
}

// Open connects to the database, brings its schema up to date and opens the messages.
func Open(ctx context.Context, c config.Config, log *slog.Logger) (*Server, error) {
	var (
		blobs blob.Store
		err   error
	)
	switch {
	case c.WarrenFSURL != "" && c.MailStore != "segments":
		blobs, err = blob.NewWarrenFS(c.WarrenFSURL, c.WarrenFSBucket, c.WarrenFSToken)
	case c.MailStore == "files" || c.MailStore == "maildir":
		blobs, err = blob.NewDisk(filepath.Join(c.DataDir, "blobs"))
	}
	if err != nil {
		return nil, err
	}
	var maildirs *maildirsync.Sync
	if c.MailStore == "maildir" {
		disk := blobs.(*blob.Disk)
		if err := maildirsync.Check(disk, c.Maildir); err != nil {
			return nil, err
		}
		host := c.Hostname
		if host == "" {
			host, _ = os.Hostname()
		}
		maildirs = &maildirsync.Sync{Blobs: disk, Template: c.Maildir, Host: host, Log: log.With("role", "maildir")}
	}
	spooler, err := blob.NewSpooler(filepath.Join(c.DataDir, "spool"))
	if err != nil {
		return nil, err
	}
	folder, err := queuedir.Open(filepath.Join(c.DataDir, "queue"))
	if err != nil {
		return nil, err
	}
	folder.WriteLog(c.QueueLog)
	database, err := db.Open(ctx, c.DatabaseURL, c.DatabaseMaxConnections)
	if err != nil {
		return nil, err
	}
	if err := db.Migrate(ctx, database, log); err != nil {
		database.Close()
		return nil, err
	}
	closeAll := database.Close
	var segments *segstore.Store
	if blobs == nil {
		// Segments know their places in the database.
		name := c.Hostname
		if name == "" {
			name, _ = os.Hostname()
		}
		segments, err = segstore.New(database, filepath.Join(c.DataDir, "store"), name, log)
		if err != nil {
			database.Close()
			return nil, err
		}
		// The sealed segments in object storage as well.
		var remote objstore.Store
		switch {
		case c.S3Endpoint != "":
			remote, err = objstore.NewS3(c.S3Endpoint, c.S3Bucket, c.S3Region, c.S3AccessKey, c.S3SecretKey)
		case c.WarrenFSURL != "":
			remote, err = objstore.NewWarrenFS(c.WarrenFSURL, c.WarrenFSBucket, c.WarrenFSToken)
		}
		if err != nil {
			segments.Close()
			database.Close()
			return nil, err
		}
		if remote != nil {
			segments.SetRemote(remote, c.SegmentCache)
		}
		// The mail of before, as files: read from there until the worker moved it.
		if info, err := os.Stat(filepath.Join(c.DataDir, "blobs")); err == nil && info.IsDir() {
			old, err := blob.NewDisk(filepath.Join(c.DataDir, "blobs"))
			if err != nil {
				segments.Close()
				database.Close()
				return nil, err
			}
			segments.SetOld(old)
		}
		blobs = segments
		closeAll = func() error { return errors.Join(segments.Close(), database.Close()) }
	}
	hub := changes.NewHub()
	messages := store.New(database, blobs, hub)
	if maildirs != nil {
		maildirs.Store = messages
	}
	if segments != nil && c.MaildirBackup != "" {
		segments.SetAfterMove(func(ctx context.Context, account uint64) error {
			return maildirsync.BackupAccount(ctx, messages, c.MaildirBackup, account, log.With("role", "worker"))
		})
	}
	if c.DKIMKey != "" {
		key, err := platformKey(c.DKIMKey, c.DKIMSelector)
		if err != nil {
			closeAll()
			return nil, err
		}
		messages.SetPlatformKey(key)
	}
	var dir *directory.Directory
	if c.Directory.URL != "" {
		if dir, err = directory.Open(ctx, c.Directory, messages, log); err != nil {
			closeAll()
			return nil, err
		}
		messages.SetDirectory(dir.Refresh)
		closeDatabase := closeAll
		closeAll = func() error { return errors.Join(dir.Close(), closeDatabase()) }
	}
	s := &Server{
		Store: messages, Hub: hub, config: c, applied: c, log: log, spooler: spooler, folder: folder, close: closeAll, maildirs: maildirs, segments: segments, directory: dir,
		auth: sync.OnceValue(func() *auth.Authenticator { return auth.New(messages, log) }),
	}
	s.current.Store(&c)
	return s, nil
}

// platformKey reads the key that signs for domains without one of their own (MISIV_DKIM_KEY).
func platformKey(path, selector string) (arc.Key, error) {
	text, err := os.ReadFile(path)
	if err != nil {
		return arc.Key{}, fmt.Errorf("MISIV_DKIM_KEY: %w", err)
	}
	key, err := arc.ReadKey("", selector, string(text))
	if err != nil {
		return arc.Key{}, fmt.Errorf("MISIV_DKIM_KEY %s: %w", path, err)
	}
	return key, nil
}

// Directory is where the domains, accounts and aliases come from, or nil.
func (s *Server) Directory() *directory.Directory { return s.directory }

// Segments is the store of the messages with MISIV_MAIL_STORE=segments, or nil.
func (s *Server) Segments() *segstore.Store { return s.segments }

// upkeep is what the worker keeps up besides the database: the segments, or nothing.
func (s *Server) upkeep() interface {
	Upkeep(context.Context) error
	Move(context.Context) (bool, error)
} {
	if s.segments == nil {
		return nil
	}
	return s.segments
}

// Close closes the database.
func (s *Server) Close() error { return s.close() }

// Run runs the roles of the configuration until the context is done, and reads the settings
// again at a signal of reload.
func Run(ctx context.Context, c config.Config, version string, log *slog.Logger, reload Reload) error {
	selected, err := selectRoles(c.Roles)
	if err != nil {
		return err
	}
	s, err := Open(ctx, c, log)
	if err != nil {
		return err
	}
	defer s.Close()
	s.version = version
	// Before anybody reads or sends one of those messages.
	if lost, err := s.Store.CheckUnsynced(ctx); err != nil {
		return fmt.Errorf("checking the messages that came in before the server stopped: %w", err)
	} else if lost > 0 {
		log.Warn("the bytes of messages were lost when the server stopped, and the messages are removed: they were not confirmed, so the senders send them again", "count", lost)
	}
	key, err := s.Store.PushKey(ctx)
	if err != nil {
		return err
	}
	if s.pushKey, err = webpush.ParseKey(key); err != nil {
		return err
	}
	if c.ACME != "" && slices.ContainsFunc(selected, func(r role) bool { return r.listens }) {
		s.issuer = certs.NewIssuer(c.Hostname, c.ACME, acmeCache{s.Store}, log)
	}
	if c.TLSDir != "" && slices.ContainsFunc(selected, func(r role) bool { return r.listens }) {
		if s.certificates, err = certs.LoadDir(c.TLSDir, log); err != nil {
			return fmt.Errorf("MISIV_TLS_DIR: %w", err)
		}
		// A mail server that asks for no name, or another, gets the one of this server.
		if s.issuer == nil && c.TLSCertificate == "" && !s.certificates.Covers(c.Hostname) {
			return fmt.Errorf("MISIV_TLS_DIR has no certificate for %s (MISIV_HOSTNAME), which clients get that ask for no name or another: add one, or set MISIV_TLS_CERTIFICATE or MISIV_ACME", c.Hostname)
		}
		log.Info("certificates for other names", "dir", c.TLSDir, "names", len(s.certificates.Names()))
	}
	if c.LessorMQURL != "" {
		if c.Hostname == "" {
			return errHostname
		}
		s.queue = queue.New(c.LessorMQURL, c.LessorMQKey, log)
		options := outbox.Options{
			Hostname: c.Hostname, Store: s.Store, Queue: s.queue, Spooler: s.spooler, Folder: s.folder, Log: log, RecipientsPerHour: c.RecipientsPerHour,
		}
		if slices.ContainsFunc(selected, func(r role) bool { return r.name == "delivery" }) {
			s.direct = delivery.NewDirect()
			options.Direct = s.direct
		}
		s.outbox = outbox.New(options)
		defer s.outbox.Close()
	} else if slices.ContainsFunc(selected, func(r role) bool { return r.sends }) {
		log.Warn("MISIV_LESSORMQ_URL is not set: this server only receives mail, and nobody can send")
		selected = slices.DeleteFunc(slices.Clone(selected), func(r role) bool { return r.sends })
	}

	listener, err := listen("MISIV_HTTP_LISTEN", c.HTTPListen)
	if err != nil {
		return err
	}
	names := make([]string, len(selected))
	runs := make([]func(context.Context) error, len(selected))
	for i, r := range selected {
		names[i] = r.name
		if runs[i], err = r.start(s); err != nil {
			return fmt.Errorf("role %s: %w", r.name, err)
		}
	}
	group, ctx := errgroup.WithContext(ctx)
	group.Go(func() error { return serveHTTP(ctx, listener, nil, s.handler(), log) })
	// Mail that misiv-queue took in is news at once for those who wait for it here.
	var nudge chan struct{}
	if slices.ContainsFunc(selected, func(r role) bool { return r.listens }) && !slices.ContainsFunc(selected, func(r role) bool { return r.name == "queue" }) {
		nudge = make(chan struct{}, 1)
		group.Go(func() error { return s.folder.Removed(ctx, nudge) })
	}
	group.Go(func() error { return s.Store.WatchOthers(ctx, watchOthers, nudge) })
	group.Go(func() error { stats.Run(ctx, s.Store, log); return nil })
	group.Go(func() error { clients.Run(ctx, s.Store, log); return nil })
	group.Go(func() error { blocked.Run(ctx, s.Store, log); return nil })
	group.Go(func() error { spamhistory.Run(ctx, s.Store, log); return nil })
	group.Go(func() error { s.Store.ForgetSynced(ctx); return nil })
	if s.issuer != nil {
		group.Go(func() error { return s.issuer.Run(ctx) })
	}
	if reload.Signal != nil {
		group.Go(func() error { s.reloads(ctx, reload); return nil })
	}
	for i, run := range runs {
		group.Go(func() error {
			if err := run(ctx); err != nil {
				return fmt.Errorf("role %s: %w", names[i], err)
			}
			return nil
		})
	}
	log.Info("started", "version", version, "roles", strings.Join(names, ","), "http", listener.Addr().String())
	if err := systemd.Ready(); err != nil {
		log.Error("telling systemd that the server started failed", "error", err)
	}
	err = group.Wait()
	// What the last minute brought.
	written, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
	stats.Write(written, s.Store, log)
	clients.Write(written, s.Store, log)
	blocked.Write(written, s.Store, log)
	spamhistory.Write(written, s.Store, log)
	cancel()
	log.Info("stopped")
	return err
}

func selectRoles(names []string) ([]role, error) {
	if len(names) == 0 {
		return roles, nil
	}
	var selected []role
	for _, name := range names {
		i := slices.IndexFunc(roles, func(r role) bool { return r.name == name })
		if i < 0 {
			known := make([]string, len(roles))
			for j, r := range roles {
				known[j] = r.name
			}
			return nil, fmt.Errorf("unknown role %q; the roles are %s", name, strings.Join(known, ", "))
		}
		selected = append(selected, roles[i])
	}
	return selected, nil
}

// serveHTTP answers short requests until the context is done, with encryption when there is a
// configuration for it.
func serveHTTP(ctx context.Context, listener net.Listener, encryption *tls.Config, handler http.Handler, log *slog.Logger) error {
	srv := &http.Server{
		Handler: handler, TLSConfig: encryption.Clone(), ReadTimeout: time.Minute, ReadHeaderTimeout: 10 * time.Second, IdleTimeout: 2 * time.Minute,
		// Mostly scanners that do not speak TLS.
		ErrorLog: slog.NewLogLogger(log.Handler(), slog.LevelDebug),
	}
	stopped := make(chan error, 1)
	go func() {
		<-ctx.Done()
		deadline, cancel := context.WithTimeout(context.WithoutCancel(ctx), 20*time.Second)
		defer cancel()
		stopped <- srv.Shutdown(deadline)
	}()
	var err error
	if encryption == nil {
		err = srv.Serve(listener)
	} else {
		err = srv.ServeTLS(listener, "", "")
	}
	if !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return <-stopped
}

func (s *Server) handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) {
		ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
		defer cancel()
		if err := s.Store.Check(ctx); err != nil {
			s.log.Error("not healthy", "error", err)
			http.Error(w, "the database or the disk is not available", http.StatusServiceUnavailable)
			return
		}
		fmt.Fprintln(w, "ok")
	})
	return mux
}

// spamSettings are the settings for spam as the server goes by them now, for the admin API. The
// other filter is given without its password.
func (s *Server) spamSettings() admin.SpamSettings {
	c := s.current.Load()
	filter := ""
	if u, err := url.Parse(c.FilterURL); err == nil && c.FilterURL != "" {
		u.User = nil
		filter = u.Redacted()
	}
	networks := make([]string, len(c.TrustedNetworks))
	for i, n := range c.TrustedNetworks {
		networks[i] = n.String()
	}
	return admin.SpamSettings{
		Blocklists: c.Blocklists, JunkBlocklists: c.JunkBlocklists, DomainBlocklists: c.DomainBlocklists,
		Filter: filter, Clamd: c.Clamd, Attachments: c.Attachments,
		NewDomainDays: c.NewDomainDays, YoungDomainDays: c.YoungDomainDays, HistoryDays: c.SpamHistoryDays,
		RecipientsPerHour: c.RecipientsPerHour, MaxMessageBytes: c.MaxMessageBytes,
		TrustedARCSealers: c.TrustedARCSealers, TrustedNetworks: networks,
	}
}
