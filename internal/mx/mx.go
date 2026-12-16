// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

// Package mx finds the mail servers of a domain and connects to them, with the encryption
// the domain asks for: DANE (RFC 7672) or MTA-STS (RFC 8461), and otherwise whatever the
// server can do.
package mx

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"log/slog"
	"math/rand/v2"
	"net"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/gsid-nl/misiv-server/internal/smtpout"
)

const (
	connectTimeout = 30 * time.Second
	// maxTries is how many addresses are tried at most for one connection.
	maxTries = 6
)

// Connector makes connections to mail servers.
type Connector struct {
	// Hostname is the name of this server.
	Hostname string
	DNS      DNS
	Log      *slog.Logger
	// Relay, when it is set, gets all mail.
	Relay *Relay
	// Report hears how the encryption of every connection went. It can be nil.
	Report func(Result)

	sts sts
	// from are the addresses of this server to connect from. Without any the system decides.
	from []netip.Addr
	// For tests.
	dial  func(ctx context.Context, network, address string) (net.Conn, error)
	roots *x509.CertPool
}

// Relay is a server that sends mail on.
type Relay struct {
	Host, Port string
	// TLS: the connection starts with encryption, without STARTTLS.
	TLS bool
	// User is empty when the server does not ask for a login.
	User, Password string
}

// New makes a connector. policies keeps the MTA-STS policies.
func New(hostname string, dns DNS, policies Policies, log *slog.Logger) *Connector {
	return &Connector{
		Hostname: hostname, DNS: dns, Log: log, dial: (&net.Dialer{Timeout: connectTimeout}).DialContext,
		sts: sts{dns: dns, known: policies, fetch: fetchPolicy},
	}
}

// SendFrom has all connections come from one of these addresses of this server. Others look whether
// the name that DNS has for the address is the name of the server. For servers that only have
// addresses of a kind that is not in the list there is no way out.
func (c *Connector) SendFrom(addresses []netip.Addr) error {
	for _, ip := range addresses {
		// Better now than with every message.
		listener, err := net.Listen("tcp", netip.AddrPortFrom(ip, 0).String())
		if err != nil {
			return fmt.Errorf("%s is not an address of this server: %w", ip, err)
		}
		listener.Close()
	}
	c.from = addresses
	c.dial = func(ctx context.Context, network, address string) (conn net.Conn, err error) {
		err = errors.New("this server has no address to send from")
		for _, ip := range c.from {
			kind := network + "6"
			if ip.Is4() {
				kind = network + "4"
			}
			dialer := net.Dialer{Timeout: connectTimeout, LocalAddr: net.TCPAddrFromAddrPort(netip.AddrPortFrom(ip, 0))}
			if conn, err = dialer.DialContext(ctx, kind, address); err == nil {
				break
			}
		}
		return conn, err
	}
	return nil
}

// reaches tells whether this server has an address of the same kind.
func (c *Connector) reaches(ip netip.Addr) bool {
	return len(c.from) == 0 || slices.ContainsFunc(c.from, func(own netip.Addr) bool { return own.Is4() == ip.Is4() })
}

// Connection is a connection that is ready for messages.
type Connection struct {
	*smtpout.Client
	// Host is the name of the server.
	Host string
}

// Error says why there is no connection, in the form of an answer of a server.
type Error struct {
	smtpout.Reply
	// Host is the last server that was tried, if any.
	Host string
}

// Encryption tells whether there is a server, but not the encryption that the domain asks for.
func (e *Error) Encryption() bool { return e.Enhanced == encryption }

// encryption is the code of those errors (RFC 3463: cryptographic failure).
const encryption = "4.7.5"

func permanent(enhanced, format string, args ...any) *Error {
	return &Error{Reply: smtpout.Reply{Code: 550, Enhanced: enhanced, Text: fmt.Sprintf(format, args...)}}
}

func temporary(enhanced, format string, args ...any) *Error {
	return &Error{Reply: smtpout.Reply{Code: 450, Enhanced: enhanced, Text: fmt.Sprintf(format, args...)}}
}

// allowed tells whether an address can be of somebody else's server.
func allowed(ip netip.Addr) bool {
	ip = ip.Unmap()
	return ip.IsValid() && !ip.IsLoopback() && !ip.IsUnspecified() && !ip.IsMulticast() && !ip.IsLinkLocalUnicast() && ip != netip.AddrFrom4([4]byte{255, 255, 255, 255})
}

// Connect connects to the first server of a domain that answers. Every error is an *Error.
func (c *Connector) Connect(ctx context.Context, domain string) (*Connection, error) {
	return c.connect(ctx, domain, false)
}

// ConnectAnyway is Connect, whatever the domain asks of the encryption. It is for a report that the
// encryption fails.
func (c *Connector) ConnectAnyway(ctx context.Context, domain string) (*Connection, error) {
	return c.connect(ctx, domain, true)
}

func (c *Connector) connect(ctx context.Context, domain string, anyway bool) (*Connection, error) {
	if c.Relay != nil {
		return c.relay(ctx)
	}
	hosts, secure, err := c.hosts(ctx, domain)
	if err != nil {
		return nil, err
	}
	report := func(r Result) {
		// What is stopped halfway says nothing about the server.
		if c.Report != nil && !anyway && ctx.Err() == nil {
			c.Report(r)
		}
	}
	var policy policy
	if anyway {
		secure = false
	} else {
		var problem string
		if policy, problem, err = c.sts.policy(ctx, domain); err != nil {
			c.Log.Error("looking up an MTA-STS policy failed", "domain", domain, "error", err)
			return nil, temporary("4.3.0", "Temporary problem on this server")
		}
		if problem != "" {
			report(Result{Domain: domain, Policy: PolicySTS, Failure: problem})
		}
	}
	result := Result{Domain: domain, Policy: NoPolicy}
	if policy.enforce || policy.testing {
		result.Policy, result.Rules, result.Hosts = PolicySTS, policy.lines, policy.hosts
	}
	last := temporary("4.4.1", "No mail server of %s answers", domain)
	tries := 0
	for _, host := range hosts {
		t := attempt{host: host, secure: secure, policy: policy, result: result, report: report}
		if result.Policy == PolicySTS && !policy.allows(host) {
			report(result.failed(host, failedOtherwise, reasonNotInPolicy))
			if policy.enforce {
				last = temporary(encryption, "The server %s is not in the MTA-STS policy of %s", host, domain)
				last.Host = host
				continue
			}
			t.reported = true
		}
		var connection *Connection
		if connection, last = c.host(ctx, &t, &tries, last); connection != nil {
			return connection, nil
		}
		if ctx.Err() != nil || tries >= maxTries {
			break
		}
	}
	return nil, last
}

// hosts gives the servers of a domain in the order to try them.
func (c *Connector) hosts(ctx context.Context, domain string) (hosts []string, secure bool, err error) {
	records, secure, err := c.DNS.MX(ctx, domain)
	if errors.Is(err, ErrNoName) {
		return nil, false, permanent("5.1.2", "The domain %s does not exist", domain)
	}
	if err != nil {
		return nil, false, temporary("4.4.3", "DNS does not answer for %s: %s", domain, err)
	}
	if len(records) == 0 {
		// The domain is the name of its server.
		records = []Record{{Host: domain}}
	}
	if len(records) == 1 && records[0].Host == "" {
		return nil, false, permanent("5.1.10", "The domain %s does not receive mail", domain)
	}
	rand.Shuffle(len(records), func(i, j int) { records[i], records[j] = records[j], records[i] })
	slices.SortStableFunc(records, func(a, b Record) int { return int(a.Preference) - int(b.Preference) })
	for _, r := range records {
		if r.Host == c.Hostname {
			// This server is a spare one for the domain. Servers after it would give the message
			// back to it.
			break
		}
		if r.Host != "" && !slices.Contains(hosts, r.Host) {
			hosts = append(hosts, r.Host)
		}
	}
	if len(hosts) == 0 {
		return nil, false, permanent("5.4.6", "DNS says that this server receives the mail for %s, but it does not", domain)
	}
	return hosts, secure, nil
}

// security is what a connection needs.
type security struct {
	// required: not without encryption.
	required bool
	config   *tls.Config
	// ended hears how the encryption went. It can be nil. After an error the connection is about to
	// be closed.
	ended func(*smtpout.Client, error)
}

// attempt is to connect to one server of a domain.
type attempt struct {
	host string
	// secure: DNSSEC proves that it is a server of the domain.
	secure bool
	policy policy
	// result is what to report of every connection, but not when reported is true: then it is known
	// already that the server is wrong.
	result   Result
	report   func(Result)
	reported bool
}

// ended reports how the encryption of a connection went.
func (c *Connector) ended(t *attempt, client *smtpout.Client, err error) {
	if t.reported {
		return
	}
	if state, ok := client.State(); err == nil && ok && t.result.Policy == PolicySTS && !t.policy.enforce {
		// Nothing checked it yet.
		err = c.verify(state, t.host)
	}
	t.report(t.result.connected(t.host, client, err))
}

// host connects to one of the addresses of a server.
func (c *Connector) host(ctx context.Context, t *attempt, tries *int, last *Error) (*Connection, *Error) {
	host := t.host
	fail := func(e *Error) *Error {
		e.Host = host
		return e
	}
	addresses, secureAddress, err := c.DNS.Addresses(ctx, host)
	if errors.Is(err, ErrNoName) || err == nil && len(addresses) == 0 {
		// Only the domain itself not having one is for certain, and it can have been a mistake.
		return nil, fail(temporary("4.4.4", "The mail server %s has no address", host))
	}
	if err != nil {
		return nil, fail(temporary("4.4.3", "DNS does not answer for %s: %s", host, err))
	}
	s := security{config: &tls.Config{ServerName: host, InsecureSkipVerify: true, MinVersion: tls.VersionTLS10}}
	if t.policy.enforce {
		s = security{required: true, config: &tls.Config{ServerName: host, RootCAs: c.roots, MinVersion: tls.VersionTLS12}}
	}
	if t.secure && secureAddress {
		records, secure, err := c.DNS.TLSA(ctx, "_25._tcp."+host)
		if err != nil && !errors.Is(err, ErrNoName) {
			// Somebody may be hiding it (RFC 7672, 2.2.1).
			t.report(Result{Domain: t.result.Domain, Policy: PolicyDANE, Hosts: []string{host}}.failed(host, failedDNSSEC, ""))
			return nil, fail(temporary(encryption, "DNS does not say whether %s has a certificate: %s", host, err))
		}
		if secure && len(records) > 0 {
			s = security{required: true, config: &tls.Config{ServerName: host, InsecureSkipVerify: true, MinVersion: tls.VersionTLS12}}
			t.result, t.reported = Result{Domain: t.result.Domain, Policy: PolicyDANE, Rules: rules(records), Hosts: []string{host}}, false
			if records = usable(records); len(records) > 0 {
				s.config.VerifyConnection = verifyDANE(records, host)
			} else {
				t.report(t.result.failed(host, failedTLSA, ""))
				t.reported = true
			}
		}
	}
	s.ended = func(client *smtpout.Client, err error) { c.ended(t, client, err) }
	for _, ip := range addresses {
		if !allowed(ip) {
			last = fail(temporary("4.4.4", "The address %s of the mail server %s is not on the internet", ip, host))
			continue
		}
		if !c.reaches(ip) {
			last = fail(temporary("4.4.4", "This server cannot send from an address of the same kind as %s of the mail server %s", ip, host))
			continue
		}
		if *tries++; *tries > maxTries {
			break
		}
		client, err := c.open(ctx, net.JoinHostPort(ip.String(), "25"), s)
		if err == nil {
			return &Connection{client, host}, nil
		}
		if last = asError(err, "%s [%s]", host, ip); ctx.Err() != nil {
			return nil, fail(last)
		}
		fail(last)
	}
	return nil, last
}

// asError makes an answer of a connection that did not work out.
func asError(err error, format string, args ...any) *Error {
	var reply smtpout.Reply
	if errors.As(err, &reply) {
		return &Error{Reply: reply}
	}
	enhanced := "4.4.1"
	var untrusted *tls.CertificateVerificationError
	if errors.As(err, &untrusted) || errors.Is(err, errEncryption) {
		enhanced = encryption
	}
	return temporary(enhanced, "%s: %s", fmt.Sprintf(format, args...), err)
}

var errEncryption = errors.New("there is no encryption that can be trusted")

// open makes a connection, if it must without encryption.
func (c *Connector) open(ctx context.Context, address string, s security) (*smtpout.Client, error) {
	client, err := c.greet(ctx, address)
	if err != nil {
		return nil, err
	}
	ended := func(err error) {
		if s.ended != nil {
			s.ended(client, err)
		}
	}
	if _, ok := client.Extension("STARTTLS"); !ok {
		ended(errNoSTARTTLS)
		if s.required {
			client.Close()
			return nil, fmt.Errorf("%w: %w", errEncryption, errNoSTARTTLS)
		}
		return client, nil
	}
	err = client.StartTLS(ctx, s.config)
	if ended(err); err == nil {
		return client, nil
	}
	client.Close()
	if s.required {
		return nil, fmt.Errorf("%w: %w", errEncryption, err)
	}
	if ctx.Err() != nil {
		return nil, err
	}
	// Anybody can read a message that goes without encryption, and nobody one that does not
	// go. The first is what mail was made for.
	c.Log.Debug("encryption failed, going on without", "address", address, "error", err)
	return c.greet(ctx, address)
}

func (c *Connector) greet(ctx context.Context, address string) (*smtpout.Client, error) {
	conn, err := c.dial(ctx, "tcp", address)
	if err != nil {
		var op *net.OpError
		if errors.As(err, &op) {
			err = op.Err // without the address, which the caller has
		}
		return nil, err
	}
	return smtpout.New(ctx, conn, c.Hostname)
}

// relay connects to the server that gets all mail.
func (c *Connector) relay(ctx context.Context) (*Connection, error) {
	r := c.Relay
	fail := func(err error) (*Connection, error) {
		e := asError(err, "The relay %s", net.JoinHostPort(r.Host, r.Port))
		if e.Host = r.Host; e.Permanent() {
			// It is about this server, and not about the message: the administrator can help.
			c.Log.Error("the relay refuses this server", "relay", r.Host, "reason", e.String())
			e.Reply = smtpout.Reply{Code: 450, Enhanced: "4.7.0", Text: "The relay refuses this server: " + e.Reply.String()}
		}
		return nil, e
	}
	// Not in the clear with a password in it.
	s := security{required: r.User != "", config: &tls.Config{ServerName: r.Host, RootCAs: c.roots, MinVersion: tls.VersionTLS12, InsecureSkipVerify: r.User == ""}}
	address := net.JoinHostPort(r.Host, r.Port)
	var client *smtpout.Client
	var err error
	if r.TLS {
		var conn net.Conn
		if conn, err = c.dial(ctx, "tcp", address); err == nil {
			client, err = smtpout.New(ctx, tls.Client(conn, s.config), c.Hostname)
		}
	} else {
		client, err = c.open(ctx, address, s)
	}
	if err != nil {
		return fail(err)
	}
	if r.User != "" {
		if err := client.Login(r.User, r.Password); err != nil {
			client.Close()
			return fail(err)
		}
	}
	return &Connection{client, r.Host}, nil
}

// ParseRelay reads smtp://user:password@host:port, or the same with smtps, when the
// connection starts with encryption. All but the host can be left out.
func ParseRelay(s string) (*Relay, error) {
	if !strings.Contains(s, "://") {
		s = "smtp://" + s
	}
	u, err := url.Parse(s)
	if err != nil || u.Scheme != "smtp" && u.Scheme != "smtps" || u.Hostname() == "" || u.Path != "" || u.RawQuery != "" {
		return nil, errors.New("expected smtp://user:password@host:port")
	}
	r := &Relay{Host: u.Hostname(), Port: u.Port(), TLS: u.Scheme == "smtps", User: u.User.Username()}
	r.Password, _ = u.User.Password()
	if r.Port == "" {
		r.Port = "25"
		if r.TLS {
			r.Port = "465"
		} else if r.User != "" {
			r.Port = "587"
		}
	}
	return r, nil
}
