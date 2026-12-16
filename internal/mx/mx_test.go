// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

package mx

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"fmt"
	"log/slog"
	"math/big"
	"net"
	"net/netip"
	"os"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/gsid-nl/misiv-server/internal/smtpout"
	"github.com/gsid-nl/misiv-server/internal/smtpserver"
	"github.com/gsid-nl/misiv-server/internal/store"
)

// answer is what the DNS of a test has at a name.
type answer struct {
	mx       []Record
	ips      []string
	tlsa     []TLSA
	txt      []string
	insecure bool
	err      error
}

type fakeDNS map[string]answer

func (d fakeDNS) get(name string) (answer, bool, error) {
	a, ok := d[name]
	if !ok {
		return a, false, ErrNoName
	}
	return a, !a.insecure, a.err
}

func (d fakeDNS) MX(_ context.Context, name string) ([]Record, bool, error) {
	a, secure, err := d.get(name)
	return append([]Record(nil), a.mx...), secure, err
}

func (d fakeDNS) Addresses(_ context.Context, name string) ([]netip.Addr, bool, error) {
	a, secure, err := d.get(name)
	var list []netip.Addr
	for _, ip := range a.ips {
		list = append(list, netip.MustParseAddr(ip))
	}
	return list, secure, err
}

func (d fakeDNS) TLSA(_ context.Context, name string) ([]TLSA, bool, error) {
	a, secure, err := d.get(name)
	return a.tlsa, secure, err
}

func (d fakeDNS) TXT(_ context.Context, name string) ([]string, error) {
	a, _, err := d.get(name)
	return a.txt, err
}

type authority struct {
	certificate *x509.Certificate
	key         *ecdsa.PrivateKey
}

func certificate(t *testing.T, name string, by *authority, age time.Duration) (*authority, tls.Certificate) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: name}, DNSNames: []string{name},
		NotBefore: time.Now().Add(-48 * time.Hour), NotAfter: time.Now().Add(24*time.Hour - age),
		IsCA: by == nil || strings.HasPrefix(name, "ca"), BasicConstraintsValid: true, KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
	}
	parent, signer := template, key
	if by != nil {
		parent, signer = by.certificate, by.key
	}
	der, err := x509.CreateCertificate(rand.Reader, template, parent, &key.PublicKey, signer)
	if err != nil {
		t.Fatal(err)
	}
	parsed, _ := x509.ParseCertificate(der)
	chain := tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
	if by != nil {
		chain.Certificate = append(chain.Certificate, by.certificate.Raw)
	}
	return &authority{parsed, key}, chain
}

type session struct{ smtpserver.Session }

func (session) Login(user, password string) error {
	if user != "u" || password != "p" {
		return smtpserver.Reply(535, 5, 7, 8, "Wrong password")
	}
	return nil
}

func (session) Reset() {}

func (session) Mail(string, smtpserver.MailOptions) error { return nil }

// mailServer starts a server; certificate can be nil.
func mailServer(t *testing.T, certificate *tls.Certificate) string {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	o := smtpserver.Options{Hostname: "test", Log: slog.New(slog.DiscardHandler), MaxConnections: 100, MaxConnectionsPerIP: 100}
	if certificate != nil {
		o.TLS = &tls.Config{Certificates: []tls.Certificate{*certificate}}
	}
	ctx, stop := context.WithCancel(context.Background())
	t.Cleanup(stop)
	go smtpserver.Serve(ctx, listener, o, func(*smtpserver.Conn) smtpserver.Session { return session{} })
	return listener.Addr().String()
}

// dial sends each address to one of the servers; all others do not answer.
func dial(servers map[string]string) func(context.Context, string, string) (net.Conn, error) {
	return func(ctx context.Context, network, address string) (net.Conn, error) {
		to, ok := servers[address]
		if !ok {
			return nil, &net.OpError{Op: "dial", Err: errors.New("connection refused")}
		}
		return new(net.Dialer).DialContext(ctx, network, to)
	}
}

type memory map[string][2]string

func (m memory) MTASTSPolicy(_ context.Context, domain string) (string, string, error) {
	if p, ok := m[domain]; ok {
		return p[0], p[1], nil
	}
	return "", "", store.ErrNotFound
}

func (m memory) SaveMTASTSPolicy(_ context.Context, domain, id, policy string, _ time.Time) error {
	m[domain] = [2]string{id, policy}
	return nil
}

func hash(b []byte) []byte {
	sum := sha256.Sum256(b)
	return sum[:]
}

func TestConnect(t *testing.T) {
	ca, _ := certificate(t, "ca", nil, 0)
	_, good := certificate(t, "mx1.example.org", ca, 0)
	expired, old := certificate(t, "mx1.example.org", nil, 25*time.Hour)
	_, other := certificate(t, "other.example", ca, 0)
	servers := map[string]string{
		"192.0.2.1:25": mailServer(t, &good), "192.0.2.2:25": mailServer(t, &old), "192.0.2.3:25": mailServer(t, nil), "192.0.2.4:25": mailServer(t, &other),
		"127.0.0.1:25": mailServer(t, nil),
	}
	const enforced = "version: STSv1\nmode: enforce\nmx: *.example.org\nmax_age: 600\n"
	one := func(ip string) fakeDNS {
		return fakeDNS{"example.org": {mx: []Record{{"mx1.example.org", 10}}}, "mx1.example.org": {ips: []string{ip}}}
	}
	with := func(d fakeDNS, name string, a answer) fakeDNS { d[name] = a; return d }
	sts := answer{txt: []string{"v=STSv1; id=1;"}}
	ee := []TLSA{{3, 1, 1, hash(expired.certificate.RawSubjectPublicKeyInfo)}}
	ta := []TLSA{{3, 1, 1, hash([]byte("another"))}, {2, 0, 1, hash(ca.certificate.Raw)}}
	broken := errors.New("broken")

	for name, test := range map[string]struct {
		dns    fakeDNS
		policy string
		// want is the host, with + when there is encryption, or the code of the error.
		want string
		// reports are the kind of policy and the failure of every connection.
		reports string
	}{
		"a server":                        {one("192.0.2.1"), "", "mx1.example.org+", "no-policy-found"},
		"an old certificate":              {one("192.0.2.2"), "", "mx1.example.org+", "no-policy-found"},
		"no encryption":                   {one("192.0.2.3"), "", "mx1.example.org", "no-policy-found starttls-not-supported"},
		"the domain itself":               {fakeDNS{"example.org": {ips: []string{"192.0.2.3"}}}, "", "example.org", "no-policy-found starttls-not-supported"},
		"the first does not answer":       {fakeDNS{"example.org": {mx: []Record{{"b", 20}, {"a", 10}}}, "a": {ips: []string{"192.0.2.9", "2001:db8::1"}}, "b": {ips: []string{"192.0.2.3"}}}, "", "b", "no-policy-found starttls-not-supported"},
		"the first has no address":        {fakeDNS{"example.org": {mx: []Record{{"b", 20}, {"a", 10}}}, "b": {ips: []string{"192.0.2.3"}}}, "", "b", "no-policy-found starttls-not-supported"},
		"nobody answers":                  {one("192.0.2.9"), "", "450 4.4.1", ""},
		"no such domain":                  {fakeDNS{}, "", "550 5.1.2", ""},
		"no mail":                         {fakeDNS{"example.org": {mx: []Record{{"", 0}}}}, "", "550 5.1.10", ""},
		"DNS is broken":                   {fakeDNS{"example.org": {err: broken}}, "", "450 4.4.3", ""},
		"this server":                     {fakeDNS{"example.org": {mx: []Record{{"mx.example.com", 10}, {"b", 20}}}, "b": {ips: []string{"192.0.2.3"}}}, "", "550 5.4.6", ""},
		"this server is a spare one":      {fakeDNS{"example.org": {mx: []Record{{"mx.example.com", 20}, {"b", 10}}}, "b": {ips: []string{"192.0.2.3"}}}, "", "b", "no-policy-found starttls-not-supported"},
		"an address of this machine":      {one("127.0.0.1"), "", "450 4.4.4", ""},
		"MTA-STS":                         {with(one("192.0.2.1"), "_mta-sts.example.org", sts), enforced, "mx1.example.org+", "sts"},
		"MTA-STS, not trusted":            {with(one("192.0.2.2"), "_mta-sts.example.org", sts), enforced, "450 4.7.5", "sts certificate-expired"},
		"MTA-STS, another name":           {with(one("192.0.2.4"), "_mta-sts.example.org", sts), enforced, "450 4.7.5", "sts certificate-host-mismatch"},
		"MTA-STS, no encryption":          {with(one("192.0.2.3"), "_mta-sts.example.org", sts), enforced, "450 4.7.5", "sts starttls-not-supported"},
		"MTA-STS, another server":         {with(one("192.0.2.1"), "_mta-sts.example.org", sts), strings.Replace(enforced, "*.example.org", "*.org", 1), "450 4.7.5", "sts validation-failure"},
		"MTA-STS, only a test":            {with(one("192.0.2.3"), "_mta-sts.example.org", sts), strings.Replace(enforced, "enforce", "testing", 1), "mx1.example.org", "sts starttls-not-supported"},
		"MTA-STS, no policy":              {with(one("192.0.2.3"), "_mta-sts.example.org", sts), "", "mx1.example.org", "sts sts-policy-fetch-error, no-policy-found starttls-not-supported"},
		"MTA-STS, a test, not trusted":    {with(one("192.0.2.2"), "_mta-sts.example.org", sts), strings.Replace(enforced, "enforce", "testing", 1), "mx1.example.org+", "sts certificate-expired"},
		"MTA-STS, a test, all right":      {with(one("192.0.2.1"), "_mta-sts.example.org", sts), strings.Replace(enforced, "enforce", "testing", 1), "mx1.example.org+", "sts"},
		"MTA-STS, a test, another server": {with(one("192.0.2.3"), "_mta-sts.example.org", sts), "version: STSv1\nmode: testing\nmx: *.org\nmax_age: 600\n", "mx1.example.org", "sts validation-failure"},
		"MTA-STS, mode none":              {with(one("192.0.2.3"), "_mta-sts.example.org", sts), strings.Replace(enforced, "enforce", "none", 1), "mx1.example.org", "no-policy-found starttls-not-supported"},
		"MTA-STS, a wrong policy":         {with(one("192.0.2.1"), "_mta-sts.example.org", sts), "nonsense", "mx1.example.org+", "sts sts-policy-invalid, no-policy-found"},
		"DANE, this one":                  {with(one("192.0.2.2"), "_25._tcp.mx1.example.org", answer{tlsa: ee}), "", "mx1.example.org+", "tlsa"},
		"DANE, another one":               {with(one("192.0.2.1"), "_25._tcp.mx1.example.org", answer{tlsa: ee}), "", "450 4.7.5", "tlsa validation-failure"},
		"DANE, the authority":             {with(one("192.0.2.1"), "_25._tcp.mx1.example.org", answer{tlsa: ta}), "", "mx1.example.org+", "tlsa"},
		"DANE, its other name":            {with(one("192.0.2.4"), "_25._tcp.mx1.example.org", answer{tlsa: ta}), "", "450 4.7.5", "tlsa validation-failure"},
		"DANE, no encryption":             {with(one("192.0.2.3"), "_25._tcp.mx1.example.org", answer{tlsa: ee}), "", "450 4.7.5", "tlsa starttls-not-supported"},
		"DANE, unknown kinds":             {with(one("192.0.2.2"), "_25._tcp.mx1.example.org", answer{tlsa: []TLSA{{0, 0, 0, nil}}}), "", "mx1.example.org+", "tlsa tlsa-invalid"},
		"DANE, those, no encryption":      {with(one("192.0.2.3"), "_25._tcp.mx1.example.org", answer{tlsa: []TLSA{{0, 0, 0, nil}}}), "", "450 4.7.5", "tlsa tlsa-invalid"},
		"DANE without DNSSEC":             {with(one("192.0.2.1"), "_25._tcp.mx1.example.org", answer{tlsa: ee, insecure: true}), "", "mx1.example.org+", "no-policy-found"},
		"DANE, DNS is broken":             {with(one("192.0.2.1"), "_25._tcp.mx1.example.org", answer{err: broken}), "", "450 4.7.5", "tlsa dnssec-invalid"},
		"DANE goes before MTA-STS":        {with(with(one("192.0.2.2"), "_25._tcp.mx1.example.org", answer{tlsa: ee}), "_mta-sts.example.org", sts), enforced, "mx1.example.org+", "tlsa"},
		"the domain is without proof":     {with(with(one("192.0.2.1"), "_25._tcp.mx1.example.org", answer{tlsa: ee}), "example.org", answer{mx: []Record{{"mx1.example.org", 1}}, insecure: true}), "", "mx1.example.org+", "no-policy-found"},
	} {
		t.Run(name, func(t *testing.T) {
			c := New("mx.example.com", test.dns, memory{}, slog.New(slog.DiscardHandler))
			c.dial, c.roots = dial(servers), x509.NewCertPool()
			c.roots.AddCert(ca.certificate)
			c.sts.fetch = func(context.Context, string) (string, error) {
				if test.policy == "" {
					return "", broken
				}
				return test.policy, nil
			}
			var reports []string
			c.Report = func(r Result) {
				reports = append(reports, strings.TrimSpace(r.Policy+" "+r.Failure))
				if r.Domain != "example.org" || (r.Failure == "") != (r.Server == "" && r.To == "") && !strings.HasPrefix(r.Failure, "sts-") {
					t.Errorf("the report is %+v", r)
				}
			}
			got := ""
			connection, err := c.Connect(t.Context(), "example.org")
			if err == nil {
				defer connection.Close()
				got = connection.Host
				if _, again := connection.Extension("STARTTLS"); connection.Encrypted() {
					got += "+"
					if again {
						t.Error("the greeting after STARTTLS was not read")
					}
				}
			} else {
				e := err.(*Error)
				got = e.Reply.String()[:len("450 ")+len(e.Enhanced)]
			}
			if got != test.want {
				t.Errorf("got %s, expected %s (%v)", got, test.want, err)
			}
			if got := strings.Join(reports, ", "); got != test.reports {
				t.Errorf("reported %q, expected %q", got, test.reports)
			}
			// A report about the encryption comes through without it, and is not in the next one.
			if reports = nil; strings.Contains(test.want, "4.7.5") {
				connection, err := c.ConnectAnyway(t.Context(), "example.org")
				if err != nil {
					t.Fatal("anyway: ", err)
				}
				connection.Close()
			}
			if len(reports) > 0 {
				t.Errorf("anyway it reported %q", reports)
			}
		})
	}
}

// stopping is a connection that stops the work when the encryption begins.
type stopping struct {
	net.Conn
	stop func()
}

func (s stopping) Write(b []byte) (int, error) {
	if strings.HasPrefix(string(b), "STARTTLS") {
		s.stop()
	}
	return s.Conn.Write(b)
}

func TestFailure(t *testing.T) {
	late := &net.OpError{Op: "read", Err: os.ErrDeadlineExceeded}
	for _, test := range []struct {
		err          error
		kind, reason string
	}{
		{fmt.Errorf("%w: %w", errEncryption, late), failedOtherwise, "the server does not answer in time"},
		{&net.OpError{Op: "read", Err: errors.New("reset")}, failedOtherwise, "read: reset"},
		{smtpout.Reply{Code: 454, Text: "no"}, failedOtherwise, "the answer to STARTTLS is 454"},
		{smtpout.ErrEarly, failedOtherwise, reasonPlainAnswers},
		{x509.UnknownAuthorityError{}, failedNotTrusted, ""},
		{errors.New("a\r\n\u00e9" + strings.Repeat("b", 300)), failedOtherwise, "a" + strings.Repeat("b", 199)},
	} {
		if kind, reason := failure(test.err); kind != test.kind || reason != test.reason {
			t.Errorf("%v: got %s, %q", test.err, kind, reason)
		}
	}
}

// A server sends the certificates between its own and the authority.
func TestVerify(t *testing.T) {
	ca, _ := certificate(t, "ca", nil, 0)
	between, _ := certificate(t, "ca-between", ca, 0)
	own, _ := certificate(t, "mx1.example.org", between, 0)
	c := &Connector{roots: x509.NewCertPool()}
	c.roots.AddCert(ca.certificate)
	if err := c.verify(tls.ConnectionState{PeerCertificates: []*x509.Certificate{own.certificate, between.certificate}}, "mx1.example.org"); err != nil {
		t.Error(err)
	}
	for _, wrong := range [][]*x509.Certificate{nil, {own.certificate}} {
		if err := c.verify(tls.ConnectionState{PeerCertificates: wrong}, "mx1.example.org"); err == nil {
			t.Errorf("%d certificates are enough", len(wrong))
		}
	}
}

// What a report says of a policy and a failure.
func TestReport(t *testing.T) {
	ca, _ := certificate(t, "ca", nil, 0)
	_, good := certificate(t, "mx1.example.org", ca, 0)
	servers := map[string]string{"192.0.2.1:25": mailServer(t, &good)}
	tlsa := TLSA{3, 1, 1, []byte{0xab, 1}}
	dns := fakeDNS{
		"example.org": {mx: []Record{{"mx1.example.org", 10}}}, "mx1.example.org": {ips: []string{"192.0.2.1"}},
		"_25._tcp.mx1.example.org": {tlsa: []TLSA{tlsa}}, "_mta-sts.example.org": {txt: []string{"v=STSv1; id=1"}},
	}
	c := New("mx.example.com", dns, memory{}, slog.New(slog.DiscardHandler))
	c.dial, c.roots = dial(servers), x509.NewCertPool()
	c.sts.fetch = func(context.Context, string) (string, error) {
		return "version: STSv1\r\nmode: enforce\r\nmx: *.example.org\r\nmax_age: 600\r\n", nil
	}
	var reports []Result
	c.Report = func(r Result) { reports = append(reports, r) }
	check := func(want Result) {
		t.Helper()
		reports = nil
		if _, err := c.Connect(t.Context(), "example.org"); err == nil {
			t.Fatal("it connected")
		}
		want.Domain, want.Server, want.To, want.From = "example.org", "mx1.example.org", "127.0.0.1", "127.0.0.1"
		if len(reports) != 1 || !reflect.DeepEqual(reports[0], want) {
			t.Errorf("got %+v, expected %+v", reports, want)
		}
	}
	check(Result{Policy: PolicyDANE, Rules: []string{"3 1 1 ab01"}, Hosts: []string{"mx1.example.org"}, Failure: failedOtherwise, Reason: reasonNotInDNS})
	delete(dns, "_25._tcp.mx1.example.org")
	check(Result{Policy: PolicySTS, Rules: []string{"version: STSv1", "mode: enforce", "mx: *.example.org", "max_age: 600"}, Hosts: []string{"*.example.org"}, Failure: failedNotTrusted})

	// What this server stops itself is no failure of the other.
	ctx, stop := context.WithCancel(t.Context())
	open := c.dial
	c.dial = func(ctx context.Context, network, address string) (net.Conn, error) {
		conn, err := open(ctx, network, address)
		return stopping{conn, stop}, err
	}
	reports = nil
	if _, err := c.Connect(ctx, "example.org"); err == nil || len(reports) > 0 {
		t.Errorf("stopped: %v, reported %+v", err, reports)
	}
}

func TestSendFrom(t *testing.T) {
	c := New("mx.example.com", fakeDNS{"example.org": {ips: []string{"2001:db8::1"}}}, memory{}, slog.New(slog.DiscardHandler))
	if err := c.SendFrom([]netip.Addr{netip.MustParseAddr("192.0.2.5")}); err == nil || !strings.Contains(err.Error(), "192.0.2.5 is not an address of this server") {
		t.Errorf("an address of somebody else: %v", err)
	}
	// All of 127.0.0.0/8 is this machine.
	if err := c.SendFrom([]netip.Addr{netip.MustParseAddr("127.0.0.5")}); err != nil {
		t.Skip(err)
	}
	if _, err := c.Connect(t.Context(), "example.org"); err == nil || !strings.Contains(err.Error(), "cannot send from an address of the same kind") {
		t.Errorf("over IPv6: %v", err)
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	_, port, _ := net.SplitHostPort(listener.Addr().String())
	// The relay has a name, and its address can be of any kind.
	for _, host := range []string{"127.0.0.1", "localhost"} {
		conn, err := c.dial(t.Context(), "tcp", net.JoinHostPort(host, port))
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		if got := conn.LocalAddr().(*net.TCPAddr).IP.String(); got != "127.0.0.5" {
			t.Errorf("to %s it comes from %s", host, got)
		}
	}
}

// A policy counts until it expires, also when DNS or the website of the domain is gone.
func TestPolicyStays(t *testing.T) {
	dns, known, fetched := fakeDNS{"_mta-sts.example.org": {txt: []string{"v=spf1", "v=STSv1; id=1"}}}, memory{}, 0
	text := "version: STSv1\r\nmode: enforce\r\nmx: mx.example.org\r\nmax_age: 600\r\n"
	var failure error
	s := sts{dns: dns, known: known, fetch: func(context.Context, string) (string, error) { fetched++; return text, failure }}
	check := func(what string, enforce bool, times int, problem string) {
		t.Helper()
		p, got, err := s.policy(t.Context(), "example.org")
		if err != nil || p.enforce != enforce || fetched != times || got != problem {
			t.Errorf("%s: enforce %v, fetched %d times, problem %q, %v", what, p.enforce, fetched, got, err)
		}
	}
	check("the first time", true, 1, "")
	check("again", true, 1, "")
	delete(dns, "_mta-sts.example.org")
	check("the record is gone", true, 1, "")
	dns["_mta-sts.example.org"] = answer{txt: []string{"v=STSv1; id=2"}}
	failure = errors.New("no answer")
	check("the website is gone", true, 2, failedPolicyFetch)
	check("not at once again", true, 2, failedPolicyFetch)
	s.failed, failure, text = nil, nil, strings.Replace(text, "enforce", "none", 1)
	check("another policy", false, 3, "")
}

func TestParsePolicy(t *testing.T) {
	const good = "version: STSv1\nmode: enforce\nmx: MX1.example.org.\nmx: *.example.net\nmax_age: 86400\n"
	p, err := parsePolicy(good)
	if err != nil || !p.enforce || p.maxAge != 24*time.Hour {
		t.Errorf("got %+v, %v", p, err)
	}
	for host, want := range map[string]bool{"mx1.example.org": true, "a.example.net": true, "example.net": false, "a.b.example.net": false, "mx2.example.org": false, ".example.net": false} {
		if p.allows(host) != want {
			t.Errorf("%s: %v", host, !want)
		}
	}
	for _, change := range [][2]string{{"STSv1", "STSv2"}, {"enforce", "always"}, {"86400", "long"}, {"mx:", "server:"}} {
		if _, err := parsePolicy(strings.ReplaceAll(good, change[0], change[1])); err == nil {
			t.Errorf("accepted with %s", change[1])
		}
	}
}

func TestRelay(t *testing.T) {
	ca, _ := certificate(t, "ca", nil, 0)
	_, good := certificate(t, "relay.example", ca, 0)
	servers := map[string]string{"relay.example:587": mailServer(t, &good), "other.example:587": mailServer(t, &good), "plain.example:25": mailServer(t, nil), "plain.example:587": mailServer(t, nil)}
	for relay, want := range map[string]string{
		"smtp://u:p@relay.example": "", "smtp://u:x@relay.example": "450 4.7.0", "smtp://u:p@other.example": "450 4.7.5",
		"plain.example": "", "smtp://u:p@plain.example": "450 4.7.5", "gone.example:2525": "450 4.4.1",
	} {
		r, err := ParseRelay(relay)
		if err != nil {
			t.Fatal(err)
		}
		c := New("mx.example.com", fakeDNS{}, memory{}, slog.New(slog.DiscardHandler))
		c.Relay, c.dial, c.roots = r, dial(servers), x509.NewCertPool()
		c.roots.AddCert(ca.certificate)
		connection, err := c.Connect(t.Context(), "anything.example")
		if err == nil {
			connection.Close()
		}
		if want == "" && err != nil || want != "" && (err == nil || !strings.HasPrefix(err.Error(), want)) {
			t.Errorf("%s: %v, expected %q", relay, err, want)
		}
	}
	for _, bad := range []string{"", "http://x", "smtp://", "smtp://x/y", "a b"} {
		if _, err := ParseRelay(bad); err == nil {
			t.Errorf("%q is accepted", bad)
		}
	}
}
