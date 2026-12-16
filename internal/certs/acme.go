// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

package certs

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"log/slog"
	"sync/atomic"
	"time"

	"golang.org/x/crypto/acme"
	"golang.org/x/crypto/acme/autocert"
)

// LetsEncrypt is the directory of Let's Encrypt.
const LetsEncrypt = acme.LetsEncryptURL

// lookEvery is how often the issuer looks whether the certificate was renewed, here or by another
// server.
const lookEvery = time.Minute

// The waits between attempts to get the first certificate. Let's Encrypt allows five that fail in
// an hour.
var retries = []time.Duration{2 * time.Minute, 10 * time.Minute, 30 * time.Minute, time.Hour}

var errNone = errors.New("there is no certificate yet")

// Cache is where an Issuer keeps keys and certificates. Get gives autocert.ErrCacheMiss for what
// is not there.
type Cache = autocert.Cache

// Issuer has a certificate that it gets and renews itself, from an authority that speaks ACME (RFC
// 8555). The authority looks at port 443 of the name to see that it is this server (RFC 8737).
type Issuer struct {
	name    string
	manager *autocert.Manager
	current atomic.Pointer[tls.Certificate]
	log     *slog.Logger
}

// NewIssuer makes an Issuer for the name of this server, with the directory of an authority.
func NewIssuer(name, directory string, cache Cache, log *slog.Logger) *Issuer {
	return &Issuer{name: name, log: log, manager: &autocert.Manager{
		// The documentation of the setting says that using it is agreeing.
		Prompt: autocert.AcceptTOS, Cache: cache, HostPolicy: autocert.HostWhitelist(name),
		Client: &acme.Client{DirectoryURL: directory, UserAgent: "misiv-server"},
	}}
}

// Config is the configuration for everything that listens. Only what listens on port 443 can
// answer the authority.
func (i *Issuer) Config() *tls.Config {
	return &tls.Config{GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
		// Whatever name the client asks for: this is the only one, and many mail servers ask for
		// the domain or for nothing. Nobody who connects can make the server ask for another.
		if c := i.current.Load(); c != nil {
			return c, nil
		}
		return nil, errNone
	}}
}

// HTTPSConfig is the one for port 443.
func (i *Issuer) HTTPSConfig() *tls.Config {
	c := i.Config()
	get := c.GetCertificate
	c.NextProtos = []string{"h2", "http/1.1", acme.ALPNProto}
	c.GetCertificate = func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
		if len(hello.SupportedProtos) == 1 && hello.SupportedProtos[0] == acme.ALPNProto {
			return i.manager.GetCertificate(hello)
		}
		return get(hello)
	}
	return c
}

// Run gets the certificate and keeps it good, until the context is done.
func (i *Issuer) Run(ctx context.Context) error {
	failed, warned := 0, time.Time{}
	for {
		wait := lookEvery
		changed, err := i.look(ctx)
		switch current := i.current.Load(); {
		case ctx.Err() != nil:
			return nil
		case err != nil && current == nil:
			wait = retries[min(failed, len(retries)-1)]
			failed++
			i.log.Error("no certificate: nobody can connect with encryption. Others have to reach this server on port 443 of that name",
				"name", i.name, "again", wait.String(), "error", err)
		case err != nil:
			i.log.Error("looking up the certificate failed, the old one stays in use", "error", err)
		case changed:
			i.log.Info("new certificate", "name", i.name, "until", current.Leaf.NotAfter)
		case late(current.Leaf, time.Now()) && time.Since(warned) > time.Hour:
			warned = time.Now()
			i.log.Error("the certificate is not renewed. Others have to reach this server on port 443 of that name",
				"name", i.name, "until", current.Leaf.NotAfter)
		}
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(wait):
		}
	}
}

// late tells whether a certificate should have been renewed. autocert starts when a third of its
// life is left, or 30 days, and tries again each hour.
func late(c *x509.Certificate, now time.Time) bool {
	return c.NotAfter.Sub(now) < min(c.NotAfter.Sub(c.NotBefore)/6, 15*24*time.Hour)
}

// look asks for the certificate, which the manager has in memory once it got it, and renews by
// itself.
func (i *Issuer) look(ctx context.Context) (changed bool, err error) {
	type answer struct {
		cert *tls.Certificate
		err  error
	}
	// It does not look at a context, and can take minutes.
	done := make(chan answer, 1)
	go func() {
		// The suite says that the client knows ECDSA, as everybody does.
		c, err := i.manager.GetCertificate(&tls.ClientHelloInfo{ServerName: i.name, CipherSuites: []uint16{tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256}})
		done <- answer{c, err}
	}()
	var a answer
	select {
	case <-ctx.Done():
		return false, ctx.Err()
	case a = <-done:
	}
	if a.err != nil {
		return false, a.err
	}
	if a.cert.Leaf == nil {
		return false, fmt.Errorf("the certificate for %s cannot be read", i.name)
	}
	old := i.current.Load()
	if old != nil && old.Leaf.Equal(a.cert.Leaf) {
		return false, nil
	}
	i.current.Store(a.cert)
	return true, nil
}
