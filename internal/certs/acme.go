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
	"maps"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/crypto/acme"
	"golang.org/x/crypto/acme/autocert"

	"github.com/gsid-nl/misiv-server/internal/group"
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

	// names gives the other names, or is nil, and lookup what is in DNS for a name.
	names  func(context.Context) ([]string, error)
	lookup func(ctx context.Context, name string) ([]netip.Addr, error)
	// others has their certificates: a *tls.Certificate for each name that has one.
	others sync.Map
}

// NewIssuer makes an Issuer for the name of this server, with the directory of an authority.
func NewIssuer(name, directory string, cache Cache, log *slog.Logger) *Issuer {
	return &Issuer{name: name, log: log, manager: &autocert.Manager{
		// The documentation of the setting says that using it is agreeing.
		// There is no HostPolicy, because only get asks for certificates.
		Prompt: autocert.AcceptTOS, Cache: cache,
		Client: &acme.Client{DirectoryURL: directory, UserAgent: "misiv-server"},
	}}
}

// Also makes the server get certificates for other names too, each its own, for clients on port
// 443. names gives them, and is asked each minute. A name only gets one when it has the addresses
// of this server in DNS, which lookup gives. Call it before Run.
func (i *Issuer) Also(names func(context.Context) ([]string, error), lookup func(ctx context.Context, name string) ([]netip.Addr, error)) {
	i.names, i.lookup = names, lookup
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
		if c, ok := i.others.Load(strings.ToLower(hello.ServerName)); ok {
			return c.(*tls.Certificate), nil
		}
		return get(hello)
	}
	return c
}

// Run gets the certificates and keeps them good, until the context is done.
func (i *Issuer) Run(ctx context.Context) error {
	if i.names != nil {
		var others sync.WaitGroup
		defer others.Wait()
		others.Go(func() { i.runOthers(ctx) })
	}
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

// look looks whether there is a new certificate for the name of this server.
func (i *Issuer) look(ctx context.Context) (changed bool, err error) {
	c, err := i.get(ctx, i.name)
	if err != nil {
		return false, err
	}
	if old := i.current.Load(); old != nil && old.Leaf.Equal(c.Leaf) {
		return false, nil
	}
	i.current.Store(c)
	return true, nil
}

// get asks for a certificate, which the manager has in memory once it got it, and renews by
// itself.
func (i *Issuer) get(ctx context.Context, name string) (*tls.Certificate, error) {
	type answer struct {
		cert *tls.Certificate
		err  error
	}
	// It does not look at a context, and can take minutes.
	done := make(chan answer, 1)
	go func() {
		// The suite says that the client knows ECDSA, as everybody does.
		var a answer
		a.err = group.Try(func() (err error) {
			a.cert, err = i.manager.GetCertificate(&tls.ClientHelloInfo{ServerName: name, CipherSuites: []uint16{tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256}})
			return err
		})
		done <- a
	}()
	var a answer
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case a = <-done:
	}
	if a.err == nil && a.cert.Leaf == nil {
		a.err = fmt.Errorf("the certificate for %s cannot be read", name)
	}
	return a.cert, a.err
}

// attempt is when to try again for a name that has no certificate.
type attempt struct {
	failed int
	next   time.Time
}

func (i *Issuer) runOthers(ctx context.Context) {
	attempts := map[string]attempt{}
	for {
		names, err := i.names(ctx)
		if err == nil {
			i.lookAtOthers(ctx, names, attempts, time.Now())
		} else if ctx.Err() == nil {
			i.log.Error("looking up the names that need a certificate failed", "error", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(lookEvery):
		}
	}
}

// lookAtOthers gets the certificates of the other names, one after the other.
func (i *Issuer) lookAtOthers(ctx context.Context, names []string, attempts map[string]attempt, now time.Time) {
	wanted := make(map[string]bool, len(names))
	for _, name := range names {
		wanted[name] = true
	}
	i.others.Range(func(name, _ any) bool {
		if !wanted[name.(string)] {
			i.others.Delete(name)
		}
		return true
	})
	maps.DeleteFunc(attempts, func(name string, _ attempt) bool { return !wanted[name] })
	for _, name := range names {
		old, has := i.others.Load(name)
		if !has && now.Before(attempts[name].next) {
			continue
		}
		var c *tls.Certificate
		var err error
		if !has {
			err = i.pointsHere(ctx, name)
		}
		if err == nil {
			c, err = i.get(ctx, name)
		}
		switch {
		case ctx.Err() != nil:
			return
		case err != nil:
			a := attempts[name]
			wait := retries[min(a.failed, len(retries)-1)]
			if a.failed == 0 {
				i.log.Warn("no certificate for a name, trying again until there is one", "name", name, "error", err)
			}
			attempts[name] = attempt{a.failed + 1, now.Add(wait)}
		case !has || !old.(*tls.Certificate).Leaf.Equal(c.Leaf):
			i.others.Store(name, c)
			delete(attempts, name)
			i.log.Info("new certificate", "name", name, "until", c.Leaf.NotAfter)
		case late(c.Leaf, now) && !now.Before(attempts[name].next):
			attempts[name] = attempt{next: now.Add(24 * time.Hour)}
			i.log.Warn("the certificate of a name is not renewed", "name", name, "until", c.Leaf.NotAfter, "error", i.pointsHere(ctx, name))
		}
	}
}

// pointsHere returns an error when a name is not one of this server. Asking the authority would
// fail then, and it does not allow that often.
func (i *Issuer) pointsHere(ctx context.Context, name string) error {
	addresses, err := i.lookup(ctx, name)
	if err != nil {
		return err
	}
	if len(addresses) == 0 {
		return fmt.Errorf("%s has no address in DNS", name)
	}
	own, err := i.lookup(ctx, i.name)
	if err != nil {
		return err
	}
	for _, a := range addresses {
		if !slices.Contains(own, a) {
			return fmt.Errorf("%s has the address %s in DNS, which %s does not have", name, a, i.name)
		}
	}
	return nil
}
