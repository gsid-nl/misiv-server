// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

package certs

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"log/slog"
	"net"
	"os"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/acme"
	"golang.org/x/crypto/acme/autocert"

	"github.com/gsid-nl/misiv-server/internal/testcert"
)

// memory is a Cache.
type memory struct {
	sync.Mutex
	files map[string][]byte
}

func (m *memory) Get(_ context.Context, name string) ([]byte, error) {
	m.Lock()
	defer m.Unlock()
	if content, ok := m.files[name]; ok {
		return content, nil
	}
	return nil, autocert.ErrCacheMiss
}

func (m *memory) Put(_ context.Context, name string, content []byte) error {
	m.Lock()
	defer m.Unlock()
	m.files[name] = content
	return nil
}

func (m *memory) Delete(_ context.Context, name string) error {
	m.Lock()
	defer m.Unlock()
	delete(m.files, name)
	return nil
}

// put keeps a new certificate for mail.example.com as autocert does, and gives its number.
func (m *memory) put(t *testing.T, file string) string {
	cert, key := testcert.Write(t, t.TempDir(), "mail.example.com")
	var content []byte
	for _, path := range []string{key, cert} {
		part, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		content = append(content, part...)
	}
	m.Put(t.Context(), file, content)
	pair, err := tls.LoadX509KeyPair(cert, key)
	if err != nil {
		t.Fatal(err)
	}
	return pair.Leaf.SerialNumber.String()
}

func TestLate(t *testing.T) {
	begin := time.Date(2026, 12, 16, 0, 0, 0, 0, time.UTC)
	const day = 24 * time.Hour
	for _, test := range []struct{ life, after, untilLate time.Duration }{
		{life: 90 * day, after: 60 * day, untilLate: 75 * day},
		{life: 6 * day, after: 4 * day, untilLate: 5 * day},
		{life: 365 * day, after: 335 * day, untilLate: 350 * day},
	} {
		c := &x509.Certificate{NotBefore: begin, NotAfter: begin.Add(test.life)}
		if late(c, begin.Add(test.after)) || !late(c, begin.Add(test.untilLate+time.Hour)) {
			t.Errorf("a certificate for %v", test.life)
		}
	}
}

// TestIssuer is about what clients get. scripts/test-deb.sh gets a certificate from an authority.
func TestIssuer(t *testing.T) {
	cache := &memory{files: map[string][]byte{}}
	i := NewIssuer("mail.example.com", "https://127.0.0.1:1/directory", cache, slog.New(slog.DiscardHandler))
	// shown gives the number of the certificate that a client gets.
	shown := func(config *tls.Config, asks string, protocols ...string) (string, error) {
		client, server := net.Pipe()
		defer client.Close()
		defer server.Close()
		go tls.Server(server, config).Handshake()
		conn := tls.Client(client, &tls.Config{ServerName: asks, InsecureSkipVerify: true, NextProtos: protocols})
		if err := conn.Handshake(); err != nil {
			return "", err
		}
		return conn.ConnectionState().PeerCertificates[0].SerialNumber.String(), nil
	}
	if _, err := shown(i.Config(), "mail.example.com"); err == nil {
		t.Error("there is a certificate before there is one")
	}

	// Another server on the same database got it.
	certificate := cache.put(t, "mail.example.com")
	if changed, err := i.look(t.Context()); !changed || err != nil {
		t.Fatal(changed, err)
	}
	if changed, err := i.look(t.Context()); changed || err != nil {
		t.Errorf("the same certificate again: %v, %v", changed, err)
	}
	// Many mail servers ask for the domain of the address, or for nothing.
	for _, asks := range []string{"mail.example.com", "example.org", ""} {
		for which, config := range map[string]*tls.Config{"mail": i.Config(), "https": i.HTTPSConfig()} {
			if got, err := shown(config, asks); err != nil || got != certificate {
				t.Errorf("%s, asking for %q: %q, %v", which, asks, got, err)
			}
		}
	}

	// The authority looks whether this server has the name.
	challenge := cache.put(t, "mail.example.com+token")
	if got, err := shown(i.HTTPSConfig(), "mail.example.com", acme.ALPNProto); err != nil || got != challenge {
		t.Errorf("the authority gets %q, %v", got, err)
	}
	if got, err := shown(i.HTTPSConfig(), "mail.example.com", "h2", "http/1.1"); err != nil || got != certificate {
		t.Errorf("a browser gets %q, %v", got, err)
	}
	if _, err := shown(i.HTTPSConfig(), "example.org", acme.ALPNProto); err == nil {
		t.Error("there is an answer for a name nobody asked a certificate for")
	}

	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := i.look(ctx); err != nil && !errors.Is(err, context.Canceled) {
		t.Error(err)
	}
	if err := i.Run(ctx); err != nil {
		t.Error("stopping:", err)
	}
}
