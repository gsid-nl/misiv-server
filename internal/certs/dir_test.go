// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

package certs

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"log/slog"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"golang.org/x/crypto/acme"

	"github.com/gsid-nl/misiv-server/internal/testcert"
)

// writeCertificate puts a certificate for names in folder, as certbot does, good until until.
func writeCertificate(t *testing.T, folder string, until time.Time, names ...string) {
	t.Helper()
	private, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()),
		Subject:      pkix.Name{CommonName: names[0]},
		DNSNames:     names,
		NotBefore:    time.Now().Add(-48 * time.Hour),
		NotAfter:     until,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, private.Public(), private)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(private)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(folder, 0o700); err != nil {
		t.Fatal(err)
	}
	for file, block := range map[string]*pem.Block{chainFile: {Type: "CERTIFICATE", Bytes: der}, keyFile: {Type: "PRIVATE KEY", Bytes: keyDER}} {
		if err := os.WriteFile(filepath.Join(folder, file), pem.EncodeToMemory(block), 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

// subject gives the first name of a certificate, or "" for none.
func subject(c *tls.Certificate) string {
	if c == nil {
		return ""
	}
	return c.Leaf.Subject.CommonName
}

func TestDir(t *testing.T) {
	root := t.TempDir()
	day := 24 * time.Hour
	writeCertificate(t, filepath.Join(root, "a.example", "mail"), time.Now().Add(90*day), "mail.a.example", "smtp.a.example", "imap.a.example")
	writeCertificate(t, filepath.Join(root, "b.example", "mail"), time.Now().Add(90*day), "mail.b.example")
	writeCertificate(t, filepath.Join(root, "wild"), time.Now().Add(90*day), "*.c.example")
	writeCertificate(t, filepath.Join(root, "old"), time.Now().Add(-day), "mail.d.example")
	writeCertificate(t, filepath.Join(root, "e-soon"), time.Now().Add(day), "soon.e.example", "mail.e.example")
	writeCertificate(t, filepath.Join(root, "e-later"), time.Now().Add(60*day), "later.e.example", "mail.e.example")
	if err := os.MkdirAll(filepath.Join(root, "broken"), 0o700); err != nil {
		t.Fatal(err)
	}
	for _, file := range []string{chainFile, keyFile} {
		if err := os.WriteFile(filepath.Join(root, "broken", file), []byte("half"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	// Without its key it is no certificate of this server.
	writeCertificate(t, filepath.Join(root, "nokey"), time.Now().Add(90*day), "mail.f.example")
	if err := os.Remove(filepath.Join(root, "nokey", keyFile)); err != nil {
		t.Fatal(err)
	}

	d, err := LoadDir(root, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"*.c.example", "imap.a.example", "later.e.example", "mail.a.example", "mail.b.example", "mail.e.example", "smtp.a.example", "soon.e.example"}
	if got := d.Names(); !slices.Equal(got, want) {
		t.Errorf("names %v, want %v", got, want)
	}
	now := time.Now()
	for name, want := range map[string]string{
		"smtp.a.example": "mail.a.example", "MAIL.B.EXAMPLE.": "mail.b.example", "imap.c.example": "*.c.example",
		"c.example": "", "a.b.c.example": "", "mail.d.example": "", "mail.e.example": "later.e.example", "mail.f.example": "", "": "",
	} {
		if got := subject(d.get(name, now)); got != want {
			t.Errorf("%q: %q, want %q", name, got, want)
		}
	}

	// A new one is seen the next minute.
	writeCertificate(t, filepath.Join(root, "g.example", "mail"), time.Now().Add(90*day), "mail.g.example")
	if got := subject(d.get("mail.g.example", now.Add(30*time.Second))); got != "" {
		t.Errorf("it looks at the files more than once a minute")
	}
	if got := subject(d.get("mail.g.example", now.Add(2*time.Minute))); got != "mail.g.example" {
		t.Errorf("the new one: %q", got)
	}
	if _, err := LoadDir(filepath.Join(root, "missing"), d.log); err == nil {
		t.Error("a directory that is not there is accepted")
	}
}

func TestWithDir(t *testing.T) {
	root := t.TempDir()
	writeCertificate(t, filepath.Join(root, "a"), time.Now().Add(time.Hour), "mail.a.example")
	writeCertificate(t, filepath.Join(root, "server"), time.Now().Add(time.Hour), "mx.example.net")
	log := slog.New(slog.DiscardHandler)
	d, err := LoadDir(root, log)
	if err != nil {
		t.Fatal(err)
	}
	cert, key := testcert.Write(t, t.TempDir(), "default.example.net")
	base, err := Load(cert, key, log)
	if err != nil {
		t.Fatal(err)
	}
	ask := func(c *tls.Config, hello *tls.ClientHelloInfo) string {
		t.Helper()
		got, err := c.GetCertificate(hello)
		if err != nil {
			return err.Error()
		}
		return got.Leaf.Subject.CommonName
	}
	with := WithDir(base, d, "mx.example.net")
	alone := WithDir(nil, d, "mx.example.net")
	for _, c := range []struct {
		config *tls.Config
		hello  tls.ClientHelloInfo
		want   string
	}{
		{with, tls.ClientHelloInfo{ServerName: "mail.a.example"}, "mail.a.example"},
		{with, tls.ClientHelloInfo{ServerName: "other.example"}, "default.example.net"},
		{with, tls.ClientHelloInfo{}, "default.example.net"},
		// The authority of ACME gets what base gives.
		{with, tls.ClientHelloInfo{ServerName: "mail.a.example", SupportedProtos: []string{acme.ALPNProto}}, "default.example.net"},
		{alone, tls.ClientHelloInfo{ServerName: "mail.a.example"}, "mail.a.example"},
		{alone, tls.ClientHelloInfo{ServerName: "other.example"}, "mx.example.net"},
		{alone, tls.ClientHelloInfo{}, "mx.example.net"},
		{WithDir(nil, d, "nothing.example"), tls.ClientHelloInfo{}, errNoName.Error()},
	} {
		if got := ask(c.config, &c.hello); got != c.want {
			t.Errorf("%q %v: %s, want %s", c.hello.ServerName, c.hello.SupportedProtos, got, c.want)
		}
	}

	// And in a handshake.
	here, there := net.Pipe()
	defer here.Close()
	defer there.Close()
	go tls.Server(there, with).Handshake()
	client := tls.Client(here, &tls.Config{ServerName: "mail.a.example", InsecureSkipVerify: true})
	if err := client.Handshake(); err != nil {
		t.Fatal(err)
	}
	if got := client.ConnectionState().PeerCertificates[0].Subject.CommonName; got != "mail.a.example" {
		t.Errorf("the client got %s", got)
	}
}
