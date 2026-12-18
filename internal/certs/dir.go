// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

package certs

import (
	"crypto/tls"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/acme"
)

// The files of a certificate in a folder of a Dir, as certbot and control panels keep them.
const (
	chainFile = "fullchain.pem"
	keyFile   = "privkey.pem"
)

// Dir has certificates for many names, such as mail.example.com for each domain of a hosting
// company: a folder for each certificate, anywhere under its directory, with fullchain.pem and
// privkey.pem. A client gets the one for the name it asks for (SNI), by the names in the
// certificates. It looks at the files again once a minute at most, when a client comes.
type Dir struct {
	root string
	log  *slog.Logger

	mu      sync.Mutex
	byName  map[string]*tls.Certificate
	stamp   string // the folders and the times of their files, as last read
	checked time.Time
}

// LoadDir reads the certificates under root. A folder that cannot be read is skipped, and said.
func LoadDir(root string, log *slog.Logger) (*Dir, error) {
	d := &Dir{root: root, log: log}
	stamp, folders, err := d.look()
	if err != nil {
		return nil, err
	}
	d.read(stamp, folders, time.Now())
	return d, nil
}

// look finds the folders with a certificate, and what they look like now.
func (d *Dir) look() (stamp string, folders []string, err error) {
	var b strings.Builder
	err = filepath.WalkDir(d.root, func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			if path == d.root {
				return err
			}
			// A folder that cannot be read has nothing for this server.
			return nil
		}
		if entry.IsDir() || entry.Name() != chainFile {
			return nil
		}
		folder := filepath.Dir(path)
		chain, err := os.Stat(path)
		if err != nil {
			return nil
		}
		key, err := os.Stat(filepath.Join(folder, keyFile))
		if err != nil {
			return nil
		}
		folders = append(folders, folder)
		fmt.Fprintf(&b, "%s %d %d\n", folder, chain.ModTime().UnixNano(), key.ModTime().UnixNano())
		return nil
	})
	return b.String(), folders, err
}

// read reads the certificates in the folders. Of two for the same name the one that is good the
// longest wins; one that is no longer good is left out.
func (d *Dir) read(stamp string, folders []string, now time.Time) {
	byName := map[string]*tls.Certificate{}
	for _, folder := range folders {
		c, err := tls.LoadX509KeyPair(filepath.Join(folder, chainFile), filepath.Join(folder, keyFile))
		if err != nil {
			d.log.Error("a certificate cannot be read, its names get another one", "folder", folder, "error", err)
			continue
		}
		if now.After(c.Leaf.NotAfter) {
			d.log.Warn("a certificate is no longer good, its names get another one", "folder", folder, "until", c.Leaf.NotAfter)
			continue
		}
		for _, name := range c.Leaf.DNSNames {
			name = strings.ToLower(strings.TrimSuffix(name, "."))
			if old, ok := byName[name]; !ok || c.Leaf.NotAfter.After(old.Leaf.NotAfter) {
				byName[name] = &c
			}
		}
	}
	d.mu.Lock()
	d.byName, d.stamp, d.checked = byName, stamp, now
	d.mu.Unlock()
}

// Names gives the names that have a certificate, sorted.
func (d *Dir) Names() []string {
	d.mu.Lock()
	defer d.mu.Unlock()
	return slices.Sorted(maps.Keys(d.byName))
}

// get gives the certificate for a name, or one for all names under the one above it
// (*.example.com), or nil.
func (d *Dir) get(name string, now time.Time) *tls.Certificate {
	d.mu.Lock()
	look := now.Sub(d.checked) >= checkEvery
	if look {
		d.checked = now
	}
	d.mu.Unlock()
	if look {
		stamp, folders, err := d.look()
		d.mu.Lock()
		same := stamp == d.stamp
		d.mu.Unlock()
		switch {
		case err != nil:
			d.log.Error("the directory of the certificates cannot be read, the old ones stay in use", "dir", d.root, "error", err)
		case !same:
			d.read(stamp, folders, now)
			d.log.Info("certificates read again", "dir", d.root, "names", len(d.Names()))
		}
	}
	name = strings.ToLower(strings.TrimSuffix(name, "."))
	d.mu.Lock()
	defer d.mu.Unlock()
	if c, ok := d.byName[name]; ok {
		return c
	}
	if _, rest, ok := strings.Cut(name, "."); ok {
		return d.byName["*."+rest]
	}
	return nil
}

// Covers tells whether there is a certificate for a name, also one for all names under the one
// above it.
func (d *Dir) Covers(name string) bool { return d.get(name, time.Now()) != nil }

var errNoName = errors.New("there is no certificate for the name that the client asked for")

// WithDir gives a configuration that answers with a certificate of the Dir when it has one for the
// name that the client asks for, and else as base does. Without base, the certificate for
// hostname is the one for clients that ask for another name, or for none, as many mail servers
// do. What the authority of ACME asks on port 443 still goes to base.
func WithDir(base *tls.Config, d *Dir, hostname string) *tls.Config {
	c := &tls.Config{}
	if base != nil {
		c = base.Clone()
	}
	get := c.GetCertificate
	c.GetCertificate = func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
		challenge := len(hello.SupportedProtos) == 1 && hello.SupportedProtos[0] == acme.ALPNProto
		if !challenge && hello.ServerName != "" {
			if cert := d.get(hello.ServerName, time.Now()); cert != nil {
				return cert, nil
			}
		}
		if get != nil {
			return get(hello)
		}
		if cert := d.get(hostname, time.Now()); cert != nil {
			return cert, nil
		}
		return nil, errNoName
	}
	return c
}
