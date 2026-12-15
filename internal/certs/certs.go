// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

// Package certs gives the TLS configuration of the listeners, from files that are read
// again when they change: a renewed certificate is used without a restart.
package certs

import (
	"crypto/tls"
	"log/slog"
	"os"
	"sync"
	"time"
)

// checkEvery is how often the files are looked at, at most.
const checkEvery = time.Minute

type files struct {
	cert, key string
	log       *slog.Logger

	mu       sync.Mutex
	current  *tls.Certificate
	modified [2]time.Time
	checked  time.Time
}

// Load reads a certificate (with its chain) and its key, in PEM.
func Load(cert, key string, log *slog.Logger) (*tls.Config, error) {
	f := &files{cert: cert, key: key, log: log}
	if err := f.read(); err != nil {
		return nil, err
	}
	return &tls.Config{
		GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) { return f.get(time.Now()), nil },
	}, nil
}

func (f *files) read() error {
	modified, err := f.times()
	if err != nil {
		return err
	}
	c, err := tls.LoadX509KeyPair(f.cert, f.key)
	if err != nil {
		return err
	}
	f.current, f.modified = &c, modified
	return nil
}

func (f *files) times() (times [2]time.Time, err error) {
	for i, name := range []string{f.cert, f.key} {
		info, err := os.Stat(name)
		if err != nil {
			return times, err
		}
		times[i] = info.ModTime()
	}
	return times, nil
}

// get gives the certificate. When the new files cannot be read, for one because only one
// of the two is there yet, the old certificate stays in use and the next look tries again.
func (f *files) get(now time.Time) *tls.Certificate {
	f.mu.Lock()
	defer f.mu.Unlock()
	if now.Sub(f.checked) < checkEvery {
		return f.current
	}
	f.checked = now
	modified, err := f.times()
	if err == nil && modified == f.modified {
		return f.current
	}
	if err == nil {
		err = f.read()
	}
	if err != nil {
		f.log.Error("the new certificate cannot be read, the old one stays in use", "error", err)
	} else {
		f.log.Info("certificate read again", "file", f.cert)
	}
	return f.current
}
