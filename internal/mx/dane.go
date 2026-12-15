// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

package mx

import (
	"bytes"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"time"
)

// The kinds of TLSA records that are for mail (RFC 7672, 3.1).
const (
	usageTA = 2 // the certificate is signed by this one
	usageEE = 3 // the certificate is this one
)

// usable gives the records that mean something here.
func usable(records []TLSA) []TLSA {
	var list []TLSA
	for _, r := range records {
		if (r.Usage == usageTA || r.Usage == usageEE) && r.Selector <= 1 && r.Matching <= 2 {
			list = append(list, r)
		}
	}
	return list
}

func (r TLSA) matches(certificate *x509.Certificate) bool {
	data := certificate.Raw
	if r.Selector == 1 {
		data = certificate.RawSubjectPublicKeyInfo
	}
	switch r.Matching {
	case 1:
		sum := sha256.Sum256(data)
		data = sum[:]
	case 2:
		sum := sha512.Sum512(data)
		data = sum[:]
	}
	return bytes.Equal(data, r.Data)
}

// verifyDANE checks a connection to a host with the records of that host.
func verifyDANE(records []TLSA, host string) func(tls.ConnectionState) error {
	return func(state tls.ConnectionState) error {
		chain := state.PeerCertificates
		if len(chain) == 0 {
			return errors.New("the server has no certificate")
		}
		for _, r := range records {
			// Its name and its dates do not matter: DNS says that it is this one.
			if r.Usage == usageEE && r.matches(chain[0]) {
				return nil
			}
			if r.Usage != usageTA {
				continue
			}
			for _, authority := range chain[1:] {
				if !r.matches(authority) {
					continue
				}
				roots, others := x509.NewCertPool(), x509.NewCertPool()
				roots.AddCert(authority)
				for _, c := range chain[1:] {
					others.AddCert(c)
				}
				if _, err := chain[0].Verify(x509.VerifyOptions{DNSName: host, Roots: roots, Intermediates: others, CurrentTime: time.Now()}); err == nil {
					return nil
				}
			}
		}
		return errors.New("the certificate is not the one DNS has for the server (DANE)")
	}
}
