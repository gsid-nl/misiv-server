// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

package mx

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"strings"

	"github.com/gsid-nl/misiv-server/internal/smtpout"
)

// The kinds of policies that a domain can have for encryption (RFC 8460, 4.4).
const (
	PolicyDANE = "tlsa"
	PolicySTS  = "sts"
	NoPolicy   = "no-policy-found"
)

// The kinds of failures (RFC 8460, 4.3).
const (
	failedNoSTARTTLS   = "starttls-not-supported"
	failedOtherName    = "certificate-host-mismatch"
	failedExpired      = "certificate-expired"
	failedNotTrusted   = "certificate-not-trusted"
	failedOtherwise    = "validation-failure"
	failedTLSA         = "tlsa-invalid"
	failedDNSSEC       = "dnssec-invalid"
	failedPolicyFetch  = "sts-policy-fetch-error"
	failedPolicyWrong  = "sts-policy-invalid"
	reasonNotInPolicy  = "the server is not in the policy"
	reasonNotInDNS     = "the certificate is not the one in DNS"
	reasonPlainAnswers = "the server sent something before the encryption"
)

// Result is how the encryption of one connection went, or why there was none. The names are for the
// database, and short because there are many.
type Result struct {
	Domain string `json:"-"`
	// Policy is one of the constants above. Rules are what it says, the TLSA records or the lines of
	// the policy, and Hosts the servers that it is for.
	Policy string   `json:"p"`
	Rules  []string `json:"r,omitempty"`
	Hosts  []string `json:"h,omitempty"`
	// Failure is one of the kinds above, or empty when all went well. Reason says more, if there is
	// more to say.
	Failure string `json:"f,omitempty"`
	Reason  string `json:"w,omitempty"`
	// Server is the name of the server, To its address, and From the one of this server. Only a
	// failure has them, and a failure without a connection no addresses.
	Server string `json:"s,omitempty"`
	To     string `json:"t,omitempty"`
	From   string `json:"o,omitempty"`
}

// failed gives the result for a failure with a server.
func (r Result) failed(server, kind, reason string) Result {
	r.Failure, r.Reason, r.Server = kind, reason, server
	return r
}

// connected gives the result of a connection, with the addresses of both ends for a failure.
func (r Result) connected(server string, conn *smtpout.Client, err error) Result {
	if err == nil {
		return r
	}
	kind, reason := failure(err)
	r = r.failed(server, kind, reason)
	from, to := conn.Addresses()
	r.From, r.To = ipOf(from), ipOf(to)
	return r
}

func ipOf(a net.Addr) string {
	if a, ok := a.(*net.TCPAddr); ok {
		return a.AddrPort().Addr().Unmap().WithZone("").String()
	}
	return ""
}

var (
	errNoSTARTTLS = errors.New("the server has no STARTTLS")
	errDANE       = errors.New("the certificate is not the one DNS has for the server (DANE)")
)

// failure gives the kind of an error, and what is not clear from that. The reason is the same each
// time, so that the same failures can be counted.
func failure(err error) (kind, reason string) {
	var certificate x509.CertificateInvalidError
	var name x509.HostnameError
	var authority x509.UnknownAuthorityError
	var reply smtpout.Reply
	var network net.Error
	switch {
	case errors.Is(err, errNoSTARTTLS):
		return failedNoSTARTTLS, ""
	case errors.Is(err, errDANE):
		return failedOtherwise, reasonNotInDNS
	case errors.Is(err, smtpout.ErrEarly):
		return failedOtherwise, reasonPlainAnswers
	case errors.As(err, &certificate) && certificate.Reason == x509.Expired:
		return failedExpired, ""
	case errors.As(err, &name):
		return failedOtherName, ""
	case errors.As(err, &certificate), errors.As(err, &authority):
		return failedNotTrusted, ""
	case errors.As(err, &reply):
		return failedOtherwise, fmt.Sprintf("the answer to STARTTLS is %d", reply.Code)
	case errors.As(err, &network) && network.Timeout():
		return failedOtherwise, "the server does not answer in time"
	}
	reason = strings.Map(func(r rune) rune {
		if r < ' ' || r > '~' {
			return -1
		}
		return r
	}, err.Error())
	return failedOtherwise, reason[:min(len(reason), 200)]
}

// verify checks a certificate as a browser does, for a server that may have a wrong one.
func (c *Connector) verify(state tls.ConnectionState, host string) error {
	if len(state.PeerCertificates) == 0 {
		return errors.New("the server has no certificate")
	}
	others := x509.NewCertPool()
	for _, certificate := range state.PeerCertificates[1:] {
		others.AddCert(certificate)
	}
	_, err := state.PeerCertificates[0].Verify(x509.VerifyOptions{DNSName: host, Roots: c.roots, Intermediates: others})
	return err
}

// rules gives TLSA records as DNS writes them.
func rules(records []TLSA) []string {
	var list []string
	for _, r := range records {
		list = append(list, fmt.Sprintf("%d %d %d %s", r.Usage, r.Selector, r.Matching, hex.EncodeToString(r.Data)))
	}
	return list
}
