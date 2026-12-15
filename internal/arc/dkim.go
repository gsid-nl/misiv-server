// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

package arc

import (
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"time"

	"github.com/gsid-nl/misiv-server/internal/message"
)

// Key signs for a domain. DNS has its public half, at <Selector>._domainkey.<Domain>.
type Key struct {
	Domain, Selector string
	// Signer is an RSA or an Ed25519 key.
	Signer crypto.Signer
}

// Record gives the TXT record of the key for DNS (RFC 6376, 3.6.1).
func (k Key) Record() (string, error) {
	switch public := k.Signer.Public().(type) {
	case ed25519.PublicKey:
		return "v=DKIM1; k=ed25519; p=" + base64.StdEncoding.EncodeToString(public), nil
	case *rsa.PublicKey:
		der, err := x509.MarshalPKIXPublicKey(public)
		return "v=DKIM1; k=rsa; p=" + base64.StdEncoding.EncodeToString(der), err
	}
	return "", errKey
}

var errKey = errors.New("the key is not an RSA or an Ed25519 key")

func (k Key) algorithm() string {
	if _, ok := k.Signer.Public().(ed25519.PublicKey); ok {
		return "ed25519-sha256"
	}
	return "rsa-sha256"
}

// The fields a DKIM signature is over, as RFC 6376 (5.4.1) advises: those a person sees and
// those that say how to read the message. Servers on the way add and change others.
var (
	// signedAlways are in the list once more than in the message, so that nobody can add one.
	signedAlways = []string{"from", "reply-to", "subject", "to", "cc"}
	// signedWhenThere are too, when the message has them.
	signedWhenThere = []string{
		"sender", "date", "message-id", "in-reply-to", "references", "mime-version", "content-type", "content-transfer-encoding",
		"list-id", "list-help", "list-unsubscribe", "list-unsubscribe-post", "list-subscribe", "list-post", "list-owner", "list-archive",
	}
)

// SignDKIM gives the DKIM-Signature fields to put on top of a message (RFC 6376), one for
// each key. The body has CRLF line ends.
func SignDKIM(header message.Header, body io.Reader, keys []Key, now time.Time) (string, error) {
	var names []string
	for _, name := range slices.Concat(signedAlways, signedWhenThere) {
		n := len(header.All(name))
		if n > 0 || slices.Contains(signedAlways, name) {
			names = append(names, slices.Repeat([]string{name}, n+1)...)
		}
	}
	list := foldNames(names)

	var fields strings.Builder
	var hash string
	for _, key := range keys {
		field := fmt.Sprintf("DKIM-Signature: v=1; a=%s; c=relaxed/relaxed;\r\n\td=%s; s=%s; t=%d;\r\n\th=%s;\r\n\tbh=",
			key.algorithm(), key.Domain, key.Selector, now.Unix(), list)
		if hash == "" {
			unsigned, err := newSignature(field, "")
			if err != nil {
				return "", err
			}
			sum, err := unsigned.bodyHash(body)
			if err != nil {
				return "", err
			}
			hash = base64.StdEncoding.EncodeToString(sum)
		}
		unsigned, err := newSignature(field+hash, "")
		if err != nil {
			return "", err
		}
		digest, err := unsigned.messageDigest(header)
		if err != nil {
			return "", err
		}
		signed, err := sign(key.Signer, unsigned, digest)
		if err != nil {
			return "", fmt.Errorf("key %s of %s: %w", key.Selector, key.Domain, err)
		}
		fields.Write(signed.raw)
	}
	return fields.String(), nil
}

// foldNames writes the list of signed fields on lines of at most 78 characters.
func foldNames(names []string) string {
	var list strings.Builder
	line := 3
	for i, name := range names {
		if i > 0 {
			list.WriteByte(':')
			if line += len(name) + 1; line > 70 {
				list.WriteString("\r\n\t ")
				line = len(name) + 9
			}
		}
		list.WriteString(name)
	}
	return list.String()
}

// sign gives a signature with its value.
func sign(key crypto.Signer, unsigned *signature, digest []byte) (*signature, error) {
	var value []byte
	var err error
	switch key := key.(type) {
	case ed25519.PrivateKey:
		value = ed25519.Sign(key, digest)
	default:
		if _, ok := key.Public().(*rsa.PublicKey); !ok {
			return nil, errKey
		}
		if value, err = key.Sign(rand.Reader, digest, crypto.SHA256); err != nil {
			return nil, err
		}
	}
	return newSignature(strings.TrimSuffix(string(unsigned.raw), ";\r\n\tb=\r\n"), base64.StdEncoding.EncodeToString(value))
}

// GenerateKeys makes the keys of a domain. Every server can check an RSA signature; an
// Ed25519 key is stronger and its signature is short, but not all of them know it yet, so
// mail has both (RFC 8463). The month in the selector leaves room for new keys later.
func GenerateKeys(domain string, now time.Time) ([]Key, error) {
	// More than 2048 bits does not fit in every DNS server, and takes longer for every message.
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return nil, err
	}
	_, edKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	month := now.Format("200601")
	return []Key{{domain, "rsa-" + month, rsaKey}, {domain, "ed25519-" + month, edKey}}, nil
}
