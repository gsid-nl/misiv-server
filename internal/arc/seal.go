// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

package arc

import (
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"time"

	"github.com/gsid-nl/misiv-server/internal/message"
)

// Sealer adds a set to messages that are forwarded.
type Sealer struct {
	// Hostname is the name of this server in its results.
	Hostname string
	// Domain and Selector say where the public key is in DNS.
	Domain, Selector string
	// Key is an RSA or an Ed25519 key.
	Key crypto.Signer
}

// notSigned are the fields that servers on the way add or change.
var notSigned = []string{"return-path", "received", "delivered-to", "authentication-results", "dkim-signature"}

// Seal gives the three fields to put on top of a message that is sent on as it is in
// header and body. results are the results of this server, without its name: "spf=pass ...;
// dkim=...". before is the chain the message came with; one that failed cannot be sealed.
func (s *Sealer) Seal(header message.Header, body io.Reader, before Chain, results string, now time.Time) (string, error) {
	instance, cv := len(before.Sets)+1, Pass
	if before.Result == None {
		cv = None
	} else if before.Result != Pass {
		return "", errors.New("arc: the chain did not pass")
	}
	if instance > maxInstance {
		return "", errors.New("arc: the chain is full")
	}
	algorithm := "rsa-sha256"
	if _, ok := s.Key.Public().(ed25519.PublicKey); ok {
		algorithm = "ed25519-sha256"
	}

	var names []string
	for _, f := range slices.Backward(header) {
		name := strings.ToLower(f.Name)
		if !strings.HasPrefix(name, "arc-") && !slices.Contains(notSigned, name) {
			names = append(names, name)
		}
	}
	// Once more than it is there, so nobody can add a second one.
	names = append(names, "from", "subject")

	set := set{resultRaw: fmt.Appendf(nil, "ARC-Authentication-Results: i=%d; %s;\r\n\t%s\r\n", instance, s.Hostname, results)}
	signature, err := newSignature(fmt.Sprintf("ARC-Message-Signature: i=%d; a=%s; c=relaxed/relaxed;\r\n\td=%s; s=%s; t=%d;\r\n\th=%s;\r\n\tbh=",
		instance, algorithm, s.Domain, s.Selector, now.Unix(), strings.Join(names, ":\r\n\t ")), "")
	if err != nil {
		return "", err
	}
	hash, err := signature.bodyHash(body)
	if err != nil {
		return "", err
	}
	if set.signature, err = newSignature(strings.TrimSuffix(string(signature.raw), ";\r\n\tb=\r\n")+base64.StdEncoding.EncodeToString(hash), ""); err != nil {
		return "", err
	}
	digest, err := set.signature.messageDigest(header)
	if err != nil {
		return "", err
	}
	if set.signature, err = s.sign(set.signature, digest); err != nil {
		return "", err
	}

	if set.seal, err = newSignature(fmt.Sprintf("ARC-Seal: i=%d; a=%s; cv=%s; d=%s; s=%s; t=%d",
		instance, algorithm, cv, s.Domain, s.Selector, now.Unix()), ""); err != nil {
		return "", err
	}
	sets, err := collect(header)
	if err != nil {
		return "", err
	}
	if set.seal, err = s.sign(set.seal, sealDigest(append(sets, set))); err != nil {
		return "", err
	}
	return string(set.seal.raw) + string(set.signature.raw) + string(set.resultRaw), nil
}

// newSignature makes a field from its tags up to b=, with that value folded.
func newSignature(field, value string) (*signature, error) {
	var folded strings.Builder
	for len(value) > 72 {
		folded.WriteString(value[:72] + "\r\n\t ")
		value = value[72:]
	}
	raw := field + ";\r\n\tb=" + folded.String() + value + "\r\n"
	_, list, _ := strings.Cut(raw, ":")
	tags, err := parseTags(list)
	return &signature{raw: []byte(raw), tags: tags}, err
}

func (s *Sealer) sign(unsigned *signature, digest []byte) (*signature, error) {
	var value []byte
	var err error
	switch key := s.Key.(type) {
	case ed25519.PrivateKey:
		value = ed25519.Sign(key, digest)
	default:
		if _, ok := s.Key.Public().(*rsa.PublicKey); !ok {
			return nil, errors.New("arc: the key is not an RSA or an Ed25519 key")
		}
		if value, err = s.Key.Sign(rand.Reader, digest, crypto.SHA256); err != nil {
			return nil, err
		}
	}
	return newSignature(strings.TrimSuffix(string(unsigned.raw), ";\r\n\tb=\r\n"), base64.StdEncoding.EncodeToString(value))
}
