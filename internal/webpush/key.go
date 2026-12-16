// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

// Package webpush sends small messages to devices, through the push service of their browser or
// system (RFC 8030). They are encrypted for the device (RFC 8291) and signed by this server
// (VAPID, RFC 8292).
package webpush

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"sync"
	"time"
)

const (
	// tokenTime is how long a push service can believe a signature: a day at most.
	tokenTime = 12 * time.Hour
	// maxTokens bounds the signatures that are kept, because devices choose the push service.
	maxTokens = 1000
)

// Key tells push services which server a message is from. A device can have its push service refuse
// what is not signed with the key of its mail server. It is safe for use by many at once.
type Key struct {
	private *ecdsa.PrivateKey
	public  string
	mu      sync.Mutex
	tokens  map[string]token
}

type token struct {
	text  string
	until time.Time
}

// NewKey makes a key, in the form that ParseKey reads.
func NewKey() ([]byte, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	return key.Bytes()
}

// ParseKey reads what NewKey made.
func ParseKey(b []byte) (*Key, error) {
	private, err := ecdsa.ParseRawPrivateKey(elliptic.P256(), b)
	if err != nil {
		return nil, fmt.Errorf("key for push services: %w", err)
	}
	public, err := private.PublicKey.Bytes()
	if err != nil {
		return nil, err
	}
	return &Key{private: private, public: encode(public), tokens: map[string]token{}}, nil
}

// Public gives the public part in the form that a browser takes it.
func (k *Key) Public() string { return k.public }

// authorization gives the header that tells a push service who sends, and where to complain.
func (k *Key) authorization(origin, contact string, now time.Time) (string, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	t, ok := k.tokens[origin]
	// Not until the last moment: the clock of the push service can be another one.
	if !ok || now.Add(tokenTime/4).After(t.until) {
		t = token{until: now.Add(tokenTime)}
		var err error
		if t.text, err = k.sign(origin, contact, t.until); err != nil {
			return "", err
		}
		if len(k.tokens) >= maxTokens {
			clear(k.tokens)
		}
		k.tokens[origin] = t
	}
	return "vapid t=" + t.text + ", k=" + k.public, nil
}

// sign makes a JSON Web Token.
func (k *Key) sign(origin, contact string, until time.Time) (string, error) {
	claims, err := json.Marshal(struct {
		Audience string `json:"aud"`
		Expires  int64  `json:"exp"`
		Subject  string `json:"sub,omitempty"`
	}{origin, until.Unix(), contact})
	if err != nil {
		return "", err
	}
	text := encode([]byte(`{"typ":"JWT","alg":"ES256"}`)) + "." + encode(claims)
	sum := sha256.Sum256([]byte(text))
	r, s, err := ecdsa.Sign(rand.Reader, k.private, sum[:])
	if err != nil {
		return "", err
	}
	signature := make([]byte, 64)
	r.FillBytes(signature[:32])
	s.FillBytes(signature[32:])
	return text + "." + encode(signature), nil
}

func encode(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }
