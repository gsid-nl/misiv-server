// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

package webpush

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"strings"
)

const (
	// recordSize is what a push service takes at least. A message is one record.
	recordSize = 4096
	// maxContent is what fits in that, with the header, the end of the content and the tag.
	maxContent = recordSize - 86 - 1 - 16
	secretSize = 16
)

// Keys are what a device made to encrypt for it. The zero value is none.
type Keys struct {
	// Public is a point on P-256, not compressed.
	Public []byte
	Secret []byte
}

// ParseKeys reads the two keys of a subscription as a browser gives them.
func ParseKeys(p256dh, auth string) (Keys, error) {
	var k Keys
	var err error
	if k.Public, err = decode(p256dh); err != nil {
		return Keys{}, errors.New("p256dh is not base64url")
	}
	if _, err := ecdh.P256().NewPublicKey(k.Public); err != nil {
		return Keys{}, errors.New("p256dh is not a public key on the curve P-256")
	}
	if k.Secret, err = decode(auth); err != nil || len(k.Secret) != secretSize {
		return Keys{}, fmt.Errorf("auth is not %d bytes in base64url", secretSize)
	}
	return k, nil
}

func decode(s string) ([]byte, error) {
	return base64.RawURLEncoding.DecodeString(strings.TrimRight(s, "="))
}

// encrypt makes the body that only the device with the keys can read.
func encrypt(content []byte, to Keys) ([]byte, error) {
	sender, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	salt := make([]byte, 16)
	rand.Read(salt)
	return encryptFrom(content, to, sender, salt)
}

func encryptFrom(content []byte, to Keys, sender *ecdh.PrivateKey, salt []byte) ([]byte, error) {
	if len(content) > maxContent {
		return nil, fmt.Errorf("a push message of %d bytes is too long", len(content))
	}
	receiver, err := ecdh.P256().NewPublicKey(to.Public)
	if err != nil {
		return nil, err
	}
	shared, err := sender.ECDH(receiver)
	if err != nil {
		return nil, err
	}
	public := sender.PublicKey().Bytes()
	secret, err := hkdf.Key(sha256.New, shared, to.Secret, "WebPush: info\x00"+string(to.Public)+string(public), 32)
	if err != nil {
		return nil, err
	}
	key, err := hkdf.Key(sha256.New, secret, salt, "Content-Encoding: aes128gcm\x00", 16)
	if err != nil {
		return nil, err
	}
	nonce, err := hkdf.Key(sha256.New, secret, salt, "Content-Encoding: nonce\x00", 12)
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	out := append([]byte(nil), salt...)
	out = binary.BigEndian.AppendUint32(out, recordSize)
	out = append(append(out, byte(len(public))), public...)
	// A 2 is the end of the content in the last record.
	return gcm.Seal(out, nonce, append(append([]byte(nil), content...), 2), nil), nil
}
