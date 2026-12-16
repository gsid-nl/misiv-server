// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

// Package password hashes passwords with Argon2id.
package password

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
	"unicode/utf8"

	"golang.org/x/crypto/argon2"
)

// The cost of a new hash: 19 MiB, two passes, one thread (the OWASP recommendation). Mail
// clients log in often and with several connections, so a higher cost is felt by the
// server. A hash carries its own cost, so these can change later.
const (
	memory  = 19 << 10
	passes  = 2
	threads = 1
	saltLen = 16
	keyLen  = 32
)

// ErrFormat: the hash is not one this package made.
var ErrFormat = errors.New("not an argon2id hash")

// shortest is how many characters a password has at least.
const shortest = 8

// Check tells whether a password may be used.
func Check(password string) error {
	if utf8.RuneCountInString(password) < shortest {
		return fmt.Errorf("the password must have at least %d characters", shortest)
	}
	return nil
}

// Hash gives the hash of a password in PHC format.
func Hash(password string) string {
	salt := make([]byte, saltLen)
	rand.Read(salt)
	key := argon2.IDKey([]byte(password), salt, passes, memory, threads, keyLen)
	return fmt.Sprintf("$argon2id$v=%d$m=%d,t=%d,p=%d$%s$%s", argon2.Version, memory, passes, threads,
		base64.RawStdEncoding.EncodeToString(salt), base64.RawStdEncoding.EncodeToString(key))
}

// Verify tells whether password is the one that was hashed.
func Verify(hash, password string) (bool, error) {
	parts := strings.Split(hash, "$")
	if len(parts) != 6 || parts[0] != "" || parts[1] != "argon2id" || parts[2] != fmt.Sprintf("v=%d", argon2.Version) {
		return false, ErrFormat
	}
	var m, t uint32
	var p uint8
	if n, err := fmt.Sscanf(parts[3], "m=%d,t=%d,p=%d", &m, &t, &p); err != nil || n != 3 || t == 0 || p == 0 {
		return false, ErrFormat
	}
	salt, err := base64.RawStdEncoding.DecodeString(parts[4])
	if err != nil {
		return false, ErrFormat
	}
	key, err := base64.RawStdEncoding.DecodeString(parts[5])
	if err != nil || len(key) == 0 {
		return false, ErrFormat
	}
	got := argon2.IDKey([]byte(password), salt, t, m, p, uint32(len(key)))
	return subtle.ConstantTimeCompare(got, key) == 1, nil
}
