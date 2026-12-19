// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

// Package password hashes passwords with Argon2id. It also checks the hashes that other mail
// servers keep, so that their accounts can move here with the passwords they have.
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
	"golang.org/x/crypto/bcrypt"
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

// ErrFormat: the hash is not one this package knows.
var ErrFormat = errors.New("not a password hash of a kind that is known")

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

// Verify tells whether password is the one that was hashed: with Argon2id, or one of the hashes
// that Imported takes.
func Verify(hash, password string) (bool, error) {
	switch {
	case strings.HasPrefix(hash, "$argon2id$"):
		return verifyArgon2(hash, password)
	case strings.HasPrefix(hash, "$2a$"), strings.HasPrefix(hash, "$2b$"), strings.HasPrefix(hash, "$2y$"):
		err := bcrypt.CompareHashAndPassword([]byte(hash), []byte(password))
		if errors.Is(err, bcrypt.ErrMismatchedHashAndPassword) {
			return false, nil
		}
		if err != nil {
			return false, ErrFormat
		}
		return true, nil
	}
	return verifyCrypt(hash, password)
}

// Outdated tells whether a hash is of another kind than Hash makes now, so that it is made again
// when somebody logs in with the right password.
func Outdated(hash string) bool {
	return !strings.HasPrefix(hash, fmt.Sprintf("$argon2id$v=%d$m=%d,t=%d,p=%d$", argon2.Version, memory, passes, threads))
}

// Imported gives the hash that this package keeps for a password of another mail server, as
// Dovecot has it: {BLF-CRYPT}, {SHA512-CRYPT}, {SHA256-CRYPT}, {MD5-CRYPT}, {DES-CRYPT}, {CRYPT} or
// {ARGON2ID} with the hash, or the hash of crypt(3) without a scheme. A password in plain text,
// {PLAIN} or {CLEARTEXT}, gets an Argon2id hash.
func Imported(text string) (string, error) {
	scheme, hash := "CRYPT", text
	if rest, ok := strings.CutPrefix(text, "{"); ok {
		var found bool
		if scheme, hash, found = strings.Cut(rest, "}"); !found {
			return "", ErrFormat
		}
		scheme = strings.ToUpper(scheme)
	}
	switch scheme {
	case "PLAIN", "CLEARTEXT", "CLEAR":
		if hash == "" {
			return "", ErrFormat
		}
		return Hash(hash), nil
	case "BLF-CRYPT", "SHA512-CRYPT", "SHA256-CRYPT", "MD5-CRYPT", "DES-CRYPT", "CRYPT", "ARGON2ID":
	default:
		return "", fmt.Errorf("%w: %s", ErrFormat, scheme)
	}
	if hash == text && isDES(hash) {
		// Just as well a password of 13 letters that was put here by mistake.
		return "", fmt.Errorf("%w: a hash of DES needs {CRYPT} in front of it", ErrFormat)
	}
	// Whether it is one: no password is right then.
	if _, err := Verify(hash, ""); err != nil {
		return "", err
	}
	return hash, nil
}

func verifyArgon2(hash, password string) (bool, error) {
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
