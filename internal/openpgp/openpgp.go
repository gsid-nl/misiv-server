// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

// Package openpgp reads public OpenPGP keys (RFC 9580), far enough to give them to others: it
// knows the packets of a key, and leaves all cryptography to the programs that use it.
package openpgp

import (
	"bytes"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/base32"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"slices"
	"strings"

	"github.com/gsid-nl/misiv-server/internal/address"
)

// MaxKey is the size of the largest key. Some programs do not take a larger one either.
const MaxKey = 64 << 10

var (
	// ErrPrivate: somebody gave their private key.
	ErrPrivate = errors.New("this is a private key, which nobody else may have: export the public key, and think about making a new one")
	// ErrKey: it is not a public key.
	ErrKey = errors.New("this is not a public OpenPGP key")
	// ErrSeveral: it is more than one.
	ErrSeveral = errors.New("there is more than one key in this")
	// ErrAddress: the key is for other addresses.
	ErrAddress = errors.New("the key has no user ID with this address")
	// ErrLarge: the key is larger than MaxKey.
	ErrLarge = errors.New("the key is larger than 64 KB: export it without the signatures of others")
)

// The packets of a key (RFC 9580, section 5).
const (
	signature     = 2
	secretKey     = 5
	publicKey     = 6
	secretSubkey  = 7
	trust         = 12
	userID        = 13
	publicSubkey  = 14
	userAttribute = 17
)

// Key is the public key of one address.
type Key struct {
	// Content is the key in binary.
	Content     []byte
	Fingerprint []byte
}

// ReadKey reads a key, in binary or as text, and keeps what others need to write to one address:
// not the other addresses of the person, or their photo.
func ReadKey(data []byte, a address.Address) (Key, error) {
	data, err := dearmor(data)
	if err != nil {
		return Key{}, err
	}
	var key Key
	// keep is for the signatures, which are about the packet before them.
	keep, found := false, false
	for len(data) > 0 {
		tag, body, size, ok := packet(data)
		if !ok {
			return Key{}, ErrKey
		}
		raw := data[:size]
		data = data[size:]
		if tag == secretKey || tag == secretSubkey {
			return Key{}, ErrPrivate
		}
		if key.Fingerprint == nil {
			if tag != publicKey {
				return Key{}, ErrKey
			}
			if key.Fingerprint = fingerprint(body); key.Fingerprint == nil {
				return Key{}, ErrKey
			}
			keep = true
			key.Content = append(key.Content, raw...)
			continue
		}
		switch tag {
		case publicKey:
			return Key{}, ErrSeveral
		case userID:
			keep = isFor(string(body), a)
			found = found || keep
		case publicSubkey:
			keep = true
		case signature:
		case trust:
			continue // what the owner thinks of it, for their own program
		default:
			keep = false
		}
		if keep {
			key.Content = append(key.Content, raw...)
		}
	}
	switch {
	case key.Fingerprint == nil:
		return Key{}, ErrKey
	case !found:
		return Key{}, ErrAddress
	case len(key.Content) > MaxKey:
		return Key{}, ErrLarge
	}
	return key, nil
}

// isFor tells whether a user ID, such as Ada Lovelace <ada@example.com>, has an address.
func isFor(id string, a address.Address) bool {
	if start := strings.LastIndexByte(id, '<'); start >= 0 {
		id, _, _ = strings.Cut(id[start+1:], ">")
	}
	got, err := address.Parse(strings.TrimSpace(id))
	return err == nil && got == a
}

// packet reads the first packet. size is with its header.
func packet(data []byte) (tag int, body []byte, size int, ok bool) {
	if len(data) < 2 || data[0]&0x80 == 0 {
		return 0, nil, 0, false
	}
	var length, start int
	if first := int(data[1]); data[0]&0x40 != 0 {
		tag = int(data[0] & 0x3f)
		switch {
		case first < 192:
			length, start = first, 2
		case first < 224 && len(data) >= 3:
			length, start = (first-192)<<8+int(data[2])+192, 3
		case first == 255 && len(data) >= 6:
			length, start = int(binary.BigEndian.Uint32(data[2:])), 6
		default:
			return 0, nil, 0, false // in parts, which a key may not be
		}
	} else {
		tag = int(data[0] >> 2 & 0x0f)
		switch kind := data[0] & 3; {
		case kind == 0:
			length, start = first, 2
		case kind == 1 && len(data) >= 3:
			length, start = int(binary.BigEndian.Uint16(data[1:])), 3
		case kind == 2 && len(data) >= 5:
			length, start = int(binary.BigEndian.Uint32(data[1:])), 5
		default:
			return 0, nil, 0, false
		}
	}
	if length > len(data)-start {
		return 0, nil, 0, false
	}
	return tag, data[start : start+length], start + length, true
}

// fingerprint is that of a public key packet, or nil for a version that is not known.
func fingerprint(body []byte) []byte {
	if len(body) < 6 {
		return nil
	}
	switch body[0] {
	case 4:
		sum := sha1.Sum(append([]byte{0x99, byte(len(body) >> 8), byte(len(body))}, body...))
		return sum[:]
	case 5, 6: // 5 is of GnuPG
		sum := sha256.Sum256(append(binary.BigEndian.AppendUint32([]byte{0x95 + body[0]}, uint32(len(body))), body...))
		return sum[:]
	}
	return nil
}

// dearmor gives the binary form of a key that can be text.
func dearmor(data []byte) ([]byte, error) {
	const begin = "-----BEGIN PGP "
	start := bytes.Index(data, []byte(begin))
	if start < 0 || len(data) > 0 && data[0]&0x80 != 0 {
		return data, nil
	}
	text := strings.ReplaceAll(string(data[start+len(begin):]), "\r\n", "\n")
	kind, text, _ := strings.Cut(text, "-----\n")
	if strings.HasPrefix(kind, "PRIVATE KEY") {
		return nil, ErrPrivate
	}
	text, after, ended := strings.Cut(text, "-----END PGP ")
	if kind != "PUBLIC KEY BLOCK" || !ended {
		return nil, ErrKey
	}
	if strings.Contains(after, begin) {
		return nil, ErrSeveral
	}
	// Lines such as Comment: come before an empty line.
	if headers, rest, ok := strings.Cut("\n"+text, "\n\n"); ok && (headers == "" || strings.Contains(headers, ":")) {
		text = rest
	}
	var encoded strings.Builder
	for line := range strings.Lines(text) {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "=") {
			break // a checksum, that new programs leave out and nobody has to check
		}
		encoded.WriteString(line)
	}
	binary, err := base64.StdEncoding.DecodeString(encoded.String())
	if err != nil {
		return nil, ErrKey
	}
	return binary, nil
}

// Text gives a key in binary as text, to copy and to mail.
func Text(content []byte) string {
	var text strings.Builder
	text.WriteString("-----BEGIN PGP PUBLIC KEY BLOCK-----\n\n")
	for line := range slices.Chunk([]byte(base64.StdEncoding.EncodeToString(content)), 64) {
		text.Write(line)
		text.WriteByte('\n')
	}
	text.WriteString("-----END PGP PUBLIC KEY BLOCK-----\n")
	return text.String()
}

var zbase32 = base32.NewEncoding("ybndrfg8ejkmcpqxot1uwisza345h769").WithPadding(base32.NoPadding)

// Host is the name that others ask for the keys of a domain.
func Host(domain string) string { return "openpgpkey." + domain }

// Hash is what others ask for the key of an address by, in a Web Key Directory
// (draft-koch-openpgp-webkey-service).
func Hash(a address.Address) []byte {
	lower := []byte(a.Local)
	for i, c := range lower {
		if c >= 'A' && c <= 'Z' {
			lower[i] = c + 'a' - 'A'
		}
	}
	sum := sha1.Sum(lower)
	return sum[:]
}

// ParseHash reads a hash as it is in the address of a page.
func ParseHash(s string) ([]byte, bool) {
	sum, err := zbase32.DecodeString(s)
	return sum, err == nil && len(sum) == sha1.Size
}
