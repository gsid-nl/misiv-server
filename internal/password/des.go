// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

package password

import (
	"crypto/subtle"
	"strings"
)

// The oldest hash of crypt(3): two characters of salt and eleven of hash, made with DES. It only
// looks at the first eight characters of a password, and is quick to guess. Old servers still have
// some, and it is here only to take those over: the first login makes an Argon2id hash of the
// password, see Outdated. crypto/des has no salt, so this is DES itself (FIPS 46-3), bit by bit: that
// is slow for encryption, and fast enough for one login.

var (
	desIP = [64]byte{58, 50, 42, 34, 26, 18, 10, 2, 60, 52, 44, 36, 28, 20, 12, 4, 62, 54, 46, 38, 30, 22, 14, 6, 64, 56, 48, 40, 32, 24, 16, 8,
		57, 49, 41, 33, 25, 17, 9, 1, 59, 51, 43, 35, 27, 19, 11, 3, 61, 53, 45, 37, 29, 21, 13, 5, 63, 55, 47, 39, 31, 23, 15, 7}
	desE = [48]byte{32, 1, 2, 3, 4, 5, 4, 5, 6, 7, 8, 9, 8, 9, 10, 11, 12, 13, 12, 13, 14, 15, 16, 17,
		16, 17, 18, 19, 20, 21, 20, 21, 22, 23, 24, 25, 24, 25, 26, 27, 28, 29, 28, 29, 30, 31, 32, 1}
	desP   = [32]byte{16, 7, 20, 21, 29, 12, 28, 17, 1, 15, 23, 26, 5, 18, 31, 10, 2, 8, 24, 14, 32, 27, 3, 9, 19, 13, 30, 6, 22, 11, 4, 25}
	desPC1 = [56]byte{57, 49, 41, 33, 25, 17, 9, 1, 58, 50, 42, 34, 26, 18, 10, 2, 59, 51, 43, 35, 27, 19, 11, 3, 60, 52, 44, 36,
		63, 55, 47, 39, 31, 23, 15, 7, 62, 54, 46, 38, 30, 22, 14, 6, 61, 53, 45, 37, 29, 21, 13, 5, 28, 20, 12, 4}
	desPC2 = [48]byte{14, 17, 11, 24, 1, 5, 3, 28, 15, 6, 21, 10, 23, 19, 12, 4, 26, 8, 16, 7, 27, 20, 13, 2,
		41, 52, 31, 37, 47, 55, 30, 40, 51, 45, 33, 48, 44, 49, 39, 56, 34, 53, 46, 42, 50, 36, 29, 32}
	desShifts = [16]int{1, 1, 2, 2, 2, 2, 2, 2, 1, 2, 2, 2, 2, 2, 2, 1}
	desS      = [8][64]byte{
		{14, 4, 13, 1, 2, 15, 11, 8, 3, 10, 6, 12, 5, 9, 0, 7, 0, 15, 7, 4, 14, 2, 13, 1, 10, 6, 12, 11, 9, 5, 3, 8,
			4, 1, 14, 8, 13, 6, 2, 11, 15, 12, 9, 7, 3, 10, 5, 0, 15, 12, 8, 2, 4, 9, 1, 7, 5, 11, 3, 14, 10, 0, 6, 13},
		{15, 1, 8, 14, 6, 11, 3, 4, 9, 7, 2, 13, 12, 0, 5, 10, 3, 13, 4, 7, 15, 2, 8, 14, 12, 0, 1, 10, 6, 9, 11, 5,
			0, 14, 7, 11, 10, 4, 13, 1, 5, 8, 12, 6, 9, 3, 2, 15, 13, 8, 10, 1, 3, 15, 4, 2, 11, 6, 7, 12, 0, 5, 14, 9},
		{10, 0, 9, 14, 6, 3, 15, 5, 1, 13, 12, 7, 11, 4, 2, 8, 13, 7, 0, 9, 3, 4, 6, 10, 2, 8, 5, 14, 12, 11, 15, 1,
			13, 6, 4, 9, 8, 15, 3, 0, 11, 1, 2, 12, 5, 10, 14, 7, 1, 10, 13, 0, 6, 9, 8, 7, 4, 15, 14, 3, 11, 5, 2, 12},
		{7, 13, 14, 3, 0, 6, 9, 10, 1, 2, 8, 5, 11, 12, 4, 15, 13, 8, 11, 5, 6, 15, 0, 3, 4, 7, 2, 12, 1, 10, 14, 9,
			10, 6, 9, 0, 12, 11, 7, 13, 15, 1, 3, 14, 5, 2, 8, 4, 3, 15, 0, 6, 10, 1, 13, 8, 9, 4, 5, 11, 12, 7, 2, 14},
		{2, 12, 4, 1, 7, 10, 11, 6, 8, 5, 3, 15, 13, 0, 14, 9, 14, 11, 2, 12, 4, 7, 13, 1, 5, 0, 15, 10, 3, 9, 8, 6,
			4, 2, 1, 11, 10, 13, 7, 8, 15, 9, 12, 5, 6, 3, 0, 14, 11, 8, 12, 7, 1, 14, 2, 13, 6, 15, 0, 9, 10, 4, 5, 3},
		{12, 1, 10, 15, 9, 2, 6, 8, 0, 13, 3, 4, 14, 7, 5, 11, 10, 15, 4, 2, 7, 12, 9, 5, 6, 1, 13, 14, 0, 11, 3, 8,
			9, 14, 15, 5, 2, 8, 12, 3, 7, 0, 4, 10, 1, 13, 11, 6, 4, 3, 2, 12, 9, 5, 15, 10, 11, 14, 1, 7, 6, 0, 8, 13},
		{4, 11, 2, 14, 15, 0, 8, 13, 3, 12, 9, 7, 5, 10, 6, 1, 13, 0, 11, 7, 4, 9, 1, 10, 14, 3, 5, 12, 2, 15, 8, 6,
			1, 4, 11, 13, 12, 3, 7, 14, 10, 15, 6, 8, 0, 5, 9, 2, 6, 11, 13, 8, 1, 4, 10, 7, 9, 5, 0, 15, 14, 2, 3, 12},
		{13, 2, 8, 4, 6, 15, 11, 1, 10, 9, 3, 14, 5, 0, 12, 7, 1, 15, 13, 8, 10, 3, 7, 4, 12, 5, 6, 11, 0, 14, 9, 2,
			7, 11, 4, 1, 9, 12, 14, 2, 0, 6, 10, 13, 15, 3, 5, 8, 2, 1, 14, 7, 4, 10, 8, 13, 15, 12, 9, 0, 3, 5, 6, 11},
	}
)

// isDES tells whether a hash looks like one of DES. Nothing in it says so, and many a password
// looks like one too.
func isDES(hash string) bool { return len(hash) == 13 && strings.Trim(hash, itoa64) == "" }

// verifyDES tells whether the password is the one of a hash for which isDES is true.
func verifyDES(hash, password string) bool {
	return subtle.ConstantTimeCompare([]byte(desCrypt(hash[:2], password)), []byte(hash)) == 1
}

// desCrypt makes the hash: 64 zeros, encrypted 25 times with the password as the key. In its slices
// every byte is one bit.
func desCrypt(salt, password string) string {
	// Seven bits of each character, and a parity bit that DES leaves out.
	var key [64]byte
	for i := range min(len(password), 8) {
		for j := range 7 {
			key[8*i+j] = password[i] >> (6 - j) & 1
		}
	}
	var cd [56]byte
	for i, from := range desPC1 {
		cd[i] = key[from-1]
	}
	var keys [16][48]byte
	for round, shift := range desShifts {
		for range shift {
			c, d := cd[0], cd[28]
			copy(cd[:27], cd[1:28])
			copy(cd[28:55], cd[29:])
			cd[27], cd[55] = c, d
		}
		for i, from := range desPC2 {
			keys[round][i] = cd[from-1]
		}
	}
	// Each bit of the salt that is 1 swaps two places in the table E.
	e := desE
	for i := range 2 {
		v := strings.IndexByte(itoa64, salt[i])
		for j := range 6 {
			if at := 6*i + j; v>>j&1 == 1 {
				e[at], e[at+24] = e[at+24], e[at]
			}
		}
	}

	var block [64]byte
	for range 25 {
		var lr [64]byte
		for i, from := range desIP {
			lr[i] = block[from-1]
		}
		l, r := [32]byte(lr[:32]), [32]byte(lr[32:])
		for round := range keys {
			var f, next [32]byte
			for box := range desS {
				var in [6]byte
				for i := range in {
					at := 6*box + i
					in[i] = r[e[at]-1] ^ keys[round][at]
				}
				out := desS[box][in[0]<<5|in[5]<<4|in[1]<<3|in[2]<<2|in[3]<<1|in[4]]
				for i := range 4 {
					f[4*box+i] = out >> (3 - i) & 1
				}
			}
			for i, from := range desP {
				next[i] = l[i] ^ f[from-1]
			}
			l, r = r, next
		}
		// The halves the other way around, and then the opposite of the table IP.
		copy(lr[:32], r[:])
		copy(lr[32:], l[:])
		for i, to := range desIP {
			block[to-1] = lr[i]
		}
	}

	out := []byte(salt)
	for i := 0; i < 66; i += 6 {
		var v byte
		for j := range 6 {
			v <<= 1
			if i+j < 64 {
				v |= block[i+j]
			}
		}
		out = append(out, itoa64[v])
	}
	return string(out)
}
