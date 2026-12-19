// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

package password

import (
	"crypto/md5"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/subtle"
	"hash"
	"strconv"
	"strings"
)

// The hashes of crypt(3) that other mail servers keep, such as Dovecot and ISPConfig: SHA-512
// ($6$), SHA-256 ($5$) and MD5 ($1$), and DES (des.go). Misiv only checks them, and makes an Argon2id hash
// of the password when it was right.

const itoa64 = "./0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"

// cryptBase64 writes the bytes of a hash in the order that crypt(3) has for them: groups of
// three, each written as four characters from the lowest bits up.
func cryptBase64(sum []byte, groups [][3]int, last []int) string {
	var out strings.Builder
	write := func(w uint32, n int) {
		for range n {
			out.WriteByte(itoa64[w&0x3f])
			w >>= 6
		}
	}
	for _, g := range groups {
		write(uint32(sum[g[0]])<<16|uint32(sum[g[1]])<<8|uint32(sum[g[2]]), 4)
	}
	switch len(last) {
	case 1:
		write(uint32(sum[last[0]]), 2)
	case 2:
		write(uint32(sum[last[0]])<<8|uint32(sum[last[1]]), 3)
	}
	return out.String()
}

var (
	sha512Order = [][3]int{{0, 21, 42}, {22, 43, 1}, {44, 2, 23}, {3, 24, 45}, {25, 46, 4}, {47, 5, 26}, {6, 27, 48},
		{28, 49, 7}, {50, 8, 29}, {9, 30, 51}, {31, 52, 10}, {53, 11, 32}, {12, 33, 54}, {34, 55, 13}, {56, 14, 35},
		{15, 36, 57}, {37, 58, 16}, {59, 17, 38}, {18, 39, 60}, {40, 61, 19}, {62, 20, 41}}
	sha256Order = [][3]int{{0, 10, 20}, {21, 1, 11}, {12, 22, 2}, {3, 13, 23}, {24, 4, 14}, {15, 25, 5}, {6, 16, 26},
		{27, 7, 17}, {18, 28, 8}, {9, 19, 29}}
	md5Order = [][3]int{{0, 6, 12}, {1, 7, 13}, {2, 8, 14}, {3, 9, 15}, {4, 10, 5}}
)

// shaCrypt makes a hash of $5$ or $6$ ("Unix crypt using SHA-256 and SHA-512" by Ulrich
// Drepper) with the settings of an existing one, which it gives back with that hash.
func shaCrypt(setting, password string) (string, bool) {
	var (
		newHash func() hash.Hash
		order   [][3]int
		last    []int
	)
	switch {
	case strings.HasPrefix(setting, "$6$"):
		newHash, order, last = sha512.New, sha512Order, []int{63}
	case strings.HasPrefix(setting, "$5$"):
		newHash, order, last = sha256.New, sha256Order, []int{31, 30}
	default:
		return "", false
	}
	prefix, rest := setting[:3], setting[3:]
	rounds, explicit := 5000, false
	if r, ok := strings.CutPrefix(rest, "rounds="); ok {
		n, after, found := strings.Cut(r, "$")
		value, err := strconv.ParseUint(n, 10, 32)
		if !found || err != nil {
			return "", false
		}
		rounds, explicit, rest = min(max(int(value), 1000), 999_999_999), true, after
	}
	salt, _, _ := strings.Cut(rest, "$")
	salt = salt[:min(len(salt), 16)]
	p, s := []byte(password), []byte(salt)

	b := newHash()
	b.Write(p)
	b.Write(s)
	b.Write(p)
	sumB := b.Sum(nil)
	size := len(sumB)
	a := newHash()
	a.Write(p)
	a.Write(s)
	n := len(p)
	for ; n > size; n -= size {
		a.Write(sumB)
	}
	a.Write(sumB[:n])
	for n := len(p); n > 0; n >>= 1 {
		if n&1 != 0 {
			a.Write(sumB)
		} else {
			a.Write(p)
		}
	}
	sum := a.Sum(nil)
	dp := newHash()
	for range len(p) {
		dp.Write(p)
	}
	pSeq := repeat(dp.Sum(nil), len(p))
	ds := newHash()
	for range 16 + int(sum[0]) {
		ds.Write(s)
	}
	sSeq := repeat(ds.Sum(nil), len(s))
	for i := range rounds {
		c := newHash()
		if i&1 != 0 {
			c.Write(pSeq)
		} else {
			c.Write(sum)
		}
		if i%3 != 0 {
			c.Write(sSeq)
		}
		if i%7 != 0 {
			c.Write(pSeq)
		}
		if i&1 != 0 {
			c.Write(sum)
		} else {
			c.Write(pSeq)
		}
		sum = c.Sum(sum[:0])
	}
	out := prefix
	if explicit {
		out += "rounds=" + strconv.Itoa(rounds) + "$"
	}
	return out + salt + "$" + cryptBase64(sum, order, last), true
}

// repeat gives n bytes of sum over and over.
func repeat(sum []byte, n int) []byte {
	out := make([]byte, 0, n)
	for len(out) < n {
		out = append(out, sum[:min(len(sum), n-len(out))]...)
	}
	return out
}

// md5Crypt makes a hash of $1$ (by Poul-Henning Kamp) with the salt of an existing one.
func md5Crypt(setting, password string) (string, bool) {
	rest, ok := strings.CutPrefix(setting, "$1$")
	if !ok {
		return "", false
	}
	salt, _, _ := strings.Cut(rest, "$")
	salt = salt[:min(len(salt), 8)]
	p, s := []byte(password), []byte(salt)
	alt := md5.New()
	alt.Write(p)
	alt.Write(s)
	alt.Write(p)
	sumAlt := alt.Sum(nil)
	a := md5.New()
	a.Write(p)
	a.Write([]byte("$1$"))
	a.Write(s)
	for n := len(p); n > 0; n -= 16 {
		a.Write(sumAlt[:min(n, 16)])
	}
	for n := len(p); n > 0; n >>= 1 {
		if n&1 != 0 {
			a.Write([]byte{0})
		} else {
			a.Write(p[:1])
		}
	}
	sum := a.Sum(nil)
	for i := range 1000 {
		c := md5.New()
		if i&1 != 0 {
			c.Write(p)
		} else {
			c.Write(sum)
		}
		if i%3 != 0 {
			c.Write(s)
		}
		if i%7 != 0 {
			c.Write(p)
		}
		if i&1 != 0 {
			c.Write(sum)
		} else {
			c.Write(p)
		}
		sum = c.Sum(sum[:0])
	}
	return "$1$" + salt + "$" + cryptBase64(sum, md5Order, []int{11}), true
}

// cryptLength is how many characters the hash itself has, after the last $.
var cryptLength = map[string]int{"$6$": 86, "$5$": 43, "$1$": 22}

// verifyCrypt tells whether the password is the one of a hash of crypt(3).
func verifyCrypt(hash, password string) (bool, error) {
	if isDES(hash) {
		return verifyDES(hash, password), nil
	}
	sum := hash[strings.LastIndexByte(hash, '$')+1:]
	if len(hash) < 3 || len(sum) != cryptLength[hash[:3]] || strings.Trim(sum, itoa64) != "" {
		return false, ErrFormat
	}
	got, ok := shaCrypt(hash, password)
	if !ok {
		got, ok = md5Crypt(hash, password)
	}
	if !ok {
		return false, ErrFormat
	}
	return subtle.ConstantTimeCompare([]byte(got), []byte(hash)) == 1, nil
}
