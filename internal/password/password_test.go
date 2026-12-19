// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

package password

import (
	"errors"
	"strings"
	"testing"
)

func TestPassword(t *testing.T) {
	hash := Hash("correct horse")
	if hash == Hash("correct horse") {
		t.Error("two hashes of one password are the same")
	}
	if ok, err := Verify(hash, "correct horse"); !ok || err != nil {
		t.Errorf("the password: %v, %v", ok, err)
	}
	if ok, err := Verify(hash, "battery staple"); ok || err != nil {
		t.Errorf("another password: %v, %v", ok, err)
	}
	for _, bad := range []string{"", "plain", "$2y$10$abc", "$argon2id$v=19$m=1,t=0,p=1$AAAA$AAAA", "$argon2id$v=19$m=19456,t=2,p=1$AAAA$"} {
		if ok, err := Verify(bad, "plain"); ok || !errors.Is(err, ErrFormat) {
			t.Errorf("%q: %v, %v", bad, ok, err)
		}
	}
}

// The hashes that other mail servers have, made with openssl passwd, mkpasswd and doveadm pw.
func TestImported(t *testing.T) {
	for _, test := range []struct{ text, password string }{
		{"$6$saltstring$svn8UoSVapNtMuq1ukKS4tPQd8iKwSMHWjl/O817G3uBnIFNjnQJuesI68u4OTLiBFdcbYEdFCoEOfaS35inz1", "Hello world!"},
		{"{SHA512-CRYPT}$6$rounds=10000$saltstringsaltst$OW1/O6BYHV6BcXZu8QVeXbDWra3Oeqh0sbHbbMCVNSnCM/UrjmM0Dp8vOuZeHBy/YTBmSK6H9qs/y3RnOaw5v.", "Hello world!"},
		{"{SHA256-CRYPT}$5$saltstring$5B8vYYiY.CVt1RlTTf8KbXBH3hsxY/GNooZaBBGWEc5", "Hello world!"},
		{"{MD5-CRYPT}$1$saltstri$YMyguxXMBpd2TEZ.vS/3q1", "Hello world!"},
		{"{BLF-CRYPT}$2y$05$ACTljjeqRDalvgRiT/C2iuWFs1SXBtbXRJ2mW8kmDB.luxj8g9epC", "secret"},
		{"{CRYPT}$6$saltstring$svn8UoSVapNtMuq1ukKS4tPQd8iKwSMHWjl/O817G3uBnIFNjnQJuesI68u4OTLiBFdcbYEdFCoEOfaS35inz1", "Hello world!"},
		{"{PLAIN}correct horse", "correct horse"},
		{"{ARGON2ID}" + Hash("correct horse"), "correct horse"},
	} {
		hash, err := Imported(test.text)
		if err != nil {
			t.Errorf("%q: %v", test.text, err)
			continue
		}
		if ok, err := Verify(hash, test.password); !ok || err != nil {
			t.Errorf("%q: %v, %v", test.text, ok, err)
		}
		if ok, err := Verify(hash, test.password+"!"); ok || err != nil {
			t.Errorf("%q with another password: %v, %v", test.text, ok, err)
		}
		if made := strings.HasPrefix(test.text, "{PLAIN}") || strings.HasPrefix(test.text, "{ARGON2ID}"); Outdated(hash) == made {
			t.Errorf("%q is outdated: %v", test.text, Outdated(hash))
		}
	}
	if Outdated(Hash("x")) || !Outdated("$argon2id$v=19$m=65536,t=3,p=1$AAAA$AAAA") {
		t.Error("only a hash with other settings is outdated")
	}
	for _, bad := range []string{"{SSHA}abc", "{PLAIN}", "{BLF-CRYPT", "$6$saltstring$short", "$6$saltstring$" + strings.Repeat("*", 86), "abcdefghijklm"} {
		if hash, err := Imported(bad); !errors.Is(err, ErrFormat) {
			t.Errorf("%q: %q, %v", bad, hash, err)
		}
	}
}

// Hashes of DES, made with crypt(3) of glibc.
func TestDES(t *testing.T) {
	for _, test := range []struct {
		hash, password string
		others         []string
	}{
		{"abOkmxXhjDb.Y", "geheim", []string{"", "geheim!", "Geheim", "gehein"}},
		{"zZO7u0HfQST3A", "", []string{" ", "a"}},
		{"9xRwyvSt2Mgps", "Zoë€1!", []string{"Zoe€1!", "Zoë"}},
		{"eherqRDgxKh8I", "12345678", []string{"1234567", "12345679"}},
		// Only the first eight characters count.
		{"./DA5yokVJ1R2", "correct horse", []string{"correct", "correct-horse"}},
		{"./DA5yokVJ1R2", "correct house", nil},
	} {
		for _, scheme := range []string{"{CRYPT}", "{DES-CRYPT}"} {
			hash, err := Imported(scheme + test.hash)
			if err != nil || hash != test.hash || !Outdated(hash) {
				t.Errorf("%s%s: %q, %v", scheme, test.hash, hash, err)
			}
		}
		if ok, err := Verify(test.hash, test.password); !ok || err != nil {
			t.Errorf("%s with %q: %v, %v", test.hash, test.password, ok, err)
		}
		for _, other := range test.others {
			if ok, err := Verify(test.hash, other); ok || err != nil {
				t.Errorf("%s with %q: %v, %v", test.hash, other, ok, err)
			}
		}
	}
	for _, bad := range []string{"{CRYPT}abOkmxXhjDb.", "{CRYPT}abOkmxXhjDb.YY", "{CRYPT}abOkmxXhjDb-Y", "abOkmxXhjDb.Y"} {
		if hash, err := Imported(bad); !errors.Is(err, ErrFormat) {
			t.Errorf("%q: %q, %v", bad, hash, err)
		}
	}
}
