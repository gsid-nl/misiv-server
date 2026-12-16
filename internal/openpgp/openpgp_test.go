// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

package openpgp

import (
	"bytes"
	"encoding/hex"
	"errors"
	"os"
	"strings"
	"testing"

	"github.com/gsid-nl/misiv-server/internal/address"
)

// ada.asc is from GnuPG: a key with the addresses ada@example.com and ada@example.org, and a key
// to encrypt with.
func ada(t *testing.T) []byte {
	content, err := os.ReadFile("testdata/ada.asc")
	if err != nil {
		t.Fatal(err)
	}
	return content
}

// packets makes packets of kinds and contents, in the new format.
func packets(list ...any) []byte {
	var out []byte
	for i := 0; i < len(list); i += 2 {
		body := list[i+1].(string)
		out = append(out, 0xc0|byte(list[i].(int)))
		switch n := len(body); {
		case n < 192:
			out = append(out, byte(n))
		case n < 8384:
			out = append(out, byte((n-192)>>8+192), byte(n-192))
		default:
			out = append(out, 255, byte(n>>24), byte(n>>16), byte(n>>8), byte(n))
		}
		out = append(out, body...)
	}
	return out
}

func tags(t *testing.T, data []byte) (list []int) {
	for len(data) > 0 {
		tag, _, size, ok := packet(data)
		if !ok {
			t.Fatalf("no packet: %x", data)
		}
		list, data = append(list, tag), data[size:]
	}
	return list
}

func TestReadKey(t *testing.T) {
	text := ada(t)
	binary, err := dearmor(text)
	if err != nil {
		t.Fatal(err)
	}
	var first []byte
	for which, data := range map[string][]byte{
		"text": text, "binary": binary,
		"windows":      bytes.ReplaceAll(text, []byte("\n"), []byte("\r\n")),
		"in a message": []byte("My key:\n\n" + string(text) + "\nAda\n"),
		"with headers": bytes.Replace(text, []byte("-----\n\n"), []byte("-----\nVersion: 1\nComment: Ada\n\n"), 1),
		"our own text": []byte(Text(binary)),
	} {
		key, err := ReadKey(data, address.Address{Local: "ada", Domain: "example.com"})
		if err != nil {
			t.Errorf("%s: %v", which, err)
			continue
		}
		if got := hex.EncodeToString(key.Fingerprint); got != "3a8da971574b5d84f6755c33d82d4fffa06669c4" {
			t.Errorf("%s: fingerprint %s", which, got)
		}
		if s := string(key.Content); !strings.Contains(s, "Ada Lovelace <ada@example.com>") || strings.Contains(s, "example.org") {
			t.Errorf("%s: %q", which, s)
		}
		if first == nil {
			first = key.Content
		} else if !bytes.Equal(first, key.Content) {
			t.Errorf("%s: another key", which)
		}
	}
	if got := tags(t, first); len(got) != 5 || got[0] != publicKey || got[1] != userID || got[2] != signature || got[3] != publicSubkey || got[4] != signature {
		t.Errorf("packets: %v", got)
	}
}

// TestParts: what goes out is the key, what revokes it, the address and the subkeys.
func TestParts(t *testing.T) {
	a := address.Address{Local: "ada", Domain: "example.com"}
	const v6 = "\x06\x00\x00\x00\x00\x1b"
	key, err := ReadKey(packets(
		publicKey, v6+strings.Repeat("k", 200), signature, "revoked", trust, "t",
		userID, "Ada <ADA@Example.com>", signature, "one", trust, "t", signature, "two",
		userID, "ada@example.org", signature, "not this",
		userAttribute, strings.Repeat("photo", 2000), signature, "nor this",
		userID, "ada@example.com", signature, "three",
		publicSubkey, "sub", signature, "four", 21, "padding"), a)
	if err != nil {
		t.Fatal(err)
	}
	want := packets(publicKey, v6+strings.Repeat("k", 200), signature, "revoked", userID, "Ada <ADA@Example.com>", signature, "one", signature, "two",
		userID, "ada@example.com", signature, "three", publicSubkey, "sub", signature, "four")
	if !bytes.Equal(key.Content, want) || len(key.Fingerprint) != 32 {
		t.Errorf("got %q with fingerprint %x", key.Content, key.Fingerprint)
	}
}

func TestReadKeyRefuses(t *testing.T) {
	a := address.Address{Local: "ada", Domain: "example.com"}
	const v4 = "\x04\x00\x00\x00\x00\x1b"
	text := string(ada(t))
	for _, test := range []struct {
		name, data string
		want       error
	}{
		{"nothing", "", ErrKey},
		{"a text", "hello", ErrKey},
		{"a private key as text", "-----BEGIN PGP PRIVATE KEY BLOCK-----\n\nlQ==\n-----END PGP PRIVATE KEY BLOCK-----\n", ErrPrivate},
		{"a private key", string(packets(secretKey, v4, userID, "ada@example.com")), ErrPrivate},
		{"a private subkey", string(packets(publicKey, v4, userID, "ada@example.com", secretSubkey, v4)), ErrPrivate},
		{"a message", "-----BEGIN PGP MESSAGE-----\n\nlQ==\n-----END PGP MESSAGE-----\n", ErrKey},
		{"a part of the text", text[:400], ErrKey},
		{"a letter that is not base64", strings.Replace(text, "\nm", "\n*", 1), ErrKey},
		{"a part of the key", string(packets(publicKey, v4, userID, "ada@example.com"))[:12], ErrKey},
		{"two keys", string(packets(publicKey, v4, userID, "ada@example.com", publicKey, v4)), ErrSeveral},
		{"two texts", text + text, ErrSeveral},
		{"an old version", string(packets(publicKey, "\x03\x00\x00\x00\x00\x1b", userID, "ada@example.com")), ErrKey},
		{"somebody else", string(packets(publicKey, v4, userID, "Ada <ada@example.org>")), ErrAddress},
		{"an address in the name", string(packets(publicKey, v4, userID, "ada@example.com <eve@example.com>")), ErrAddress},
		{"too large", string(packets(publicKey, v4, userID, "ada@example.com", signature, strings.Repeat("s", MaxKey))), ErrLarge},
	} {
		if _, err := ReadKey([]byte(test.data), a); !errors.Is(err, test.want) {
			t.Errorf("%s: %v", test.name, err)
		}
	}
}

func TestHash(t *testing.T) {
	for local, want := range map[string]string{
		"Joe.Doe": "iy9q119eutrkn8s1mk4r39qejnbu3n5q", // from the draft
		"ada":     "huin1uygftjfco69ypidm11zuqef9jyy", // from GnuPG
	} {
		got := Hash(address.Address{Local: local, Domain: "example.com"})
		if sum, ok := ParseHash(want); !ok || !bytes.Equal(got, sum) {
			t.Errorf("%s: %x, and %s is %x", local, got, want, sum)
		}
	}
	for _, s := range []string{"", "ada", "iy9q119eutrkn8s1mk4r39qejnbu3n5", "IY9Q119EUTRKN8S1MK4R39QEJNBU3N5Q", "iy9q119eutrkn8s1mk4r39qejnbu3n5qyyyyyyyy"} {
		if _, ok := ParseHash(s); ok {
			t.Errorf("%q is a hash", s)
		}
	}
}

func FuzzReadKey(f *testing.F) {
	content, err := os.ReadFile("testdata/ada.asc")
	if err != nil {
		f.Fatal(err)
	}
	binary, _ := dearmor(content)
	f.Add(content)
	f.Add(binary)
	f.Add(packets(publicKey, "\x04\x00\x00\x00\x00\x1b", userID, "ada@example.com"))
	a := address.Address{Local: "ada", Domain: "example.com"}
	f.Fuzz(func(t *testing.T, data []byte) {
		key, err := ReadKey(data, a)
		if err != nil {
			return
		}
		// What goes out can be read again, and stays the same.
		again, err := ReadKey(key.Content, a)
		if err != nil || !bytes.Equal(again.Content, key.Content) || !bytes.Equal(again.Fingerprint, key.Fingerprint) {
			t.Errorf("read again: %v", err)
		}
	})
}
