// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

package arc

import (
	"bytes"
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/gsid-nl/misiv-server/internal/message"
)

// maxSignatures is how many signatures of one message are checked, from the top.
const maxSignatures = 8

// DKIM is the result for one DKIM signature.
type DKIM struct {
	Result string
	// Reason says why the result is not pass.
	Reason string
	// Domain and Selector are d= and s=, as they are in the signature.
	Domain, Selector string
}

// dkimSignatures gives the signatures of a message. One with malformed tags has none.
func dkimSignatures(header message.Header) []*signature {
	var list []*signature
	for _, f := range header.All("DKIM-Signature") {
		if len(list) == maxSignatures {
			break
		}
		tags, err := parseTags(string(f.Raw[bytes.IndexByte(f.Raw, ':')+1:]))
		if err != nil {
			tags = nil
		}
		list = append(list, &signature{f.Raw, tags})
	}
	return list
}

func (s *signature) verifyDKIM(header message.Header, bodies bodies, keys *keys, now time.Time) DKIM {
	d := DKIM{Result: Pass, Domain: s.tags["d"], Selector: s.tags["s"]}
	err := s.checkTags()
	if err == nil {
		err = s.verifyMessage(header, bodies, keys, now)
	}
	if err == nil {
		// The key is known by now.
		if key, _ := keys.get(d.Selector + "._domainkey." + d.Domain); key.strict && !strings.EqualFold(s.identity(), d.Domain) {
			err = errors.New("the key is not for a domain below " + d.Domain)
		}
	}
	if err == nil {
		return d
	}
	d.Reason, d.Result = err.Error(), PermError
	var wrong mismatch
	if errors.Is(err, errDNS) {
		d.Result = TempError
	} else if errors.As(err, &wrong) {
		d.Result = Fail
	}
	return d
}

// checkTags looks at what a DKIM signature must have, and one of ARC does not.
func (s *signature) checkTags() error {
	if s.tags == nil {
		return errors.New("malformed tags")
	}
	if s.tags["v"] != "1" {
		return errors.New("another version")
	}
	for _, name := range []string{"a", "b", "bh", "d", "h", "s"} {
		if s.tags[name] == "" {
			return errors.New("there is no " + name + "=")
		}
	}
	// SHA-1 does not count any more (RFC 8301).
	if a := strings.ToLower(s.tags["a"]); a != "rsa-sha256" && a != "ed25519-sha256" {
		return fmt.Errorf("unknown algorithm %.20q", a)
	}
	if q, ok := s.tags["q"]; ok && !slices.Contains(strings.Split(strings.ToLower(withoutSpace(q)), ":"), "dns/txt") {
		return errors.New("the key is not in DNS")
	}
	domain, signer := strings.ToLower(s.tags["d"]), strings.ToLower(s.identity())
	if signer != domain && !strings.HasSuffix(signer, "."+domain) {
		return errors.New("i= is not of the domain in d=")
	}
	return nil
}

// identity gives the domain of who signed (i=), which is d= when it is not there.
func (s *signature) identity() string {
	i, ok := s.tags["i"]
	if !ok {
		return s.tags["d"]
	}
	i = withoutSpace(i)
	return i[strings.LastIndexByte(i, '@')+1:]
}

// Key signs for a domain. DNS has its public half, at <Selector>._domainkey.<Domain>.
type Key struct {
	Domain, Selector string
	// Signer is an RSA or an Ed25519 key.
	Signer crypto.Signer
}

// Record gives the TXT record of the key for DNS (RFC 6376, 3.6.1).
func (k Key) Record() (string, error) {
	switch public := k.Signer.Public().(type) {
	case ed25519.PublicKey:
		return "v=DKIM1; k=ed25519; p=" + base64.StdEncoding.EncodeToString(public), nil
	case *rsa.PublicKey:
		der, err := x509.MarshalPKIXPublicKey(public)
		return "v=DKIM1; k=rsa; p=" + base64.StdEncoding.EncodeToString(der), err
	}
	return "", errKey
}

var errKey = errors.New("the key is not an RSA or an Ed25519 key")

// Algorithm gives RSA or Ed25519.
func (k Key) Algorithm() string {
	if _, ok := k.Signer.Public().(ed25519.PublicKey); ok {
		return Ed25519
	}
	return RSA
}

// algorithm gives what a signature says about itself (a=).
func (k Key) algorithm() string { return k.Algorithm() + "-sha256" }

// The fields a DKIM signature is over, as RFC 6376 (5.4.1) advises: those a person sees and
// those that say how to read the message. Servers on the way add and change others.
var (
	// signedAlways are in the list once more than in the message, so that nobody can add one.
	signedAlways = []string{"from", "reply-to", "subject", "to", "cc"}
	// signedWhenThere are too, when the message has them.
	signedWhenThere = []string{
		"sender", "date", "message-id", "in-reply-to", "references", "mime-version", "content-type", "content-transfer-encoding",
		"list-id", "list-help", "list-unsubscribe", "list-unsubscribe-post", "list-subscribe", "list-post", "list-owner", "list-archive",
		"tls-report-domain", "tls-report-submitter",
	}
)

// SignDKIM gives the DKIM-Signature fields to put on top of a message (RFC 6376), one for
// each key. The body has CRLF line ends.
func SignDKIM(header message.Header, body io.Reader, keys []Key, now time.Time) (string, error) {
	var names []string
	for _, name := range slices.Concat(signedAlways, signedWhenThere) {
		n := len(header.All(name))
		if n > 0 || slices.Contains(signedAlways, name) {
			names = append(names, slices.Repeat([]string{name}, n+1)...)
		}
	}
	list := foldNames(names)

	var fields strings.Builder
	hash := ""
	for _, key := range keys {
		field := fmt.Sprintf("DKIM-Signature: v=1; a=%s; c=relaxed/relaxed;\r\n\td=%s; s=%s; t=%d;\r\n\th=%s;\r\n\tbh=",
			key.algorithm(), key.Domain, key.Selector, now.Unix(), list)
		if hash == "" {
			var err error
			if hash, err = relaxedBodyHash(body); err != nil {
				return "", err
			}
		}
		unsigned, err := newSignature(field+hash, "")
		if err != nil {
			return "", err
		}
		digest, err := unsigned.messageDigest(header)
		if err != nil {
			return "", err
		}
		signed, err := sign(key.Signer, unsigned, digest)
		if err != nil {
			return "", fmt.Errorf("key %s of %s: %w", key.Selector, key.Domain, err)
		}
		fields.Write(signed.raw)
	}
	return fields.String(), nil
}

// relaxedBodyHash gives the hash of a body for a signature of this server.
func relaxedBodyHash(body io.Reader) (string, error) {
	w := &bodyWriter{h: sha256.New(), relaxed: true}
	if _, err := io.Copy(w, body); err != nil {
		return "", err
	}
	w.end()
	return base64.StdEncoding.EncodeToString(w.h.Sum(nil)), nil
}

// foldNames writes the list of signed fields on lines of at most 78 characters.
func foldNames(names []string) string {
	var list strings.Builder
	line := 3
	for i, name := range names {
		if i > 0 {
			list.WriteByte(':')
			if line += len(name) + 1; line > 70 {
				list.WriteString("\r\n\t ")
				line = len(name) + 9
			}
		}
		list.WriteString(name)
	}
	return list.String()
}

// sign gives a signature with its value.
func sign(key crypto.Signer, unsigned *signature, digest []byte) (*signature, error) {
	var value []byte
	var err error
	switch key := key.(type) {
	case ed25519.PrivateKey:
		value = ed25519.Sign(key, digest)
	default:
		if _, ok := key.Public().(*rsa.PublicKey); !ok {
			return nil, errKey
		}
		if value, err = key.Sign(rand.Reader, digest, crypto.SHA256); err != nil {
			return nil, err
		}
	}
	return newSignature(strings.TrimSuffix(string(unsigned.raw), ";\r\n\tb=\r\n"), base64.StdEncoding.EncodeToString(value))
}

// GenerateKeys makes the keys of a domain. Every server can check an RSA signature; an
// Ed25519 key is stronger and its signature is short, but not all of them know it yet, so
// mail has both (RFC 8463).
func GenerateKeys(domain string, now time.Time) ([]Key, error) {
	var keys []Key
	for _, algorithm := range []string{RSA, Ed25519} {
		key, err := NewKey(domain, "", algorithm, now)
		if err != nil {
			return nil, err
		}
		keys = append(keys, key)
	}
	return keys, nil
}

// The algorithms of keys, as in the k= of their records.
const (
	RSA     = "rsa"
	Ed25519 = "ed25519"
)

// NewKey makes a key. Without a selector it gets one with the month in it, which leaves room
// for new keys later.
func NewKey(domain, selector, algorithm string, now time.Time) (Key, error) {
	if selector == "" {
		selector = algorithm + "-" + now.Format("200601")
	}
	var signer crypto.Signer
	var err error
	switch algorithm {
	case RSA:
		// More than 2048 bits does not fit in every DNS server, and takes longer for every message.
		signer, err = rsa.GenerateKey(rand.Reader, 2048)
	case Ed25519:
		_, signer, err = ed25519.GenerateKey(rand.Reader)
	default:
		err = fmt.Errorf("algorithm %q is not %s or %s", algorithm, RSA, Ed25519)
	}
	if err == nil {
		err = checkSelector(selector)
	}
	return Key{domain, selector, signer}, err
}

// ReadKey reads a private key in PEM: PKCS #8, or PKCS #1 as OpenSSL and OpenDKIM make them.
func ReadKey(domain, selector, text string) (Key, error) {
	if err := checkSelector(selector); err != nil {
		return Key{}, err
	}
	block, _ := pem.Decode([]byte(text))
	if block == nil {
		return Key{}, errors.New("the key is not in PEM")
	}
	private, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		if private, err = x509.ParsePKCS1PrivateKey(block.Bytes); err != nil {
			return Key{}, errors.New("the PEM has no private key that can be read")
		}
	}
	switch signer := private.(type) {
	case ed25519.PrivateKey:
		return Key{domain, selector, signer}, nil
	case *rsa.PrivateKey:
		// Others do not believe a shorter one (RFC 8301), and may refuse a longer one.
		if bits := signer.N.BitLen(); bits < 1024 || bits > 4096 {
			return Key{}, fmt.Errorf("an RSA key has 1024 to 4096 bits, and this one %d", bits)
		}
		return Key{domain, selector, signer}, nil
	}
	return Key{}, errKey
}

// selectors are names in DNS, of one or more parts.
var selectors = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)*$`)

func checkSelector(selector string) error {
	if len(selector) > 63 || !selectors.MatchString(selector) {
		return fmt.Errorf("selector %q is not a name in DNS of at most 63 characters, in lower case", selector)
	}
	return nil
}
