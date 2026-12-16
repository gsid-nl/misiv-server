// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

// Package arc signs messages and checks their signatures: those of DKIM (RFC 6376), and the
// ARC chain (RFC 8617) with what the servers that forwarded a message say about SPF, DKIM and
// DMARC as they received it, each sealed with a signature.
//
// A chain that passes only proves who wrote it, not that they tell the truth: whoever
// makes the first set can write what they like in it. So its results count only when every
// server in the chain is trusted.
package arc

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"hash"
	"io"
	"net"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/gsid-nl/misiv-server/internal/message"
)

// maxInstance is the highest number of a set, and so the longest chain, that RFC 8617
// allows.
const maxInstance = 50

// The results, with the names of RFC 8601.
const (
	None      = "none"
	Pass      = "pass"
	Fail      = "fail"
	TempError = "temperror"
	PermError = "permerror"
)

// Set is what one server in the chain added.
type Set struct {
	// Sealer is the domain that signed it.
	Sealer string
	// Results is its ARC-Authentication-Results, without the number of the set.
	Results string
}

// Chain is the result of a check.
type Chain struct {
	Result string
	// Reason says why the result is not pass or none.
	Reason string
	// Sets are from the first server to the last. They are there when the chain passes, or
	// when only DNS kept it from passing.
	Sets []Set
}

// LookupTXT asks DNS for TXT records.
type LookupTXT func(ctx context.Context, name string) ([]string, error)

// errDNS: DNS did not answer, so the signature can be good.
var errDNS = errors.New("DNS does not answer")

// mismatch is an error of a signature that can be checked, but is not of this message.
type mismatch string

func (m mismatch) Error() string { return string(m) }

// Verify checks the signatures and the chain of a message: its header, and its body with
// CRLF line ends. The body is read once, and not at all when nothing is signed. An error
// means that reading it failed.
func Verify(ctx context.Context, header message.Header, body io.Reader, lookup LookupTXT, now time.Time) ([]DKIM, Chain, error) {
	signatures := dkimSignatures(header)
	sets, broken := collect(header)
	toHash := slices.Clone(signatures)
	if len(sets) > 0 {
		toHash = append(toHash, sets[len(sets)-1].signature)
	}
	bodies, err := hashBody(body, toHash)
	if err != nil {
		return nil, Chain{}, err
	}
	keys := &keys{ctx: ctx, lookup: lookup, known: map[string]result{}}
	list := make([]DKIM, 0, len(signatures))
	for _, s := range signatures {
		list = append(list, s.verifyDKIM(header, bodies, keys, now))
	}
	if broken != nil {
		return list, Chain{Result: Fail, Reason: broken.Error()}, nil
	}
	return list, verifyChain(sets, header, bodies, keys, now), nil
}

func verifyChain(sets []set, header message.Header, bodies bodies, keys *keys, now time.Time) Chain {
	if len(sets) == 0 {
		return Chain{Result: None}
	}
	chain := Chain{Result: Pass}
	for _, s := range sets {
		chain.Sets = append(chain.Sets, Set{Sealer: s.seal.tags["d"], Results: s.results})
	}

	// The last server signed the message as it came here. The signatures of the ones before
	// it may be broken: that is what forwarding does.
	last := sets[len(sets)-1].signature
	err := errors.New("the list of signed fields is not valid")
	if !slices.Contains(last.names(), "arc-seal") {
		err = last.verifyMessage(header, bodies, keys, now)
	}
	if err != nil {
		err = fmt.Errorf("the last message signature: %w", err)
	}
	for i := len(sets) - 1; i >= 0 && (err == nil || errors.Is(err, errDNS)); i-- {
		if e := verifySeal(sets[:i+1], keys); e != nil && (err == nil || !errors.Is(e, errDNS)) {
			err = e
		}
	}
	switch {
	case errors.Is(err, errDNS):
		chain.Result, chain.Reason = TempError, err.Error()
	case err != nil:
		return Chain{Result: Fail, Reason: err.Error()}
	}
	return chain
}

// set is the three fields of one server.
type set struct {
	results   string
	resultRaw []byte
	signature *signature // ARC-Message-Signature
	seal      *signature // ARC-Seal
}

// signature is an ARC-Message-Signature or an ARC-Seal.
type signature struct {
	raw  []byte
	tags map[string]string
}

// collect gives the sets in order, and checks that the chain is complete: every number
// from 1 up has the three fields once, and every server found the chain before it good.
func collect(header message.Header) ([]set, error) {
	found := map[int]*set{}
	for _, f := range header {
		name := strings.ToLower(f.Name)
		if name != "arc-seal" && name != "arc-message-signature" && name != "arc-authentication-results" {
			continue
		}
		var number string
		var tags map[string]string
		if name == "arc-authentication-results" {
			first, _, _ := strings.Cut(f.Value(), ";")
			key, value, _ := strings.Cut(first, "=")
			if !strings.EqualFold(strings.TrimSpace(key), "i") {
				return nil, fmt.Errorf("%s without a number", f.Name)
			}
			number = strings.TrimSpace(value)
		} else {
			var err error
			if tags, err = parseTags(string(f.Raw[bytes.IndexByte(f.Raw, ':')+1:])); err != nil {
				return nil, fmt.Errorf("%s: %w", f.Name, err)
			}
			number = tags["i"]
		}
		i, err := strconv.Atoi(number)
		if err != nil || i < 1 || i > maxInstance {
			return nil, fmt.Errorf("%s with number %.10q", f.Name, number)
		}
		s := found[i]
		if s == nil {
			s = &set{}
			found[i] = s
		}
		var double bool
		switch name {
		case "arc-seal":
			double, s.seal = s.seal != nil, &signature{f.Raw, tags}
		case "arc-message-signature":
			double, s.signature = s.signature != nil, &signature{f.Raw, tags}
		default:
			double = s.resultRaw != nil
			_, s.results, _ = strings.Cut(f.Value(), ";")
			s.results, s.resultRaw = strings.TrimSpace(s.results), f.Raw
		}
		if double {
			return nil, fmt.Errorf("set %d has two %s", i, f.Name)
		}
	}
	sets := make([]set, 0, len(found))
	for i := 1; i <= len(found); i++ {
		s := found[i]
		if s == nil || s.seal == nil || s.signature == nil || s.resultRaw == nil {
			return nil, fmt.Errorf("set %d is not complete", i)
		}
		want := Pass
		if i == 1 {
			want = None
		}
		if cv := strings.ToLower(s.seal.tags["cv"]); cv != want {
			return nil, fmt.Errorf("the seal of set %d says the chain was %.10q", i, cv)
		}
		if _, ok := s.seal.tags["h"]; ok {
			return nil, fmt.Errorf("the seal of set %d has a list of fields", i)
		}
		sets = append(sets, *s)
	}
	return sets, nil
}

// parseTags reads name=value pairs separated by semicolons (RFC 6376, 3.2).
func parseTags(s string) (map[string]string, error) {
	tags := map[string]string{}
	for part := range strings.SplitSeq(s, ";") {
		if part = strings.TrimSpace(part); part == "" {
			continue
		}
		name, value, ok := strings.Cut(part, "=")
		name = strings.TrimSpace(name)
		if _, double := tags[name]; !ok || name == "" || double {
			return nil, errors.New("malformed tags")
		}
		tags[name] = strings.TrimSpace(value)
	}
	return tags, nil
}

// withoutSpace is for base64 and lists, which may be folded anywhere.
func withoutSpace(s string) string { return strings.Join(strings.Fields(s), "") }

// canonicalization gives the forms of the header and the body in c=.
func (s *signature) canonicalization() (header, body string) {
	c, ok := s.tags["c"]
	if !ok {
		return "simple", "simple"
	}
	header, body, ok = strings.Cut(strings.ToLower(withoutSpace(c)), "/")
	if !ok {
		body = "simple"
	}
	return header, body
}

// names gives the signed fields in h=.
func (s *signature) names() []string {
	return strings.Split(strings.ToLower(withoutSpace(s.tags["h"])), ":")
}

// bodies are the hashes of a body by form: simple and relaxed.
type bodies map[string]hashed

type hashed struct {
	sum  []byte
	size int64
}

// hashBody reads a body once, in the forms that the signatures ask for.
func hashBody(body io.Reader, signatures []*signature) (bodies, error) {
	writers := map[string]*bodyWriter{}
	var all []io.Writer
	for _, s := range signatures {
		_, form := s.canonicalization()
		if writers[form] == nil && (form == "simple" || form == "relaxed") {
			writers[form] = &bodyWriter{h: sha256.New(), relaxed: form == "relaxed"}
			all = append(all, writers[form])
		}
	}
	if len(all) == 0 {
		return nil, nil
	}
	if _, err := io.Copy(io.MultiWriter(all...), body); err != nil {
		return nil, err
	}
	found := bodies{}
	for form, w := range writers {
		w.end()
		found[form] = hashed{w.h.Sum(nil), w.size}
	}
	return found, nil
}

// verifyMessage checks a signature over the header and the body.
func (s *signature) verifyMessage(header message.Header, bodies bodies, keys *keys, now time.Time) error {
	form, bodyForm := s.canonicalization()
	body, ok := bodies[bodyForm]
	if form != "simple" && form != "relaxed" || !ok {
		return fmt.Errorf("unknown canonicalization %.20q", s.tags["c"])
	}
	// With l= anybody can add text below what was signed, unless it is all of the body.
	if l, ok := s.tags["l"]; ok {
		if size, err := strconv.ParseInt(l, 10, 64); err != nil || size != body.size {
			return mismatch("only a part of the body is signed")
		}
	}
	if x, ok := s.tags["x"]; ok {
		if expires, err := strconv.ParseInt(x, 10, 64); err != nil || now.Unix() > expires {
			return errors.New("the signature has expired")
		}
	}
	want, err := base64.StdEncoding.DecodeString(withoutSpace(s.tags["bh"]))
	if err != nil {
		return errors.New("malformed hash of the body")
	}
	if subtle.ConstantTimeCompare(want, body.sum) != 1 {
		return mismatch("the body was changed")
	}
	digest, err := s.messageDigest(header)
	if err != nil {
		return err
	}
	return s.verify(digest, keys)
}

// messageDigest is the hash that a signature over the fields in h= signs.
func (s *signature) messageDigest(header message.Header) ([]byte, error) {
	canonical := relaxed
	if form, _ := s.canonicalization(); form == "simple" {
		canonical = func(raw []byte) []byte { return raw }
	}
	signed := sha256.New()
	names := s.names()
	if !slices.Contains(names, "from") {
		return nil, errors.New("From is not signed")
	}
	// A name that is in the list twice is the field and the one above it.
	fields := map[string][][]byte{}
	for _, f := range header {
		name := strings.ToLower(f.Name)
		fields[name] = append(fields[name], f.Raw)
	}
	for _, name := range names {
		if left := fields[name]; len(left) > 0 {
			signed.Write(canonical(left[len(left)-1]))
			fields[name] = left[:len(left)-1]
		}
	}
	signed.Write(bytes.TrimSuffix(canonical(withoutValue(s.raw)), []byte("\r\n")))
	return signed.Sum(nil), nil
}

// verifySeal checks the seal of the last of the sets.
func verifySeal(sets []set, keys *keys) error {
	if err := sets[len(sets)-1].seal.verify(sealDigest(sets), keys); err != nil {
		return fmt.Errorf("the seal of set %d: %w", len(sets), err)
	}
	return nil
}

// sealDigest gives the hash that the seal of the last set is over: all sets up to it.
func sealDigest(sets []set) []byte {
	signed := sha256.New()
	last := len(sets) - 1
	for i, s := range sets {
		signed.Write(relaxed(s.resultRaw))
		signed.Write(relaxed(s.signature.raw))
		if i < last {
			signed.Write(relaxed(s.seal.raw))
		}
	}
	signed.Write(bytes.TrimSuffix(relaxed(withoutValue(sets[last].seal.raw)), []byte("\r\n")))
	return signed.Sum(nil)
}

func (s *signature) verify(digest []byte, keys *keys) error {
	value, err := base64.StdEncoding.DecodeString(withoutSpace(s.tags["b"]))
	if err != nil || len(value) == 0 {
		return errors.New("malformed signature")
	}
	if s.tags["d"] == "" || s.tags["s"] == "" {
		return errors.New("no domain or selector")
	}
	key, err := keys.get(s.tags["s"] + "._domainkey." + s.tags["d"])
	if err != nil {
		return err
	}
	valid := false
	switch algorithm := strings.ToLower(s.tags["a"]); public := key.public.(type) {
	case *rsa.PublicKey:
		valid = algorithm == "rsa-sha256" && rsa.VerifyPKCS1v15(public, crypto.SHA256, digest, value) == nil
	case ed25519.PublicKey:
		valid = algorithm == "ed25519-sha256" && ed25519.Verify(public, digest, value)
	}
	if !valid {
		return mismatch("not signed with the key of " + s.tags["d"])
	}
	return nil
}

// keys looks up public keys, each one once: a server often has two signatures in a chain.
type keys struct {
	ctx    context.Context
	lookup LookupTXT
	known  map[string]result
}

type result struct {
	key publicKey
	err error
}

// publicKey is a key in DNS.
type publicKey struct {
	// public is a *rsa.PublicKey or an ed25519.PublicKey.
	public any
	// strict: i= must have the domain itself, and not one below it (t=s).
	strict bool
}

func (k *keys) get(name string) (publicKey, error) {
	r, ok := k.known[name]
	if !ok {
		r.key, r.err = k.fetch(name)
		k.known[name] = r
	}
	return r.key, r.err
}

func (k *keys) fetch(name string) (publicKey, error) {
	records, err := k.lookup(k.ctx, name)
	if err != nil {
		var dns *net.DNSError
		if errors.As(err, &dns) && dns.IsNotFound {
			return publicKey{}, errors.New("there is no key")
		}
		return publicKey{}, fmt.Errorf("%w: %s", errDNS, name)
	}
	// Something else can be there too, such as a record for all names of the domain.
	var found []map[string]string
	for _, record := range records {
		tags, err := parseTags(record)
		if err != nil && len(records) == 1 {
			return publicKey{}, fmt.Errorf("the key: %w", err)
		}
		if _, ok := tags["p"]; ok {
			found = append(found, tags)
		}
	}
	if len(found) != 1 {
		return publicKey{}, errors.New("there is not one key")
	}
	return parseKey(found[0])
}

// The sizes of RSA keys that count: a shorter one can be broken (RFC 8301), and a longer one
// costs too much time.
const minKeyBits, maxKeyBits = 1024, 8192

// parseKey reads the tags of a key record (RFC 6376, 3.6.1).
func parseKey(tags map[string]string) (publicKey, error) {
	fail := func(text string) (publicKey, error) { return publicKey{}, errors.New(text) }
	list := func(name string) []string { return strings.Split(strings.ToLower(withoutSpace(tags[name])), ":") }
	if v, ok := tags["v"]; ok && v != "DKIM1" {
		return fail("the key has another version")
	}
	if _, ok := tags["h"]; ok && !slices.Contains(list("h"), "sha256") {
		return fail("the key is not for sha256")
	}
	if _, ok := tags["s"]; ok && !slices.Contains(list("s"), "*") && !slices.Contains(list("s"), "email") {
		return fail("the key is not for mail")
	}
	der, err := base64.StdEncoding.DecodeString(withoutSpace(tags["p"]))
	if err != nil {
		return fail("the key is malformed")
	}
	if len(der) == 0 {
		return fail("the key was revoked")
	}
	key := publicKey{strict: slices.Contains(list("t"), "s")}
	switch strings.ToLower(tags["k"]) {
	case "", "rsa":
		if key.public, err = x509.ParsePKIXPublicKey(der); err != nil {
			if key.public, err = x509.ParsePKCS1PublicKey(der); err != nil {
				return fail("the key is malformed")
			}
		}
		public, ok := key.public.(*rsa.PublicKey)
		if !ok {
			return fail("the key is not an RSA key")
		}
		if bits := public.N.BitLen(); bits < minKeyBits || bits > maxKeyBits {
			return fail("the key is too short or too long")
		}
	case "ed25519":
		if len(der) != ed25519.PublicKeySize {
			return fail("the key is malformed")
		}
		key.public = ed25519.PublicKey(der)
	default:
		return fail("the key is of an unknown kind")
	}
	return key, nil
}

// relaxed gives a field in the relaxed form (RFC 6376, 3.4.2), with its CRLF.
func relaxed(raw []byte) []byte {
	name, value, _ := bytes.Cut(raw, []byte(":"))
	out := append(bytes.ToLower(bytes.TrimRight(name, " \t")), ':')
	for i, word := range bytes.FieldsFunc(value, func(r rune) bool { return r == ' ' || r == '\t' || r == '\r' || r == '\n' }) {
		if i > 0 {
			out = append(out, ' ')
		}
		out = append(out, word...)
	}
	return append(out, "\r\n"...)
}

// withoutValue empties b= in a signature: that is how it was when it was signed.
func withoutValue(raw []byte) []byte {
	raw = bytes.TrimSuffix(raw, []byte("\r\n"))
	colon := bytes.IndexByte(raw, ':') + 1
	out := slices.Clone(raw[:colon])
	for i, part := range bytes.Split(raw[colon:], []byte(";")) {
		if i > 0 {
			out = append(out, ';')
		}
		if name, _, ok := bytes.Cut(part, []byte("=")); ok && string(bytes.TrimSpace(name)) == "b" {
			part = part[:len(name)+1]
		}
		out = append(out, part...)
	}
	return append(out, "\r\n"...)
}

// bodyWriter gives the hash of a body in the simple or the relaxed form (RFC 6376, 3.4.3
// and 3.4.4): without the empty lines at the end, and in the relaxed form also without
// spaces at the end of a line and with one space for several.
type bodyWriter struct {
	h       hash.Hash
	relaxed bool
	out     []byte
	size    int64
	lines   int  // line ends that are not written yet
	space   bool // a space that is not written yet
	inLine  bool // the last part stopped in a line
	content bool
}

func (w *bodyWriter) Write(p []byte) (int, error) {
	size := len(p)
	// A line that is whole here and needs no change goes at once. That is nearly all of them.
	for {
		n := bytes.IndexByte(p, '\n') + 1
		if n == 0 || w.inLine {
			// The rest of a line that started in an earlier part, or the start of one.
			if n == 0 {
				n = len(p)
			}
			w.bytes(p[:n])
		} else if line := bytes.TrimSuffix(p[:n-1], []byte("\r")); len(line) == 0 {
			w.lines++
		} else if !w.relaxed || line[len(line)-1] != ' ' && bytes.IndexByte(line, '\t') < 0 && !bytes.Contains(line, []byte("  ")) {
			w.ends()
			w.out = append(w.out, line...)
			w.content = true
			w.lines = 1
		} else {
			w.bytes(p[:n])
		}
		if len(w.out) > 8<<10 {
			w.flush()
		}
		if p = p[n:]; len(p) == 0 {
			return size, nil
		}
	}
}

// ends writes the line ends from before something that is not one.
func (w *bodyWriter) ends() {
	for ; w.lines > 0; w.lines-- {
		w.out = append(w.out, '\r', '\n')
	}
}

// bytes takes a part of a line, at most up to its end.
func (w *bodyWriter) bytes(p []byte) {
	for _, c := range p {
		switch {
		case c == '\r':
			// Every CR has its LF: the message was normalized.
		case c == '\n':
			w.lines++
			w.space = false
		case w.relaxed && (c == ' ' || c == '\t'):
			w.space = true
		default:
			w.ends()
			if w.space {
				w.out = append(w.out, ' ')
				w.space = false
			}
			w.out = append(w.out, c)
			w.content = true
		}
	}
	if len(p) > 0 {
		w.inLine = p[len(p)-1] != '\n'
	}
}

func (w *bodyWriter) flush() {
	w.h.Write(w.out)
	w.size += int64(len(w.out))
	w.out = w.out[:0]
}

func (w *bodyWriter) end() {
	if w.content || !w.relaxed {
		w.out = append(w.out, '\r', '\n')
	}
	w.flush()
}
