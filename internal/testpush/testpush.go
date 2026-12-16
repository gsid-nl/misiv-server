// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

// Package testpush is a push service with a device behind it, for tests. It reads what comes in as
// a browser does, and fails the test when that is not right.
package testpush

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"regexp"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gsid-nl/misiv-server/internal/testcert"
)

// Name is the name of the push service.
const Name = "push.example.com"

// Service is a push service.
type Service struct {
	t       testing.TB
	address string
	key     *ecdh.PrivateKey
	secret  []byte
	answer  atomic.Int32
	// Roots and Dial are for a client, so that it gets here.
	Roots *x509.CertPool
	// Received has every message that came in, also one that was refused.
	Received chan Message
}

// Message is what the device gets.
type Message struct {
	Path      string
	Header    http.Header
	Content   string
	Encrypted bool
	// Key is the public key that the message is signed with, and Claims what was signed.
	Key    string
	Claims struct {
		Aud, Sub string
		Exp      int64
	}
}

// New starts a push service.
func New(t testing.TB) *Service {
	t.Helper()
	cert, key := testcert.Write(t, t.TempDir(), Name)
	pair, err := tls.LoadX509KeyPair(cert, key)
	if err != nil {
		t.Fatal(err)
	}
	root, err := os.ReadFile(cert)
	if err != nil {
		t.Fatal(err)
	}
	s := &Service{t: t, Roots: x509.NewCertPool(), secret: make([]byte, 16), Received: make(chan Message, 100)}
	s.Roots.AppendCertsFromPEM(root)
	rand.Read(s.secret)
	if s.key, err = ecdh.P256().GenerateKey(rand.Reader); err != nil {
		t.Fatal(err)
	}
	s.Answer(http.StatusCreated)
	server := httptest.NewUnstartedServer(s)
	server.TLS = &tls.Config{Certificates: []tls.Certificate{pair}}
	server.EnableHTTP2 = true
	server.StartTLS()
	t.Cleanup(server.Close)
	s.address = server.Listener.Addr().String()
	return s
}

// Dial calls the push service by its own name, and nothing else.
func (s *Service) Dial(ctx context.Context, network, address string) (net.Conn, error) {
	if !strings.EqualFold(address, Name+":443") {
		return nil, fmt.Errorf("%s is called", address)
	}
	return new(net.Dialer).DialContext(ctx, network, s.address)
}

// Answer sets the status that the push service answers with.
func (s *Service) Answer(status int) { s.answer.Store(int32(status)) }

// Keys gives the keys of the device as a browser does.
func (s *Service) Keys() (p256dh, auth string) {
	return encode(s.key.PublicKey().Bytes()), encode(s.secret)
}

// Next waits for a message.
func (s *Service) Next() Message {
	s.t.Helper()
	select {
	case m := <-s.Received:
		return m
	case <-time.After(10 * time.Second):
		s.t.Fatal("no push message")
		return Message{}
	}
}

// ServeHTTP takes a message.
func (s *Service) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	body, err := io.ReadAll(r.Body)
	if err != nil {
		s.t.Errorf("reading a push message: %v", err)
	}
	m := Message{Path: r.URL.RequestURI(), Header: r.Header, Content: string(body), Encrypted: r.Header.Get("Content-Encoding") == "aes128gcm"}
	if m.Encrypted {
		if m.Content, err = Decrypt(body, s.key, s.secret); err != nil {
			s.t.Errorf("reading a push message: %v", err)
		}
	}
	if err := m.verify(r.Header.Get("Authorization")); err != nil {
		s.t.Errorf("the signature of a push message: %v", err)
	}
	if r.Method != http.MethodPost || r.Header.Get("TTL") == "" || r.Header.Get("Content-Type") != "application/json" {
		s.t.Errorf("%s with %v is not a push message", r.Method, r.Header)
	}
	// Who gets the message may set the answer to the next one at once.
	answer := int(s.answer.Load())
	s.Received <- m
	w.WriteHeader(answer)
}

var authorization = regexp.MustCompile(`^vapid t=([\w-]+\.[\w-]+)\.([\w-]+), k=([\w-]+)$`)

func (m *Message) verify(header string) error {
	parts := authorization.FindStringSubmatch(header)
	if parts == nil {
		return fmt.Errorf("%q is not for VAPID", header)
	}
	signed, signature := parts[1], decode(parts[2])
	m.Key = parts[3]
	key, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), decode(m.Key))
	if err != nil {
		return err
	}
	sum := sha256.Sum256([]byte(signed))
	if len(signature) != 64 || !ecdsa.Verify(key, sum[:], new(big.Int).SetBytes(signature[:32]), new(big.Int).SetBytes(signature[32:])) {
		return errors.New("it is not of this key")
	}
	_, claims, _ := strings.Cut(signed, ".")
	if err := json.Unmarshal(decode(claims), &m.Claims); err != nil {
		return err
	}
	if left := time.Until(time.Unix(m.Claims.Exp, 0)); m.Claims.Aud != "https://"+Name || left <= 0 || left > 24*time.Hour {
		return fmt.Errorf("the claims %+v are not right", m.Claims)
	}
	return nil
}

// Decrypt reads a message as a browser does (RFC 8291).
func Decrypt(body []byte, key *ecdh.PrivateKey, secret []byte) (string, error) {
	if len(body) < 86+17 || body[20] != 65 || int(binary.BigEndian.Uint32(body[16:20])) < len(body)-86 {
		return "", fmt.Errorf("%d bytes do not start with the right header", len(body))
	}
	sender, err := ecdh.P256().NewPublicKey(body[21:86])
	if err != nil {
		return "", err
	}
	shared, err := key.ECDH(sender)
	if err != nil {
		return "", err
	}
	derive := func(secret, salt []byte, info string, length int) []byte {
		out, err := hkdf.Key(sha256.New, secret, salt, info, length)
		if err != nil {
			panic(err)
		}
		return out
	}
	ikm := derive(shared, secret, "WebPush: info\x00"+string(key.PublicKey().Bytes())+string(sender.Bytes()), 32)
	block, err := aes.NewCipher(derive(ikm, body[:16], "Content-Encoding: aes128gcm\x00", 16))
	if err != nil {
		return "", err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}
	plain, err := gcm.Open(nil, derive(ikm, body[:16], "Content-Encoding: nonce\x00", 12), body[86:], nil)
	if err != nil {
		return "", err
	}
	content, ok := strings.CutSuffix(strings.TrimRight(string(plain), "\x00"), "\x02")
	if !ok {
		return "", errors.New("the content has no end")
	}
	return content, nil
}

func encode(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

func decode(s string) []byte {
	b, err := base64.RawURLEncoding.DecodeString(s)
	if err != nil {
		return nil
	}
	return b
}
