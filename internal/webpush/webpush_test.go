// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

package webpush

import (
	"context"
	"crypto/ecdh"
	"errors"
	"net/http"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/gsid-nl/misiv-server/internal/testpush"
)

// The example of RFC 8291, section 5.
func TestEncrypt(t *testing.T) {
	key := func(text string) *ecdh.PrivateKey {
		b, err := decode(text)
		if err != nil {
			t.Fatal(err)
		}
		k, err := ecdh.P256().NewPrivateKey(b)
		if err != nil {
			t.Fatal(err)
		}
		return k
	}
	const want = "DGv6ra1nlYgDCS1FRnbzlwAAEABBBP4z9KsN6nGRTbVYI_c7VJSPQTBtkgcy27mlmlMoZIIgDll6e3vCYLocInmYWAmS6TlzAC8wEqKK6PBru3jl7A_yl95bQpu6cVPT" +
		"pK4Mqgkf1CXztLVBSt2Ks3oZwbuwXPXLWyouBWLVWGNWQexSgSxsj_Qulcy4a-fN"
	const content = "When I grow up, I want to be a watermelon"
	keys, err := ParseKeys("BCVxsr7N_eNgVRqvHtD0zTZsEc6-VV-JvLexhqUzORcxaOzi6-AYWXvTBHm4bjyPjs7Vd8pZGH6SRpkNtoIAiw4", "BTBZMqHH6r4Tts7J_aSIgg==")
	if err != nil {
		t.Fatal(err)
	}
	all, _ := decode(want)
	got, err := encryptFrom([]byte(content), keys, key("yfWPiYE-n46HLnH0KqZOF1fJJU3MYrct3AELtAQ-oRw"), all[:16])
	if err != nil || encode(got) != want {
		t.Fatalf("got %s, %v", encode(got), err)
	}
	if got, err = encrypt([]byte(content), keys); err != nil {
		t.Fatal(err)
	}
	if text, err := testpush.Decrypt(got, key("q1dXpw3UpT5VOmu_cf_v6ih07Aems3njxI-JWgLcM94"), keys.Secret); err != nil || text != content {
		t.Errorf("the device reads %q, %v", text, err)
	}
	if got, err = encrypt(make([]byte, maxContent), keys); err != nil || len(got) != recordSize {
		t.Errorf("the longest message has %d bytes, %v", len(got), err)
	}
	if _, err := encrypt(make([]byte, maxContent+1), keys); err == nil {
		t.Error("a message that is too long is sent")
	}
	for _, wrong := range [][2]string{
		{"", "BTBZMqHH6r4Tts7J_aSIgg"},
		{"BCVxsr7N_eNgVRqvHtD0zTZsEc6-VV-JvLexhqUzORcxaOzi6-AYWXvTBHm4bjyPjs7Vd8pZGH6SRpkNtoIAiA4", "BTBZMqHH6r4Tts7J_aSIgg"},
		{encode(keys.Public), "BTBZMqHH6r4Tts7J_aSI"},
		{encode(keys.Public), "?"},
	} {
		if _, err := ParseKeys(wrong[0], wrong[1]); err == nil {
			t.Errorf("keys %q are right", wrong)
		}
	}
}

func newClient(t *testing.T, service *testpush.Service) *Client {
	t.Helper()
	b, err := NewKey()
	if err != nil {
		t.Fatal(err)
	}
	key, err := ParseKey(b)
	if err != nil {
		t.Fatal(err)
	}
	return New(Options{Key: key, Contact: "https://mail.example.com", Dial: service.Dial, Roots: service.Roots})
}

func TestSend(t *testing.T) {
	service := testpush.New(t)
	c := newClient(t, service)
	p256dh, auth := service.Keys()
	keys, err := ParseKeys(p256dh, auth)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	const to = "https://push.example.com/to/the?device=1"
	if err := c.Send(ctx, to, keys, Message{Content: []byte("hello"), Keep: time.Hour, Urgent: true, Topic: "state"}); err != nil {
		t.Fatal(err)
	}
	m := service.Next()
	if !m.Encrypted || m.Content != "hello" || m.Path != "/to/the?device=1" || m.Key != c.key.Public() || m.Claims.Sub != "https://mail.example.com" ||
		m.Header.Get("TTL") != "3600" || m.Header.Get("Urgency") != "high" || m.Header.Get("Topic") != "state" {
		t.Errorf("got %+v", m)
	}
	if err := c.Send(ctx, "https://PUSH.example.com:443/plain", Keys{}, Message{Content: []byte("{}")}); err != nil {
		t.Fatal(err)
	}
	if again := service.Next(); again.Encrypted || again.Content != "{}" || again.Header.Get("TTL") != "0" || again.Header.Get("Authorization") != m.Header.Get("Authorization") {
		t.Errorf("got %+v", again)
	}

	for _, status := range []int{404, 410} {
		service.Answer(status)
		if err := c.Send(ctx, to, keys, Message{}); !errors.Is(err, ErrGone) {
			t.Errorf("after %d: %v", status, err)
		}
	}
	for _, status := range []int{307, 403, 429, 500} {
		service.Answer(status)
		var refused *RefusedError
		if err := c.Send(ctx, to, keys, Message{}); !errors.As(err, &refused) || refused.Status != status {
			t.Errorf("after %d: %v", status, err)
		}
	}
	if err := c.Send(ctx, "https://other.example.com/secret", keys, Message{}); err == nil || strings.Contains(err.Error(), "secret") {
		t.Errorf("the error is %v", err)
	}
}

// The server does not call its own network, whatever the name of the push service leads to.
func TestOnlyPublic(t *testing.T) {
	service := testpush.New(t)
	c := newClient(t, service)
	c.http.Transport.(*http.Transport).DialContext = New(Options{}).http.Transport.(*http.Transport).DialContext
	if err := c.Send(context.Background(), "https://localhost.localdomain/", Keys{}, Message{}); err == nil {
		t.Error("localhost is called")
	}
	for _, address := range []string{"127.0.0.1:443", "[::1]:443", "[::ffff:10.0.0.1]:443", "[fe80::1%eth0]:443", "nonsense"} {
		if onlyPublic("tcp", address, nil) == nil {
			t.Errorf("%s is called", address)
		}
	}
	for address, want := range map[string]bool{
		"8.8.8.8": true, "9.255.255.255": true, "172.15.0.1": true, "172.32.0.1": true, "192.169.0.1": true, "100.128.0.1": true, "223.255.255.255": true,
		"2a00:1450:4001::1": true, "2600::1": true, "::ffff:8.8.8.8": true, "2001:4860::1": true,
		"0.0.0.0": false, "10.1.2.3": false, "100.64.0.1": false, "127.1.2.3": false, "169.254.169.254": false, "172.16.0.1": false, "172.31.255.255": false,
		"192.168.1.1": false, "224.0.0.1": false, "255.255.255.255": false, "::": false, "::1": false, "fc00::1": false, "fe80::1": false, "ff02::1": false,
		"::ffff:192.168.1.1": false, "64:ff9b::a00:1": false, "2002:a00:1::": false, "2001::1": false, "2001:db8::1": false,
	} {
		if got := public(netip.MustParseAddr(address)); got != want {
			t.Errorf("%s is public: %v", address, got)
		}
	}
}

func TestCheckURL(t *testing.T) {
	for url, want := range map[string]bool{
		"https://fcm.googleapis.com/fcm/send/abc:def": true, "https://push.example.com:443/?a=b": true, "HTTPS://push.example.com": true,
		"http://push.example.com/": false, "https://push.example.com:8443/": false, "https://localhost/": false, "https://localhost./": false, "https://8.8.8.8/": false,
		"https://[2a00::1]/": false, "https://ada:secret@push.example.com/": false, "https://push.example.com/#a": false, "https://": false, "": false,
		"https://push.example.com/a b": false, "https://push.example.com/\r\nHost: a": false, "https://püsh.example.com/": false,
		"https://push.example.com/" + strings.Repeat("a", MaxURL): false,
	} {
		if err := CheckURL(url); (err == nil) != want {
			t.Errorf("%q: %v", url, err)
		}
	}
	if host := Host("https://push.example.com/secret"); host != "push.example.com" {
		t.Errorf("the host is %q", host)
	}
}

func TestRetryAfter(t *testing.T) {
	now := time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)
	for header, want := range map[string]time.Duration{
		"": 0, "120": 2 * time.Minute, "-5": 0, "Wed, 16 Dec 2026 12:01:00 GMT": time.Minute, "Wed, 16 Dec 2026 11:00:00 GMT": 0, "soon": 0,
	} {
		if got := retryAfter(header, now); got != want {
			t.Errorf("%q is %v", header, got)
		}
	}
}

func TestToken(t *testing.T) {
	service := testpush.New(t)
	k := newClient(t, service).key
	now := time.Now()
	first, err := k.authorization("https://push.example.com", "", now)
	if err != nil {
		t.Fatal(err)
	}
	for after, same := range map[time.Duration]bool{time.Hour: true, 11 * time.Hour: false} {
		k.tokens["https://push.example.com"] = token{strings.TrimPrefix(strings.Split(first, ",")[0], "vapid t="), now.Add(tokenTime)}
		if got, err := k.authorization("https://push.example.com", "", now.Add(after)); err != nil || (got == first) != same {
			t.Errorf("after %v it is the same: %v, %v", after, got == first, err)
		}
	}
	if _, err := ParseKey([]byte("short")); err == nil {
		t.Error("that is a key")
	}
}
