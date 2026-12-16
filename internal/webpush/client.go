// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

package webpush

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// MaxURL is the length of the longest URL that a device can have.
const MaxURL = 2048

// timeout is how long a push service can take for one message.
const timeout = 10 * time.Second

// ErrGone: the push service does not know the device any more.
var ErrGone = errors.New("the device is gone")

// RefusedError is an answer of a push service that is not yes.
type RefusedError struct {
	Status int
	// After is how long the push service wants to be left alone, or 0 when it does not say.
	After time.Duration
	// Reason is the start of what it said.
	Reason string
}

func (e *RefusedError) Error() string {
	return strings.TrimSpace(fmt.Sprintf("the push service answered %d %s", e.Status, e.Reason))
}

// Message is what a device gets.
type Message struct {
	Content []byte
	// Keep is how long the push service keeps it for a device that is off.
	Keep time.Duration
	// Urgent is for what can wake up a device that sleeps.
	Urgent bool
	// Topic, when there is one: this message comes in the place of one with the same topic that the
	// device did not get yet. It has at most 32 letters, digits, - and _.
	Topic string
}

// Options is what a Client works with.
type Options struct {
	Key *Key
	// Contact is a URL of this server for the people of a push service. It can be empty.
	Contact string
	// Dial and Roots are for tests. Without Dial only public addresses are called.
	Dial  func(ctx context.Context, network, address string) (net.Conn, error)
	Roots *x509.CertPool
}

// Client sends messages to push services. It is safe for use by many at once.
type Client struct {
	key     *Key
	contact string
	http    *http.Client
}

// New makes a Client.
func New(o Options) *Client {
	dial := o.Dial
	if dial == nil {
		dial = (&net.Dialer{Timeout: timeout, Control: onlyPublic}).DialContext
	}
	return &Client{key: o.Key, contact: o.Contact, http: &http.Client{
		Timeout: timeout,
		// There is no proxy here, because onlyPublic would only see the address of that.
		Transport: &http.Transport{
			DialContext: dial, TLSClientConfig: &tls.Config{RootCAs: o.Roots}, ForceAttemptHTTP2: true,
			TLSHandshakeTimeout: timeout, MaxResponseHeaderBytes: 64 << 10, MaxIdleConns: 100, MaxIdleConnsPerHost: 10, IdleConnTimeout: 2 * time.Minute,
		},
		// It could lead anywhere.
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}}
}

// CheckURL tells what is wrong with the URL of a device. A client gives it and the server calls it,
// so it can only be what a push service on the internet has.
func CheckURL(text string) error {
	_, err := parseURL(text)
	return err
}

func parseURL(text string) (*url.URL, error) {
	if len(text) > MaxURL {
		return nil, fmt.Errorf("it is longer than %d characters", MaxURL)
	}
	for _, c := range []byte(text) {
		if c <= ' ' || c >= 0x7f {
			return nil, errors.New("it can only have the characters of a URL")
		}
	}
	u, err := url.Parse(text)
	if err != nil || u.Scheme != "https" || u.Host == "" {
		return nil, errors.New("it must be a URL that starts with https://")
	}
	if u.User != nil || u.Fragment != "" {
		return nil, errors.New("it cannot have a name, a password or a #")
	}
	if port := u.Port(); port != "" && port != "443" {
		return nil, errors.New("it must be on port 443")
	}
	host := u.Hostname()
	if _, err := netip.ParseAddr(host); err == nil || !strings.Contains(strings.Trim(host, "."), ".") {
		return nil, errors.New("its server must have a name on the internet")
	}
	return u, nil
}

// Host gives the name of the server in a URL, for a log: the rest of it is a secret of the device.
func Host(text string) string {
	if u, err := url.Parse(text); err == nil {
		return u.Hostname()
	}
	return ""
}

// Send gives a message to the push service of a device. It returns ErrGone when that does not know
// the device any more, and a *RefusedError when it answers something else that is not yes.
func (c *Client) Send(ctx context.Context, to string, keys Keys, m Message) error {
	u, err := parseURL(to)
	if err != nil {
		return err
	}
	body := m.Content
	if len(keys.Public) > 0 {
		if body, err = encrypt(body, keys); err != nil {
			return err
		}
	}
	r, err := http.NewRequestWithContext(ctx, http.MethodPost, to, bytes.NewReader(body))
	if err != nil {
		return withoutURL(err)
	}
	authorization, err := c.key.authorization("https://"+strings.ToLower(u.Hostname()), c.contact, time.Now())
	if err != nil {
		return err
	}
	r.Header.Set("Authorization", authorization)
	r.Header.Set("Content-Type", "application/json")
	if len(keys.Public) > 0 {
		r.Header.Set("Content-Encoding", "aes128gcm")
	}
	r.Header.Set("TTL", strconv.Itoa(int(max(0, m.Keep).Seconds())))
	if m.Urgent {
		r.Header.Set("Urgency", "high")
	}
	if m.Topic != "" {
		r.Header.Set("Topic", m.Topic)
	}
	r.Header.Set("User-Agent", "Misiv server")
	res, err := c.http.Do(r)
	if err != nil {
		return withoutURL(err)
	}
	defer res.Body.Close()
	reason, _ := io.ReadAll(io.LimitReader(res.Body, 200))
	switch {
	case res.StatusCode >= 200 && res.StatusCode < 300:
		return nil
	case res.StatusCode == http.StatusNotFound || res.StatusCode == http.StatusGone:
		return ErrGone
	}
	return &RefusedError{Status: res.StatusCode, After: retryAfter(res.Header.Get("Retry-After"), time.Now()), Reason: string(reason)}
}

// withoutURL takes the URL from an error of net/http: whoever has it can send to the device.
func withoutURL(err error) error {
	var known *url.Error
	if errors.As(err, &known) {
		return known.Err
	}
	return err
}

func retryAfter(header string, now time.Time) time.Duration {
	if seconds, err := strconv.ParseUint(header, 10, 31); err == nil {
		return time.Duration(seconds) * time.Second
	}
	if at, err := http.ParseTime(header); err == nil {
		return max(0, at.Sub(now))
	}
	return 0
}

// onlyPublic keeps the server from calling a machine in its own network for somebody. It looks at
// the address that is really called, after the name was looked up.
func onlyPublic(_, address string, _ syscall.RawConn) error {
	to, err := netip.ParseAddrPort(address)
	if err != nil {
		return err
	}
	if !public(to.Addr()) {
		return fmt.Errorf("%s is not a public address", to.Addr())
	}
	return nil
}

// notPublic are the ranges that are not of one machine on the internet (the registries of IANA for
// special purposes). Those of IPv6 are the ones in 2000::/3, because nothing outside that is public.
var notPublic = func() (list []netip.Prefix) {
	for _, text := range []string{
		"0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12", "192.0.0.0/24", "192.0.2.0/24",
		"192.88.99.0/24", "192.168.0.0/16", "198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24", "224.0.0.0/3",
		// 2002::/16 and a part of 2001::/23 lead to an address of IPv4.
		"2001::/23", "2001:db8::/32", "3fff::/20", "2002::/16",
	} {
		list = append(list, netip.MustParsePrefix(text))
	}
	return list
}()

var publicIPv6 = netip.MustParsePrefix("2000::/3")

func public(ip netip.Addr) bool {
	ip = ip.Unmap().WithZone("")
	if !ip.Is4() && !publicIPv6.Contains(ip) {
		return false
	}
	for _, p := range notPublic {
		if p.Contains(ip) {
			return false
		}
	}
	return true
}
