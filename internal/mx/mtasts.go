// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

package mx

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/gsid-nl/misiv-server/internal/store"
)

// Policies keeps what domains said about encryption, also when this server starts again.
type Policies interface {
	MTASTSPolicy(ctx context.Context, domain string) (id, policy string, err error)
	SaveMTASTSPolicy(ctx context.Context, domain, id, policy string, expires time.Time) error
}

const (
	// maxPolicy is the largest policy that is read, and maxPolicyAge the longest it is kept.
	maxPolicy    = 64 << 10
	maxPolicyAge = 366 * 24 * time.Hour
	// fetchAgain is how long after a failure a policy is fetched again.
	fetchAgain = 5 * time.Minute
)

// policy is an MTA-STS policy (RFC 8461, 3.2).
type policy struct {
	enforce bool
	hosts   []string
	maxAge  time.Duration
}

func parsePolicy(text string) (policy, error) {
	var p policy
	seen := map[string]string{}
	for line := range strings.Lines(text) {
		name, value, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		name, value = strings.TrimSpace(name), strings.TrimSpace(value)
		if name == "mx" {
			p.hosts = append(p.hosts, strings.ToLower(strings.TrimSuffix(value, ".")))
		} else if _, double := seen[name]; !double {
			seen[name] = value
		}
	}
	age, err := strconv.ParseUint(seen["max_age"], 10, 32)
	mode := seen["mode"]
	if seen["version"] != "STSv1" || err != nil || mode != "enforce" && mode != "testing" && mode != "none" || mode != "none" && len(p.hosts) == 0 {
		return policy{}, errors.New("the MTA-STS policy is not valid")
	}
	p.enforce, p.maxAge = mode == "enforce", min(time.Duration(age)*time.Second, maxPolicyAge)
	return p, nil
}

// allows tells whether a host may have the mail of the domain.
func (p policy) allows(host string) bool {
	for _, pattern := range p.hosts {
		if pattern == host {
			return true
		}
		if suffix, ok := strings.CutPrefix(pattern, "*"); ok && strings.HasPrefix(suffix, ".") {
			if first, ok := strings.CutSuffix(host, suffix); ok && first != "" && !strings.Contains(first, ".") {
				return true
			}
		}
	}
	return false
}

// sts finds the policies of domains.
type sts struct {
	dns   DNS
	known Policies
	fetch func(ctx context.Context, domain string) (string, error)

	mu     sync.Mutex
	failed map[string]time.Time
}

// policy gives the policy to follow for a domain; without one it is the zero policy. Only a
// database that does not answer is an error.
func (s *sts) policy(ctx context.Context, domain string) (policy, error) {
	id, text, err := s.known.MTASTSPolicy(ctx, domain)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		return policy{}, err
	}
	// The one that is known counts until it expires, whatever DNS says or does not say: who
	// wants to read the mail would hide the policy.
	known, _ := parsePolicy(text)
	records, err := s.dns.TXT(ctx, "_mta-sts."+domain)
	if err != nil {
		return known, nil
	}
	now := policyID(records)
	if now == "" || now == id || s.failedJustNow(domain) {
		return known, nil
	}
	text, err = s.fetch(ctx, domain)
	p := policy{}
	if err == nil {
		p, err = parsePolicy(text)
	}
	if err != nil {
		s.fail(domain)
		return known, nil
	}
	return p, s.known.SaveMTASTSPolicy(ctx, domain, now, text, time.Now().Add(p.maxAge))
}

func (s *sts) failedJustNow(domain string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return time.Since(s.failed[domain]) < fetchAgain
}

func (s *sts) fail(domain string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.failed == nil || len(s.failed) > 10_000 {
		s.failed = map[string]time.Time{}
	}
	s.failed[domain] = time.Now()
}

// policyID gives the id in the record at _mta-sts.<domain>, or nothing.
func policyID(records []string) string {
	id, found := "", 0
	for _, record := range records {
		version, rest, _ := strings.Cut(record, ";")
		if strings.ReplaceAll(version, " ", "") != "v=STSv1" {
			continue
		}
		found++
		for tag := range strings.SplitSeq(rest, ";") {
			if name, value, _ := strings.Cut(tag, "="); strings.TrimSpace(name) == "id" {
				id = strings.TrimSpace(value)
			}
		}
	}
	if found != 1 || len(id) > 32 {
		return ""
	}
	for _, c := range id {
		if (c < '0' || c > '9') && (c < 'a' || c > 'z') && (c < 'A' || c > 'Z') {
			return ""
		}
	}
	return id
}

var policyClient = &http.Client{
	Timeout: 30 * time.Second,
	Transport: &http.Transport{
		DialContext: (&net.Dialer{Timeout: 10 * time.Second, Control: func(_, address string, _ syscall.RawConn) error {
			// The domain of a recipient decides where this goes.
			to, err := netip.ParseAddrPort(address)
			if err != nil || !allowed(to.Addr()) || to.Addr().IsPrivate() {
				return fmt.Errorf("%s is not an address on the internet", address)
			}
			return nil
		}}).DialContext,
		TLSHandshakeTimeout: 10 * time.Second,
		DisableKeepAlives:   true,
	},
	CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
}

func fetchPolicy(ctx context.Context, domain string) (string, error) {
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://mta-sts."+domain+"/.well-known/mta-sts.txt", nil)
	if err != nil {
		return "", err
	}
	response, err := policyClient.Do(request)
	if err != nil {
		return "", err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return "", fmt.Errorf("%s answers %s", request.URL, response.Status)
	}
	body, err := io.ReadAll(io.LimitReader(response.Body, maxPolicy+1))
	if err == nil && len(body) > maxPolicy {
		err = fmt.Errorf("%s is too large", request.URL)
	}
	return string(body), err
}
