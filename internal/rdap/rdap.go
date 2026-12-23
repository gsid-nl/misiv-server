// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

// Package rdap asks the registry of a domain when it was registered, over RDAP (RFC 9082 and
// 9083). Which registry has a top level domain is in the list of IANA (RFC 9224).
package rdap

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"sync"
	"time"
)

// Bootstrap is the list of IANA with the RDAP servers of the top level domains.
const Bootstrap = "https://data.iana.org/rdap/dns.json"

const (
	// timeout is for one question. Mail does not wait for a registry that does not answer.
	timeout = 3 * time.Second
	// keepList is how long the list of IANA is used before it is read again, and listLater how
	// long it waits when that did not work.
	keepList, listLater = 24 * time.Hour, 10 * time.Minute
	// keepKnown is how long a date of registration is kept, and keepUnknown how long the
	// answer that a registry did not give one.
	keepKnown, keepUnknown = 7 * 24 * time.Hour, time.Hour
	// most is how many domains it keeps.
	most = 50000
	// largest is the size of the largest answer that is read.
	largest = 1 << 20
)

// Client asks registries, and keeps what they said.
type Client struct {
	HTTP *http.Client
	// List is where the list of IANA is, Bootstrap for most.
	List string
	Log  *slog.Logger
	now  func() time.Time

	mu        sync.Mutex
	servers   map[string]string
	listUntil time.Time
	known     map[string]known
}

type known struct {
	registered time.Time
	until      time.Time
}

// New gives a client that asks the registries in the list of IANA.
func New(log *slog.Logger) *Client {
	return &Client{HTTP: &http.Client{Timeout: timeout}, List: Bootstrap, Log: log}
}

func (c *Client) clock() time.Time {
	if c.now != nil {
		return c.now()
	}
	return time.Now()
}

// Registered gives when a domain was registered. It is zero when that is not known: the top level
// domain has no RDAP, or its registry did not answer in time or does not know the domain.
// domain is the part of a name that somebody registered, such as example.co.uk, in ASCII.
func (c *Client) Registered(ctx context.Context, domain string) time.Time {
	domain = strings.ToLower(strings.TrimSuffix(domain, "."))
	now := c.clock()
	c.mu.Lock()
	k, ok := c.known[domain]
	c.mu.Unlock()
	if ok && now.Before(k.until) {
		return k.registered
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	registered, err := c.ask(ctx, domain)
	if err != nil && c.Log != nil {
		c.Log.Info("the registry does not say when a domain was registered", "domain", domain, "error", err)
	}
	keep := keepKnown
	if registered.IsZero() {
		keep = keepUnknown
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.known) >= most {
		for name, k := range c.known {
			if !now.Before(k.until) {
				delete(c.known, name)
			}
		}
		if len(c.known) >= most {
			c.known = nil
		}
	}
	if c.known == nil {
		c.known = map[string]known{}
	}
	c.known[domain] = known{registered: registered, until: now.Add(keep)}
	return registered
}

// ask asks the registry of the domain.
func (c *Client) ask(ctx context.Context, domain string) (time.Time, error) {
	dot := strings.LastIndexByte(domain, '.')
	tld := domain[dot+1:]
	if dot <= 0 || tld == "" {
		return time.Time{}, nil
	}
	server, err := c.server(ctx, tld)
	if err != nil || server == "" {
		return time.Time{}, err
	}
	var answer struct {
		Events []struct {
			Action string `json:"eventAction"`
			Date   string `json:"eventDate"`
		} `json:"events"`
	}
	if found, err := c.get(ctx, server+"domain/"+domain, &answer); err != nil || !found {
		return time.Time{}, err
	}
	for _, e := range answer.Events {
		if e.Action != "registration" {
			continue
		}
		at, err := time.Parse(time.RFC3339, e.Date)
		if err != nil {
			return time.Time{}, fmt.Errorf("rdap: %s: %w", domain, err)
		}
		return at, nil
	}
	return time.Time{}, nil
}

// server gives the RDAP server of a top level domain, ending in a slash, or nothing when it has
// none.
func (c *Client) server(ctx context.Context, tld string) (string, error) {
	now := c.clock()
	c.mu.Lock()
	if now.Before(c.listUntil) {
		server := c.servers[tld]
		c.mu.Unlock()
		return server, nil
	}
	// Other messages use the list that is there, or none, until this one has read it.
	c.listUntil = now.Add(listLater)
	c.mu.Unlock()
	var list struct {
		Services [][][]string `json:"services"`
	}
	if found, err := c.get(ctx, c.List, &list); err != nil || !found {
		c.mu.Lock()
		defer c.mu.Unlock()
		return c.servers[tld], cmpErr(err, errors.New("rdap: there is no list of IANA at "+c.List))
	}
	servers := map[string]string{}
	for _, service := range list.Services {
		if len(service) != 2 {
			continue
		}
		url := ""
		for _, u := range service[1] {
			// The list gives https first, mostly; http is not asked.
			if strings.HasPrefix(u, "https://") {
				url = u
				break
			}
		}
		if url == "" {
			continue
		}
		if !strings.HasSuffix(url, "/") {
			url += "/"
		}
		for _, name := range service[0] {
			servers[strings.ToLower(name)] = url
		}
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.servers, c.listUntil = servers, now.Add(keepList)
	return servers[tld], nil
}

func cmpErr(err, otherwise error) error {
	if err != nil {
		return err
	}
	return otherwise
}

// get reads the JSON at url into v. found is false when the server does not know it.
func (c *Client) get(ctx context.Context, url string, v any) (found bool, err error) {
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return false, err
	}
	request.Header.Set("Accept", "application/rdap+json, application/json")
	request.Header.Set("User-Agent", "misiv-server")
	response, err := c.HTTP.Do(request)
	if err != nil {
		return false, err
	}
	defer response.Body.Close()
	switch {
	case response.StatusCode == http.StatusNotFound:
		return false, nil
	case response.StatusCode != http.StatusOK:
		return false, fmt.Errorf("rdap: %s: %s", url, response.Status)
	}
	if err := json.NewDecoder(io.LimitReader(response.Body, largest)).Decode(v); err != nil {
		return false, fmt.Errorf("rdap: %s: %w", url, err)
	}
	return true, nil
}
