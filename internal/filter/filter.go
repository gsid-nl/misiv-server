// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

// Package filter asks another program about a message before it is accepted, and tells it what
// people say is spam. It speaks the protocol of rspamd over HTTP, so rspamd itself fits, and
// so does anything that answers in the same way.
package filter

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"time"
)

const (
	// checkTimeout is for one message. The sender waits for it.
	checkTimeout = 15 * time.Second
	learnTimeout = time.Minute
	// maxReply is how much is read of an answer.
	maxReply = 1 << 20
)

// Action is what to do with a message.
type Action int

const (
	// Accept: nothing is wrong, as far as the filter knows.
	Accept Action = iota
	// Junk: put it with the spam.
	Junk
	// Defer: the sender has to try again later.
	Defer
	// Reject: refuse it.
	Reject
)

// Verdict is what the filter says of a message.
type Verdict struct {
	Action Action
	// Reason is for the log: the score, and what made up most of it.
	Reason string
	// Answer is what to tell the sender, when the filter has something to say.
	Answer string
}

// Message is a message to look at.
type Message struct {
	// ID is the one in the log of this server.
	ID string
	IP netip.Addr
	// Name is the name of that server in DNS, or unknown. Helo is the one it gave itself, and
	// From the envelope sender.
	Name, Helo, From string
	To               []string
	// TLS is the version of the encryption it came in with, or empty.
	TLS string
	// Results are those of SPF, DKIM, DMARC and ARC, as in Authentication-Results. rspamd
	// finds them out for itself.
	Results string
	Content io.Reader
	Size    int64
}

// Client asks one filter.
type Client struct {
	url      *url.URL
	password string
	http     *http.Client
}

// New makes a client for a filter at a URL such as http://127.0.0.1:11334. The password can
// be empty.
func New(address, password string) (*Client, error) {
	u, err := url.Parse(address)
	if err != nil || u.Scheme != "http" && u.Scheme != "https" || u.Host == "" {
		return nil, fmt.Errorf("%q is not a URL that starts with http:// or https://", address)
	}
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.Proxy = nil
	transport.MaxIdleConnsPerHost = 32
	return &Client{url: u, password: password, http: &http.Client{Transport: transport}}, nil
}

// Check asks about a message.
func (c *Client) Check(ctx context.Context, m Message) (Verdict, error) {
	ctx, cancel := context.WithTimeout(ctx, checkTimeout)
	defer cancel()
	header := http.Header{"Queue-Id": {m.ID}, "Ip": {m.IP.String()}, "Hostname": {m.Name}, "Helo": {m.Helo}, "From": {m.From}, "Rcpt": m.To}
	if len(m.To) == 1 {
		// With more than one it cannot be about what one of them thinks is spam.
		header.Set("Deliver-To", m.To[0])
	}
	if m.TLS != "" {
		header.Set("TLS-Version", m.TLS)
	}
	if m.Results != "" {
		header.Set("Authentication-Results", strings.Join(strings.Fields(m.Results), " "))
	}
	var reply struct {
		Action  string             `json:"action"`
		Score   float64            `json:"score"`
		Symbols map[string]*symbol `json:"symbols"`
		// Messages is an object, or an empty list in some versions.
		Messages json.RawMessage `json:"messages"`
		Milter   struct {
			Reject string `json:"reject"`
		} `json:"milter"`
		Error string `json:"error"`
	}
	if err := c.post(ctx, "/checkv2", header, m.Content, m.Size, &reply); err != nil {
		return Verdict{}, err
	}
	v := Verdict{Reason: reason(reply.Score, reply.Symbols)}
	var messages struct {
		SMTP string `json:"smtp_message"`
	}
	if json.Unmarshal(reply.Messages, &messages) == nil {
		v.Answer = printable(messages.SMTP)
	}
	switch reply.Action {
	case "no action", "greylist":
		// Greylisting itself comes as a soft reject. This only says that the score is high enough.
	case "add header", "rewrite subject", "quarantine", "discard":
		v.Action = Junk
	case "soft reject":
		v.Action = Defer
	case "reject":
		v.Action = Reject
		if reply.Milter.Reject == "quarantine" || reply.Milter.Reject == "discard" {
			v.Action = Junk
		}
	default:
		return Verdict{}, fmt.Errorf("the filter answers with the action %q %s", reply.Action, reply.Error)
	}
	return v, nil
}

type symbol struct {
	Score float64 `json:"score"`
}

func reason(score float64, symbols map[string]*symbol) string {
	var names []string
	for name, s := range symbols {
		if s != nil && s.Score > 0 {
			names = append(names, name)
		}
	}
	slices.SortFunc(names, func(a, b string) int {
		return cmp.Or(cmp.Compare(symbols[b].Score, symbols[a].Score), strings.Compare(a, b))
	})
	text := fmt.Sprintf("score %.1f", score)
	if len(names) > 0 {
		text += ": " + strings.Join(names[:min(len(names), 5)], ", ")
	}
	return text
}

// ErrNotLearned is for a message that the filter does not want, so there is no use in trying
// again.
var ErrNotLearned = errors.New("the filter does not learn from this message")

// Learn tells that a message is spam, or that it is not. account is the address of the one who
// says so.
func (c *Client) Learn(ctx context.Context, account string, spam bool, content io.Reader, size int64) error {
	ctx, cancel := context.WithTimeout(ctx, learnTimeout)
	defer cancel()
	path := "/learnham"
	if spam {
		path = "/learnspam"
	}
	return c.post(ctx, path, http.Header{"Deliver-To": {account}, "Rcpt": {account}}, content, size, nil)
}

func (c *Client) post(ctx context.Context, path string, header http.Header, content io.Reader, size int64, reply any) error {
	// The client closes what it sends, which is of the caller.
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, c.url.JoinPath(path).String(), io.NopCloser(content))
	if err != nil {
		return err
	}
	request.ContentLength = size
	request.Header = header
	request.Header.Set("Content-Type", "message/rfc822")
	if c.password != "" {
		request.Header.Set("Password", c.password)
	}
	response, err := c.http.Do(request)
	if err != nil {
		return err
	}
	defer response.Body.Close()
	body, err := io.ReadAll(io.LimitReader(response.Body, maxReply))
	if err != nil {
		return err
	}
	switch code := response.StatusCode; {
	case code >= 200 && code < 300:
		if reply == nil {
			return nil // 208 says that it knew already
		}
		if err := json.Unmarshal(body, reply); err != nil {
			return fmt.Errorf("the answer of the filter: %w", err)
		}
		return nil
	case reply == nil && (code == http.StatusBadRequest || code == http.StatusNotFound || code == http.StatusRequestEntityTooLarge || code == http.StatusUnprocessableEntity):
		return fmt.Errorf("%w: %s: %s", ErrNotLearned, response.Status, printable(string(body)))
	default:
		return fmt.Errorf("the filter answers %s: %s", response.Status, printable(string(body)))
	}
}

// printable makes a text fit for an answer to the sender, and for the log.
func printable(s string) string {
	s = strings.Map(func(r rune) rune {
		if r < ' ' || r > '~' {
			return -1
		}
		return r
	}, s)
	return s[:min(len(s), 300)]
}
