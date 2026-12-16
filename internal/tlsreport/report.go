// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

package tlsreport

import (
	"bytes"
	"cmp"
	"compress/gzip"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"slices"
	"strings"
	"time"

	"github.com/gsid-nl/misiv-server/internal/mx"
	"github.com/gsid-nl/misiv-server/internal/store"
)

// maxFailures is how many kinds of failures there are in a report; the most frequent ones.
const maxFailures = 1000

// report is the JSON of RFC 8460, 4.4.
type report struct {
	Organization string    `json:"organization-name"`
	Range        dateRange `json:"date-range"`
	Contact      string    `json:"contact-info"`
	ID           string    `json:"report-id"`
	Policies     []*policy `json:"policies"`
}

type dateRange struct {
	Start time.Time `json:"start-datetime"`
	End   time.Time `json:"end-datetime"`
}

type policy struct {
	Policy struct {
		Type   string   `json:"policy-type"`
		Lines  []string `json:"policy-string,omitempty"`
		Domain string   `json:"policy-domain"`
		Hosts  []string `json:"mx-host,omitempty"`
	} `json:"policy"`
	Summary struct {
		Good uint64 `json:"total-successful-session-count"`
		Bad  uint64 `json:"total-failure-session-count"`
	} `json:"summary"`
	Failures []failure `json:"failure-details,omitempty"`
}

type failure struct {
	Kind     string `json:"result-type"`
	From     string `json:"sending-mta-ip,omitempty"`
	Server   string `json:"receiving-mx-hostname,omitempty"`
	To       string `json:"receiving-ip,omitempty"`
	Sessions uint32 `json:"failed-session-count"`
	Reason   string `json:"failure-reason-code,omitempty"`
}

// newReport makes the report of what went out to a domain in a day, from the domain of submitter.
func newReport(list []store.TLSResult, submitter, contact string) (*report, error) {
	start := list[0].Day.UTC()
	r := &report{
		Organization: submitter, Contact: contact, Range: dateRange{start, start.Add(day - time.Second)},
		// The same when it is sent again, so that nobody counts it twice.
		ID: fmt.Sprintf("%s.%s@%s", start.Format("20060102"), list[0].Domain, submitter),
	}
	policies, failures := map[string]*policy{}, 0
	slices.SortStableFunc(list, func(a, b store.TLSResult) int { return cmp.Compare(b.Sessions, a.Sessions) })
	for _, result := range list {
		var d mx.Result
		if err := json.Unmarshal(result.Detail, &d); err != nil {
			return nil, err
		}
		key := strings.Join(slices.Concat([]string{d.Policy}, d.Rules, []string{""}, d.Hosts), "\n")
		p := policies[key]
		if p == nil {
			p = &policy{}
			p.Policy.Type, p.Policy.Lines, p.Policy.Domain, p.Policy.Hosts = d.Policy, d.Rules, result.Domain, d.Hosts
			policies[key] = p
			r.Policies = append(r.Policies, p)
		}
		if d.Failure == "" {
			p.Summary.Good += uint64(result.Sessions)
			continue
		}
		p.Summary.Bad += uint64(result.Sessions)
		if failures++; failures <= maxFailures {
			p.Failures = append(p.Failures, failure{d.Failure, d.From, d.Server, d.To, result.Sessions, d.Reason})
		}
	}
	return r, nil
}

// compressed gives the report as it goes to the other server.
func (r *report) compressed() ([]byte, error) {
	var out bytes.Buffer
	z := gzip.NewWriter(&out)
	if err := json.NewEncoder(z).Encode(r); err != nil {
		return nil, err
	}
	if err := z.Close(); err != nil {
		return nil, err
	}
	return out.Bytes(), nil
}

// summary says in words what is in the report.
func (r *report) summary() string {
	var good, bad uint64
	for _, p := range r.Policies {
		good, bad = good+p.Summary.Good, bad+p.Summary.Bad
	}
	return fmt.Sprintf("with encryption as it should be: %d, with a problem: %d", good, bad)
}

// writeMail writes the message with a report (RFC 8460, 5.3). submitter is the domain of from.
func (r *report) writeMail(out io.Writer, content []byte, domain, submitter, from string, to []string, now time.Time) error {
	var text strings.Builder
	line := func(format string, args ...any) { fmt.Fprintf(&text, format+"\r\n", args...) }
	const boundary = "=_tls-report"
	line("From: Mail server <%s>", from)
	line("To: <%s>", strings.Join(to, ">,\r\n\t<"))
	line("Subject: Report Domain: %s\r\n\tSubmitter: %s\r\n\tReport-ID: <%s>", domain, submitter, r.ID)
	line("Date: %s", now.Format("Mon, 02 Jan 2006 15:04:05 -0700"))
	line("Auto-Submitted: auto-generated")
	line("TLS-Report-Domain: %s", domain)
	line("TLS-Report-Submitter: %s", submitter)
	line("MIME-Version: 1.0")
	line("Content-Type: multipart/report; report-type=\"tlsrpt\";\r\n\tboundary=\"%s\"", boundary)
	line("")
	line("--%s\r\nContent-Type: text/plain; charset=us-ascii\r\n", boundary)
	line("This is a report about the encryption of the mail that this server sent to\r\n%s on %s (UTC), because the domain asks for it in DNS.", domain, r.Range.Start.Format(time.DateOnly))
	line("\r\nConnections %s.\r\n", r.summary())
	line("--%s\r\nContent-Type: application/tlsrpt+gzip\r\nContent-Transfer-Encoding: base64", boundary)
	line("Content-Disposition: attachment;\r\n\tfilename=\"%s!%s!%d!%d.json.gz\"\r\n", submitter, domain, r.Range.Start.Unix(), r.Range.End.Unix())
	encoded := base64.StdEncoding.EncodeToString(content)
	for part := range slices.Chunk([]byte(encoded), 76) {
		line("%s", part)
	}
	line("--%s--", boundary)
	_, err := io.WriteString(out, text.String())
	return err
}
