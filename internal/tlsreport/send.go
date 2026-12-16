// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

package tlsreport

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/gsid-nl/misiv-server/internal/address"
	"github.com/gsid-nl/misiv-server/internal/blob"
	"github.com/gsid-nl/misiv-server/internal/group"
	"github.com/gsid-nl/misiv-server/internal/outbox"
	"github.com/gsid-nl/misiv-server/internal/public"
	"github.com/gsid-nl/misiv-server/internal/store"
)

const (
	// sendPause is how often it looks for reports that are due.
	sendPause      = time.Minute
	pauseAfterFail = 10 * time.Minute
	postTimeout    = time.Minute
)

// Options are what a Reporter needs.
type Options struct {
	Hostname string
	Store    *store.Store
	DNS      TXT
	Outbox   *outbox.Outbox
	Spooler  *blob.Spooler
	Log      *slog.Logger
	// HTTP is for tests. Without it only servers on the internet are called.
	HTTP *http.Client
}

// Reporter sends the reports.
type Reporter struct {
	Options
	now func() time.Time
}

// NewReporter makes a Reporter.
func NewReporter(o Options) *Reporter {
	if o.HTTP == nil {
		o.HTTP = &http.Client{
			Timeout: postTimeout,
			Transport: &http.Transport{
				DialContext: (&net.Dialer{Timeout: 10 * time.Second, Control: public.Only}).DialContext, TLSHandshakeTimeout: 10 * time.Second, DisableKeepAlives: true,
			},
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		}
	}
	return &Reporter{Options: o, now: time.Now}
}

// Run sends the reports that are due until the context is done.
func (r *Reporter) Run(ctx context.Context) {
	timer := time.NewTimer(0)
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
		}
		pause := sendPause
		for {
			sent := false
			err := group.Try(func() (err error) { sent, err = r.One(ctx); return err })
			if err != nil && ctx.Err() == nil {
				r.Log.Error("making a report about the encryption of outgoing mail failed", "error", err)
				pause = pauseAfterFail
			}
			if err != nil || !sent {
				break
			}
		}
		timer.Reset(pause)
	}
}

// One makes and sends one report that is due. It returns false when there is none. What goes wrong
// with the other server is only logged, and then the report goes later.
func (r *Reporter) One(ctx context.Context) (bool, error) {
	results, err := r.Store.TakeTLSResults(ctx)
	if errors.Is(err, store.ErrNotFound) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	domain, at := results[0].Domain, results[0].Day
	log := r.Log.With("domain", domain, "day", at.Format(time.DateOnly))
	to, err := destinations(ctx, r.DNS, domain)
	if err != nil {
		log.Warn("DNS does not say who wants the report about encryption, it is tried again", "error", err)
		return true, nil
	}
	done := len(to) == 0
	if !done {
		if done, err = r.report(ctx, results, to, log); err != nil {
			return false, err
		}
	}
	if done {
		err = r.Store.RemoveTLSResults(ctx, at, domain)
	}
	return true, err
}

// report sends a report to all who want it. It is done when one of them has it, or nobody can.
func (r *Reporter) report(ctx context.Context, results []store.TLSResult, to []*url.URL, log *slog.Logger) (done bool, err error) {
	submitter, signed, err := r.submitter(ctx)
	if err != nil {
		return false, err
	}
	from := "postmaster@" + submitter
	report, err := newReport(results, submitter, from)
	if err != nil {
		return false, err
	}
	content, err := report.compressed()
	if err != nil {
		return false, err
	}
	var people []address.Address
	again := false
	for _, u := range to {
		if u.Scheme == "mailto" {
			if a, ok := mailto(u); ok {
				people = append(people, a)
			}
			continue
		}
		if err := r.post(ctx, u, content); err != nil {
			log.Warn("the report about encryption is not accepted", "to", u.Host, "error", err)
			again = true
			continue
		}
		log.Info("report about encryption sent", "to", u.Host, "result", report.summary())
		done = true
	}
	if len(people) > 0 && !signed {
		log.Info("no report about encryption by mail: it must have a signature, and no domain of the name of this server is here with a key for that", "hostname", r.Hostname)
	} else if len(people) > 0 {
		if err := r.mail(ctx, report, content, results[0].Domain, submitter, from, people); err != nil {
			return false, err
		}
		log.Info("report about encryption sent by mail", "to", people, "result", report.summary())
		done = true
	}
	return done || !again, nil
}

// submitter gives the domain that reports come from: the name of this server or a domain above it,
// when its mail is here and it has a key to sign with. Without one it is the name, and signed is
// false.
func (r *Reporter) submitter(ctx context.Context) (domain string, signed bool, err error) {
	for domain := r.Hostname; strings.Contains(domain, "."); _, domain, _ = strings.Cut(domain, ".") {
		keys, err := r.Store.DKIMKeys(ctx, domain)
		if err != nil && !errors.Is(err, store.ErrNotFound) {
			return "", false, err
		}
		if len(keys) > 0 {
			return domain, true, nil
		}
	}
	return r.Hostname, false, nil
}

func (r *Reporter) mail(ctx context.Context, report *report, content []byte, domain, submitter, from string, to []address.Address) error {
	list, recipients := make([]string, len(to)), make([]store.NewRecipient, len(to))
	for i, a := range to {
		list[i], recipients[i] = a.String(), store.NewRecipient{Address: a}
	}
	spool := r.Spooler.New(1 << 62)
	defer spool.Close()
	if err := report.writeMail(spool, content, domain, submitter, from, list, r.now()); err != nil {
		return err
	}
	return r.Outbox.SendOwn(ctx, outbox.Message{Recipients: recipients, Content: spool.Reader(), Spool: spool, AnyEncryption: true})
}

func (r *Reporter) post(ctx context.Context, to *url.URL, content []byte) error {
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, to.String(), bytes.NewReader(content))
	if err != nil {
		return err
	}
	request.Header.Set("Content-Type", "application/tlsrpt+gzip")
	response, err := r.HTTP.Do(request)
	if err != nil {
		return err
	}
	defer response.Body.Close()
	io.Copy(io.Discard, io.LimitReader(response.Body, 64<<10))
	if response.StatusCode/100 != 2 {
		return fmt.Errorf("the answer is %s", response.Status)
	}
	return nil
}

// mailto gives the address in a URL.
func mailto(u *url.URL) (address.Address, bool) {
	text, err := url.PathUnescape(u.Opaque)
	if err != nil {
		return address.Address{}, false
	}
	a, err := address.ParseRemote(text)
	return a, err == nil
}
