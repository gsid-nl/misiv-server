// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

package delivery

import (
	"cmp"
	"context"
	"fmt"
	"math/rand/v2"
	"time"

	"golang.org/x/sync/errgroup"

	"github.com/gsid-nl/misiv-server/internal/group"
	"github.com/gsid-nl/misiv-server/internal/smtpout"
	"github.com/gsid-nl/misiv-server/internal/stats"
	"github.com/gsid-nl/misiv-server/internal/store"
)

// giveUpAfter is how long a message is tried. RFC 5321 (4.5.4.1) says at least four or five
// days.
const giveUpAfter = 5 * 24 * time.Hour

// retries is how long to wait after the first attempt, the second and so on; after those it
// is the last one every time. A server that does not know this one often takes the message
// the second time, when that is some minutes later.
var retries = []time.Duration{
	2 * time.Minute, 5 * time.Minute, 10 * time.Minute, 20 * time.Minute, 40 * time.Minute, time.Hour, 2 * time.Hour,
}

// delayedAt is the attempt after which a sender who asked for it hears that a message is
// late: it is about four hours old then.
const delayedAt = 7

// outcome is how it went for one recipient.
type outcome struct {
	store.Recipient
	reply smtpout.Reply
	// server is who gave the reply: a name, or empty when there was none.
	server    string
	encrypted bool
	// forwarded: it went on to another server, and not to a mailbox here.
	forwarded bool
}

func whole(w *item, reply smtpout.Reply, server string) []outcome {
	outcomes := make([]outcome, len(w.Recipients))
	for i, r := range w.Recipients {
		outcomes[i] = outcome{Recipient: r, reply: reply, server: server}
	}
	return outcomes
}

// result is a delivery that was tried.
type result struct {
	*item
	store.Attempt
}

func jitter(d time.Duration) time.Duration { return rand.N(d) }

// finish hands the outcome of an attempt to those who write it down. dsn tells that the
// other server tells the sender what becomes of the message, when the sender asked for that.
func (d *deliverer) finish(w *item, outcomes []outcome, dsn bool) {
	now := time.Now()
	attempt := store.Attempt{Delivery: w.ID, Outgoing: w.Outgoing, Results: make([]store.RecipientResult, len(outcomes))}
	log := d.Log.With("id", w.Outgoing, "from", w.Sender, "attempt", w.Attempts+1)
	var report []reported
	domain := w.Domain
	if !w.Local {
		domain = stats.DomainOf(cmp.Or(w.ForwardedFor, w.Sender))
	}
	for i, o := range outcomes {
		state, action := store.Waiting, ""
		expired := false
		switch {
		case o.reply.Positive():
			state = store.Delivered
			if o.Notify&store.NotifySuccess != 0 && !dsn {
				if action = "relayed"; w.Local && !o.forwarded {
					action = "delivered"
				}
			}
		case !o.reply.Permanent() && now.Sub(w.CreatedAt) >= giveUpAfter:
			o.reply = smtpout.Reply{Code: 550, Enhanced: "5.4.7", Text: fmt.Sprintf("Not delivered in %d days. The last answer was: %s", int(giveUpAfter.Hours()/24), o.reply)}
			expired = true
			fallthrough
		case o.reply.Permanent():
			state = store.Failed
			if o.Notify&store.NotifyFailure != 0 {
				action = "failed"
			}
		case o.Notify&store.NotifyDelay != 0 && w.Attempts+1 == delayedAt:
			action = "delayed"
		}
		if action != "" {
			report = append(report, reported{o, action})
		}
		attempt.Results[i] = store.RecipientResult{Recipient: o.ID, State: state, Reply: o.reply.String(), Server: o.server}
		count(w, o, state, expired, domain)
		l := log.With("to", o.Address, "server", o.server, "reply", o.reply.String())
		switch state {
		case store.Delivered:
			l.Info("message delivered", "encrypted", o.encrypted, "seconds", int(now.Sub(w.CreatedAt).Seconds()))
		case store.Failed:
			l.Info("message not delivered")
		default:
			l.Info("message not delivered yet")
			if attempt.Next.IsZero() {
				wait := retries[min(w.Attempts, len(retries)-1)]
				attempt.Next = now.Add(wait - wait/10 + jitter(wait/5))
			}
		}
	}
	if len(report) > 0 && w.Sender != "" {
		if err := group.Try(func() (err error) {
			attempt.Report, err = d.report(w, report, now)
			return err
		}); err != nil {
			d.Log.Error("writing a report to the sender failed", "id", w.Outgoing, "error", err)
		} else if attempt.Report != nil {
			stats.Count(stats.DeliveryReports, domain)
		}
	}
	d.results <- result{w, attempt}
}

// count counts how it went for a recipient, for the domain here that it is for.
func count(w *item, o outcome, state store.RecipientState, expired bool, domain string) {
	switch {
	case state == store.Delivered && o.forwarded:
		stats.Count(stats.DeliveredForwarded, domain)
	case state == store.Delivered && w.Local:
		stats.Count(stats.DeliveredLocal, domain)
	case state == store.Delivered:
		stats.Count(stats.DeliveredRemote, domain)
		if o.encrypted {
			stats.Count(stats.DeliveryEncrypted, domain)
		} else {
			stats.Count(stats.DeliveryPlain, domain)
		}
	case state == store.Failed:
		stats.Count(stats.DeliveryBounced, domain)
		if expired {
			stats.Count(stats.DeliveryExpired, domain)
		}
	default:
		stats.Count(stats.DeliveryDeferred, domain)
	}
}

// collect gathers the results to write down together: what comes within recordWait after the
// first, up to recordTogether. A server that stops does not wait.
func (d *deliverer) collect(batches chan<- []result) {
	defer close(batches)
	for first := range d.results {
		list := []result{first}
		wait := time.NewTimer(recordWait)
	gather:
		for len(list) < recordTogether {
			select {
			case r, ok := <-d.results:
				if !ok {
					break gather
				}
				list = append(list, r)
			case <-wait.C:
				break gather
			case <-d.stopping:
				break gather
			}
		}
		wait.Stop()
		batches <- list
	}
}

// record writes down results, each list in one transaction.
func (d *deliverer) record(batches <-chan []result) {
	for list := range batches {
		err := d.write(list)
		if err == nil {
			continue
		}
		// One of them can be the reason.
		for _, r := range list {
			if len(list) > 1 {
				err = d.write([]result{r})
			}
			if err != nil {
				// What was delivered is delivered again then, which is better than never.
				d.Log.Error("writing down a delivery failed, it is tried again", "id", r.item.Outgoing, "error", err)
				d.again(r.job, time.Minute)
				d.letGo(r)
			}
		}
	}
}

// write writes down results and tells the queue, unless there is an error.
func (d *deliverer) write(list []result) error {
	attempts := make([]store.Attempt, len(list))
	for i, r := range list {
		attempts[i] = r.Attempt
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(d.ctx), time.Minute)
	defer cancel()
	var reports []store.Due
	if err := group.Try(func() (err error) {
		reports, err = d.Store.FinishAttempts(ctx, attempts)
		return err
	}); err != nil {
		return err
	}
	var finished []job
	var putBack errgroup.Group
	putBack.SetLimit(16)
	for _, r := range list {
		if r.Next.IsZero() {
			finished = append(finished, r.job)
		} else {
			// The database has the time of the next attempt, which is the end of a claim.
			r.job.claimed = false
			putBack.Go(func() error { d.again(r.job, time.Until(r.Next)); return nil })
		}
	}
	if len(finished) > 0 {
		d.done(finished)
	}
	if len(reports) > 0 {
		if err := d.Queue.Add(ctx, reports); err != nil {
			d.Log.Warn("putting a report to a sender in LessorMQ failed, it goes later", "error", err)
		}
	}
	putBack.Wait()
	for _, r := range list {
		d.letGo(r)
	}
	return nil
}

func (d *deliverer) letGo(r result) {
	if r.Attempt.Report != nil {
		r.Attempt.Report.Content.Close()
	}
	d.release(r.item)
}
