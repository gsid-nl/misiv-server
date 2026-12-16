// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

// Package queue says which delivery to try when, with LessorMQ. It only knows numbers: what
// there is to deliver is in the database, so nothing is lost with a message of the queue.
package queue

import (
	"context"
	"errors"
	"log/slog"
	"math"
	"net/http"
	"strconv"
	"time"

	"github.com/gsid-nl/lessormq-go"
	"golang.org/x/sync/errgroup"

	"github.com/gsid-nl/misiv-server/internal/store"
)

const (
	// Name is the name of the queue in LessorMQ.
	Name = "misiv-outgoing"
	// Lease is how long a server has a delivery before another one gets it, unless it says in
	// time that it goes on.
	Lease = 5 * time.Minute
	// takeWait is how long a server waits for work at once. A server that stops waits as long.
	takeWait = 5
	// together is how many requests go out at once for one call.
	together = 16
)

// Queue is a queue of deliveries.
type Queue struct{ client *lessormq.Client }

// New makes a queue on the LessorMQ at a URL. The key must have the scopes publish and
// consume.
func New(url, key string, log *slog.Logger) *Queue {
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.MaxIdleConns, transport.MaxIdleConnsPerHost = 256, 256
	return &Queue{lessormq.New(url, key, lessormq.WithHTTPClient(&http.Client{Transport: transport}), lessormq.WithLogger(log))}
}

// Job is a delivery that this server has to try now.
type Job struct {
	Delivery uint64
	// Early: it came from AddEarly, so the delivery can be in the queue once more.
	Early bool
	lease *lessormq.Lease
}

type body struct {
	Delivery uint64 `json:"delivery"`
	Early    bool   `json:"early,omitempty"`
}

// Add puts deliveries in the queue. One that is in it already stays as it is.
func (q *Queue) Add(ctx context.Context, due []store.Due) error {
	return q.add(ctx, due, false)
}

// AddEarly puts deliveries in the queue that can be in it already, for a later time. LessorMQ
// cannot change that time, so then they are in it twice.
func (q *Queue) AddEarly(ctx context.Context, due []store.Due) error { return q.add(ctx, due, true) }

func (q *Queue) add(ctx context.Context, due []store.Due, early bool) error {
	return each(due, func(d store.Due) error {
		options := &lessormq.PublishOptions{DedupKey: strconv.FormatUint(d.Delivery, 10)}
		if early {
			options.DedupKey += "-early"
		}
		if time.Until(d.At) > time.Second {
			options.AvailableAt = d.At
		}
		_, err := q.client.Publish(ctx, Name, body{d.Delivery, early}, options)
		return err
	})
}

// Take gives at most limit deliveries. It waits a while for the first one, and gives none
// when there is nothing to do.
func (q *Queue) Take(ctx context.Context, limit int) ([]Job, error) {
	leases, err := q.client.ClaimBatch(ctx, Name, min(limit, 100), lessormq.ClaimOptions{WaitSeconds: takeWait, LeaseSeconds: int(Lease.Seconds())})
	jobs := make([]Job, 0, len(leases))
	for _, lease := range leases {
		var b body
		if failed := lease.Message.Decode(&b); failed != nil {
			_, failed = q.client.Fail(ctx, lease, lessormq.Permanent(failed), nil)
			err = errors.Join(err, failed)
			continue
		}
		jobs = append(jobs, Job{b.Delivery, b.Early, lease})
	}
	return jobs, err
}

// Done takes deliveries out of the queue.
func (q *Queue) Done(ctx context.Context, jobs []Job) error {
	for len(jobs) > 0 {
		n := min(len(jobs), 100)
		leases := make([]*lessormq.Lease, n)
		for i, job := range jobs[:n] {
			leases[i] = job.lease
		}
		if _, err := q.client.AckBatch(ctx, leases); err != nil {
			return err
		}
		jobs = jobs[n:]
	}
	return nil
}

// Again puts a delivery back for later. It is no failure for LessorMQ, which would give up
// after a number of them.
func (q *Queue) Again(ctx context.Context, job Job, after time.Duration) error {
	return notLost(q.client.Release(ctx, job.lease, int(math.Ceil(max(0, after.Seconds())))))
}

// Keep tells that this server is still busy with deliveries.
func (q *Queue) Keep(ctx context.Context, jobs []Job) error {
	return each(jobs, func(job Job) error { return notLost(q.client.Extend(ctx, job.lease, int(Lease.Seconds()))) })
}

// notLost: when another server has the delivery now, that one goes on with it.
func notLost(err error) error {
	if errors.Is(err, lessormq.ErrLeaseLost) {
		return nil
	}
	return err
}

func each[T any](list []T, do func(T) error) error {
	if len(list) == 1 {
		return do(list[0])
	}
	var group errgroup.Group
	group.SetLimit(together)
	for _, item := range list {
		group.Go(func() error { return do(item) })
	}
	return group.Wait()
}
