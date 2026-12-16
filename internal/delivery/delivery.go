// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

// Package delivery is the role that delivers outgoing mail: to the servers of other domains,
// and to the mailboxes here.
//
// A delivery is a message for one domain. The queue gives the numbers of those to try, and
// the database has the rest. Each destination has a number of connections at most, and a
// connection takes the messages that wait for its destination one after the other.
package delivery

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"strings"
	"sync"
	"time"

	"golang.org/x/sync/errgroup"

	"github.com/gsid-nl/misiv-server/internal/blob"
	"github.com/gsid-nl/misiv-server/internal/group"
	"github.com/gsid-nl/misiv-server/internal/mx"
	"github.com/gsid-nl/misiv-server/internal/outbox"
	"github.com/gsid-nl/misiv-server/internal/queue"
	"github.com/gsid-nl/misiv-server/internal/smtpout"
	"github.com/gsid-nl/misiv-server/internal/store"
)

const (
	// localAtOnce is how many messages go to mailboxes here at one time.
	localAtOnce = 32
	// perConnection is how many messages one connection takes.
	perConnection = 100
	// keepOpen is how long a connection stays open for a next message.
	keepOpen = 2 * time.Second
	// downFor is how long a destination that does not answer is left alone.
	downFor = time.Minute
	// stopTimeout is how long a stopping server goes on with the messages it is sending.
	stopTimeout = 15 * time.Second
	// recorders is how many transactions write down results at one time, each of at most
	// recordTogether deliveries.
	recorders      = 4
	recordTogether = 100
	// lookForLost is how often the database is asked for what the queue lost.
	lookForLost = time.Minute
)

// Queue says which delivery to try when. See package queue.
type Queue interface {
	Add(ctx context.Context, due []store.Due) error
	Take(ctx context.Context, limit int) ([]queue.Job, error)
	Done(ctx context.Context, jobs []queue.Job) error
	Again(ctx context.Context, job queue.Job, after time.Duration) error
	Keep(ctx context.Context, jobs []queue.Job) error
}

// Connector connects to the mail server of a domain. Its errors are an *mx.Error.
type Connector interface {
	Connect(ctx context.Context, domain string) (*mx.Connection, error)
}

// Options are what the role needs.
type Options struct {
	Hostname  string
	Store     *store.Store
	Queue     Queue
	Connector Connector
	// OneDestination: all mail goes to the same server, a relay.
	OneDestination bool
	// Outbox takes what addresses here forward to other servers.
	Outbox  *outbox.Outbox
	Spooler *blob.Spooler
	Log     *slog.Logger
	// AtOnce is how many deliveries this server has in hand at most, and PerDestination how
	// many connections it makes to one destination.
	AtOnce, PerDestination int
}

// item is a delivery in hand.
type item struct {
	store.Delivery
	job queue.Job
}

type deliverer struct {
	Options
	// ctx ends when the server must stop at once.
	ctx context.Context
	// stopping ends when it must stop.
	stopping <-chan struct{}
	// slots has one for each item in hand, and local one for each that goes to a mailbox.
	slots, local chan struct{}
	results      chan result
	running      sync.WaitGroup

	mu           sync.Mutex
	inHand       map[*item]struct{}
	destinations map[string]*destination
}

// Run delivers until the context is done.
func Run(ctx context.Context, o Options) error {
	// What is being sent when the server stops gets a while to end.
	work, cancel := context.WithCancel(context.WithoutCancel(ctx))
	defer cancel()
	d := &deliverer{
		Options: o, ctx: work, stopping: ctx.Done(),
		slots: make(chan struct{}, o.AtOnce), local: make(chan struct{}, localAtOnce), results: make(chan result, o.AtOnce),
		inHand: map[*item]struct{}{}, destinations: map[string]*destination{},
	}
	var tasks errgroup.Group
	for range recorders {
		tasks.Go(func() error { d.record(); return nil })
	}
	others, stopOthers := context.WithCancel(work)
	tasks.Go(func() error { d.repeat(others, lookForLost, d.addLost); return nil })
	tasks.Go(func() error { d.repeat(others, queue.Lease/3, d.keep); return nil })

	d.take(ctx)
	timer := time.AfterFunc(stopTimeout, cancel)
	d.running.Wait()
	timer.Stop()
	stopOthers()
	close(d.results)
	return tasks.Wait()
}

func (d *deliverer) repeat(ctx context.Context, pause time.Duration, job func()) {
	ticker := time.NewTicker(pause)
	defer ticker.Stop()
	for {
		if err := group.Try(func() error { job(); return nil }); err != nil {
			d.Log.Error("looking after the deliveries failed, it is tried again", "error", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

// take gets deliveries from the queue as long as there is room for them.
func (d *deliverer) take(ctx context.Context) {
	failing := false
	for ctx.Err() == nil {
		// One free slot, and as many others as there are.
		select {
		case d.slots <- struct{}{}:
		case <-ctx.Done():
			return
		}
		free := 1
		for more := true; more && free < 100; {
			select {
			case d.slots <- struct{}{}:
				free++
			default:
				more = false
			}
		}
		used, err := d.takeSome(ctx, free)
		for range free - used {
			<-d.slots
		}
		if err != nil {
			if !failing {
				d.Log.Error("getting work from LessorMQ failed, trying again", "error", err)
			}
			select {
			case <-time.After(time.Second):
			case <-ctx.Done():
			}
		} else if failing {
			d.Log.Info("LessorMQ works again")
		}
		failing = err != nil
	}
}

// takeSome takes at most limit deliveries and starts with them. It gives how many slots
// they use.
func (d *deliverer) takeSome(ctx context.Context, limit int) (int, error) {
	jobs, err := d.Queue.Take(d.ctx, limit)
	if len(jobs) == 0 {
		return 0, err
	}
	if ctx.Err() != nil {
		for _, job := range jobs {
			d.again(job, 0)
		}
		return 0, nil
	}
	ids := make([]uint64, len(jobs))
	for i, job := range jobs {
		ids[i] = job.Delivery
	}
	deliveries, err := d.Store.Deliveries(d.ctx, ids)
	if err != nil {
		for _, job := range jobs {
			d.again(job, 10*time.Second)
		}
		return 0, fmt.Errorf("reading deliveries: %w", err)
	}
	found := map[uint64]store.Delivery{}
	for _, delivery := range deliveries {
		found[delivery.ID] = delivery
	}
	var finished []queue.Job
	used := 0
	for _, job := range jobs {
		delivery, ok := found[job.Delivery]
		if !ok {
			finished = append(finished, job)
			continue
		}
		if early := time.Until(delivery.NextAttemptAt); early > time.Second {
			d.again(job, early)
			continue
		}
		if d.start(&item{delivery, job}) {
			used++
		}
	}
	if len(finished) > 0 {
		d.done(finished)
	}
	return used, nil
}

// start begins with a delivery, unless its destination has too many already: those would
// take all slots, and the mail for other destinations would wait for them.
func (d *deliverer) start(w *item) bool {
	if !w.Local {
		if !d.enqueue(w) {
			d.again(w.job, 30*time.Second+jitter(time.Minute))
			return false
		}
		return true
	}
	d.hold(w)
	go func() {
		d.local <- struct{}{}
		defer func() { <-d.local }()
		d.deliverLocally(w)
	}()
	return true
}

func (d *deliverer) hold(w *item) {
	d.running.Add(1)
	d.mu.Lock()
	defer d.mu.Unlock()
	d.inHand[w] = struct{}{}
}

// release frees the slot of a delivery that is done, or goes back to the queue.
func (d *deliverer) release(w *item) {
	d.mu.Lock()
	delete(d.inHand, w)
	d.mu.Unlock()
	<-d.slots
	d.running.Done()
}

func (d *deliverer) again(job queue.Job, after time.Duration) {
	// Also when this server stops: then another one can go on at once.
	if err := d.Queue.Again(context.WithoutCancel(d.ctx), job, after); err != nil {
		// Its time runs out, and then it comes back.
		d.Log.Warn("putting a delivery back in LessorMQ failed", "delivery", job.Delivery, "error", err)
	}
}

func (d *deliverer) done(jobs []queue.Job) {
	if err := d.Queue.Done(context.WithoutCancel(d.ctx), jobs); err != nil {
		// It comes back, and the database says that there is nothing left to do.
		d.Log.Warn("taking finished deliveries out of LessorMQ failed", "count", len(jobs), "error", err)
	}
}

func (d *deliverer) keep() {
	d.mu.Lock()
	jobs := make([]queue.Job, 0, len(d.inHand))
	for w := range d.inHand {
		jobs = append(jobs, w.job)
	}
	d.mu.Unlock()
	if len(jobs) == 0 {
		return
	}
	if err := d.Queue.Keep(d.ctx, jobs); err != nil && d.ctx.Err() == nil {
		d.Log.Warn("telling LessorMQ that this server is still busy failed", "error", err)
	}
}

func (d *deliverer) addLost() {
	for {
		due, err := d.Store.LostDeliveries(d.ctx, 500)
		if err == nil && len(due) > 0 {
			err = d.Queue.Add(d.ctx, due)
		}
		if err != nil && d.ctx.Err() == nil {
			d.Log.Error("looking for deliveries that LessorMQ lost failed", "error", err)
		}
		if err != nil || len(due) < 500 {
			return
		}
	}
}

func (d *deliverer) message(w *item) smtpout.Message {
	return smtpout.Message{
		Sender: w.MailFrom, Size: w.Size, UTF8: w.Flags&store.SMTPUTF8 != 0, EightBit: w.Flags&store.EightBit != 0,
		HeaderOnly: w.Flags&store.HeaderOnly != 0, EnvelopeID: w.EnvelopeID,
		Open: func() (io.ReadCloser, error) { return d.open(w) },
	}
}

// open gives the whole message.
func (d *deliverer) open(w *item) (io.ReadCloser, error) {
	file, err := d.Store.OpenKnownBlob(d.ctx, w.Blob)
	if err != nil {
		return nil, fmt.Errorf("blob %s: %w", w.Blob, err)
	}
	if w.Offset > 0 {
		if _, err := file.Seek(w.Offset, io.SeekStart); err != nil {
			return nil, errors.Join(fmt.Errorf("blob %s: %w", w.Blob, err), file.Close())
		}
	}
	return &content{io.MultiReader(strings.NewReader(w.Header), file), file}, nil
}

type content struct {
	io.Reader
	io.Closer
}
