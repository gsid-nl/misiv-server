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
	"slices"
	"strings"
	"sync"
	"time"

	"golang.org/x/sync/errgroup"

	"github.com/gsid-nl/misiv-server/internal/blob"
	"github.com/gsid-nl/misiv-server/internal/group"
	"github.com/gsid-nl/misiv-server/internal/mx"
	"github.com/gsid-nl/misiv-server/internal/outbox"
	"github.com/gsid-nl/misiv-server/internal/queue"
	"github.com/gsid-nl/misiv-server/internal/sievefilter"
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
	// readAgainAfter is how long a delivery waits for its turn before the database is asked
	// whether it still has to be done.
	readAgainAfter = 10 * time.Second
	// readTogether is how large a new message is at most to read it together with others.
	readTogether = 64 << 10
)

// recordWait is how long a result waits at most for others, to be written down with them: one
// write to the disk for many deliveries, which leaves the disk to the messages that come in.
// When the server stops in that time, the message is delivered once more. Postfix has that for
// seconds too, as it does not sync the removal of a file from its queue.
var recordWait = time.Second

// Queue says which delivery to try when. See package queue.
type Queue interface {
	Add(ctx context.Context, due []store.Due) error
	AddEarly(ctx context.Context, due []store.Due) error
	Take(ctx context.Context, limit int) ([]queue.Job, error)
	Done(ctx context.Context, jobs []queue.Job) error
	Again(ctx context.Context, job queue.Job, after time.Duration) error
	Keep(ctx context.Context, jobs []queue.Job) error
}

// Connector connects to the mail server of a domain. Its errors are an *mx.Error.
type Connector interface {
	Connect(ctx context.Context, domain string) (*mx.Connection, error)
	// ConnectAnyway is the same, whatever the domain asks of the encryption.
	ConnectAnyway(ctx context.Context, domain string) (*mx.Connection, error)
}

// Options are what the role needs.
type Options struct {
	Hostname  string
	Store     *store.Store
	Queue     Queue
	Connector Connector
	// OneDestination: all mail goes to the same server, a relay.
	OneDestination bool
	// Direct has the deliveries of the other roles in this process. It can be nil.
	Direct *Direct
	// Outbox takes what addresses here forward to other servers.
	Outbox  *outbox.Outbox
	Spooler *blob.Spooler
	// Sieve runs the Sieve scripts of the accounts here; nil is never.
	Sieve *sievefilter.Filter
	Log   *slog.Logger
	// AtOnce is how many deliveries this server has in hand at most, and PerDestination how
	// many connections it makes to one destination.
	AtOnce, PerDestination int
}

// item is a delivery in hand.
type item struct {
	store.Delivery
	job job
	// since is when it came in hand.
	since time.Time
	// content is the blob when it is there already; nil if it has to be read.
	content []byte
}

// job is a delivery to try now.
type job struct {
	queue.Job
	// direct: the queue does not know that this server has it.
	direct bool
	// claimed: the database does, see claim.
	claimed bool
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
	batches := make(chan []result)
	tasks.Go(func() error { d.collect(batches); return nil })
	for range recorders {
		tasks.Go(func() error { d.record(batches); return nil })
	}
	others, stopOthers := context.WithCancel(work)
	tasks.Go(func() error { d.repeat(others, lookForLost, d.addLost); return nil })
	tasks.Go(func() error { d.repeat(others, queue.Lease/3, d.keep); return nil })

	var taking sync.WaitGroup
	if d.Direct != nil {
		taking.Go(func() { d.takeDirect(ctx) })
	}
	d.take(ctx)
	taking.Wait()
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
	most := 100
	if d.Direct != nil {
		// These slots are taken while this waits for the queue, also when there is nothing in it.
		most = max(1, min(most, d.AtOnce/4))
	}
	failing := false
	for ctx.Err() == nil {
		// One free slot, and as many others as there are.
		select {
		case d.slots <- struct{}{}:
		case <-ctx.Done():
			return
		}
		free := 1 + d.moreSlots(most-1)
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

// moreSlots takes the slots that are free now, at most a number of them.
func (d *deliverer) moreSlots(most int) int {
	for n := range most {
		select {
		case d.slots <- struct{}{}:
		default:
			return n
		}
	}
	return most
}

// takeSome takes at most limit deliveries and starts with them. It gives how many slots
// they use.
func (d *deliverer) takeSome(ctx context.Context, limit int) (int, error) {
	jobs, err := d.Queue.Take(d.ctx, limit)
	if len(jobs) == 0 {
		return 0, err
	}
	list := make([]job, len(jobs))
	for i, taken := range jobs {
		list[i].Job = taken
	}
	if ctx.Err() != nil {
		for _, job := range list {
			d.again(job, 0)
		}
		return 0, nil
	}
	if list, err = d.claim(list); err != nil || len(list) == 0 {
		return 0, err
	}
	return d.begin(list)
}

// claim is for jobs of deliveries that the administrator wants to be tried at once. Those are in
// the queue for a later time too, so it is the database that keeps others off them, and the queue
// can forget this job.
func (d *deliverer) claim(jobs []job) ([]job, error) {
	var early []job
	var ids []uint64
	for _, job := range jobs {
		if job.Early {
			early, ids = append(early, job), append(ids, job.Delivery)
		}
	}
	if len(early) == 0 {
		return jobs, nil
	}
	claimed, err := d.Store.ClaimDeliveries(d.ctx, ids)
	if err != nil {
		for _, job := range jobs {
			d.again(job, 10*time.Second)
		}
		return nil, fmt.Errorf("claiming deliveries: %w", err)
	}
	d.done(early)
	jobs = slices.DeleteFunc(jobs, func(job job) bool { return job.Early })
	for _, id := range claimed {
		jobs = append(jobs, job{Job: queue.Job{Delivery: id}, direct: true, claimed: true})
	}
	return jobs, nil
}

// begin starts with deliveries that have a slot each. It gives how many slots they use.
func (d *deliverer) begin(jobs []job) (int, error) {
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
	var small []blob.ID
	for _, delivery := range deliveries {
		found[delivery.ID] = delivery
		if delivery.Attempts == 0 && delivery.Size <= readTogether {
			small = append(small, delivery.Blob)
		}
	}
	content, err := d.Store.PendingContent(d.ctx, small)
	if err != nil {
		// Each of them is read later, by itself.
		d.Log.Warn("reading messages together failed", "count", len(small), "error", err)
	}
	var finished []job
	used := 0
	for _, job := range jobs {
		delivery, ok := found[job.Delivery]
		if !ok {
			finished = append(finished, job)
			continue
		}
		if early := time.Until(delivery.NextAttemptAt); early > time.Second && !job.claimed {
			d.again(job, early)
			continue
		}
		if d.start(&item{delivery, job, time.Now(), content[delivery.Blob]}) {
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

// again leaves a delivery for later. A claim ends with it.
func (d *deliverer) again(job job, after time.Duration) {
	// Also when this server stops: then another one can go on at once.
	ctx := context.WithoutCancel(d.ctx)
	var err error
	due := []store.Due{{Delivery: job.Delivery, At: time.Now().Add(after)}}
	switch {
	case job.claimed:
		if err = d.Store.UnclaimDelivery(ctx, due[0]); err == nil {
			err = d.Queue.AddEarly(ctx, due)
		}
	case job.direct:
		err = d.Queue.Add(ctx, due)
	default:
		err = d.Queue.Again(ctx, job.Job, after)
	}
	if err != nil {
		// Its time runs out, and then it comes back.
		d.Log.Warn("putting a delivery back in LessorMQ failed", "delivery", job.Delivery, "error", err)
	}
}

// done tells the queue which deliveries it can forget.
func (d *deliverer) done(jobs []job) {
	var queued []queue.Job
	for _, job := range jobs {
		if !job.direct {
			queued = append(queued, job.Job)
		}
	}
	if len(queued) == 0 {
		return
	}
	if err := d.Queue.Done(context.WithoutCancel(d.ctx), queued); err != nil {
		// It comes back, and the database says that there is nothing left to do.
		d.Log.Warn("taking finished deliveries out of LessorMQ failed", "count", len(queued), "error", err)
	}
}

// keep says which deliveries this server is still busy with: to the queue, and to the database for
// those that are not in the queue.
func (d *deliverer) keep() {
	d.mu.Lock()
	jobs := make([]queue.Job, 0, len(d.inHand))
	var direct []uint64
	for w := range d.inHand {
		if !w.job.direct {
			jobs = append(jobs, w.job.Job)
		} else if time.Since(w.since) > directFor {
			direct = append(direct, w.ID)
		}
	}
	d.mu.Unlock()
	if len(jobs) > 0 {
		if err := d.Queue.Keep(d.ctx, jobs); err != nil && d.ctx.Err() == nil {
			d.Log.Warn("telling LessorMQ that this server is still busy failed", "error", err)
		}
	}
	if len(direct) > 0 {
		if err := d.Store.KeepDeliveries(d.ctx, direct); err != nil && d.ctx.Err() == nil {
			d.Log.Warn("writing down that this server is still busy with deliveries failed", "error", err)
		}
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
	var file blob.File
	if w.content != nil {
		file = blob.Blob{ID: w.Blob, Data: w.content}.File()
	} else {
		var err error
		if file, err = d.Store.OpenKnownBlob(d.ctx, w.Blob); err != nil {
			return nil, fmt.Errorf("blob %s: %w", w.Blob, err)
		}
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
