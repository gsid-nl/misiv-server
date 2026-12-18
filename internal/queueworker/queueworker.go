// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

// Package queueworker is the role queue: it takes the messages in the queue folder into the
// database, makes their files the blobs as they are, and hands what must be sent to the role
// delivery. A file goes once the database and the blob store have it on their disks. One that
// cannot be taken in goes to the folder failed after a while (see queuedir.Dir.Fail).
package queueworker

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"slices"
	"sync"
	"time"

	"golang.org/x/sync/errgroup"

	"github.com/gsid-nl/misiv-server/internal/blob"
	"github.com/gsid-nl/misiv-server/internal/outbox"
	"github.com/gsid-nl/misiv-server/internal/queuedir"
	"github.com/gsid-nl/misiv-server/internal/stats"
	"github.com/gsid-nl/misiv-server/internal/store"
)

// Options are what the role needs.
type Options struct {
	Dir   *queuedir.Dir
	Store *store.Store
	// Outbox is nil on a server that does not send.
	Outbox *outbox.Outbox
	// Workers is how many messages are taken in at the same time; 0 is 32.
	Workers int
	Log     *slog.Logger
}

// again is when a message that failed is tried again the first time; each time after that it
// waits twice as long, up to wait. Tests make it shorter.
var again = 10 * time.Second

const (
	wait = time.Hour
	// cleanEvery is how often the files that are done are removed.
	cleanEvery = 50 * time.Millisecond
	// leftEvery is how often envelopes that lost their message are looked for.
	leftEvery = time.Minute
	// permanentTries is how often a message is tried with an error that does not go away by
	// itself, and lifetime how long with another one, before it goes to the folder failed.
	permanentTries = 3
	lifetime       = 5 * 24 * time.Hour
)

// errGone: the queue file is gone, so another worker took it.
var errGone = errors.New("the queue file is gone")

// errNowhere: the accounts of a message were removed, and it goes nowhere else.
var errNowhere = fmt.Errorf("%w: the accounts of the message were removed", store.ErrNotFound)

type job struct {
	name string
	// check: it may not be whole, see queuedir.Watch.
	check bool
}

type done struct {
	name    string
	adopted bool
	at      time.Time
}

// Worker takes in what is in the queue folder.
type Worker struct {
	Options
	// keep is how long a file stays after its rows are committed: until the database has
	// them on its disk.
	keep time.Duration
	jobs chan job

	mu    sync.Mutex
	busy  map[string]bool
	tries map[string]int
	done  []done
}

// New makes a Worker.
func New(o Options) *Worker {
	if o.Workers <= 0 {
		o.Workers = 32
	}
	return &Worker{Options: o, jobs: make(chan job, 10_000), busy: map[string]bool{}, tries: map[string]int{}}
}

// Run takes messages in until the context is done.
func (w *Worker) Run(ctx context.Context) error {
	var err error
	if w.keep, err = w.Store.Durable(ctx); err != nil {
		if ctx.Err() != nil {
			// Stopped right after it started.
			return nil
		}
		return err
	}
	if w.keep > 0 {
		w.Log.Info("the database does not wait for its disk at every commit, so queue files stay a while after theirs", "keep", w.keep)
	}
	group, ctx := errgroup.WithContext(ctx)
	for range w.Workers {
		group.Go(func() error {
			for {
				select {
				case <-ctx.Done():
					return nil
				case j := <-w.jobs:
					w.process(ctx, j)
				}
			}
		})
	}
	group.Go(func() error { w.clean(ctx); return nil })
	group.Go(func() error { return w.Dir.Watch(ctx, w.found) })
	return group.Wait()
}

func (w *Worker) found(name string, check bool) {
	w.mu.Lock()
	if w.busy[name] {
		w.mu.Unlock()
		return
	}
	w.busy[name] = true
	w.mu.Unlock()
	w.jobs <- job{name, check}
}

func (w *Worker) forget(name string) {
	w.mu.Lock()
	delete(w.busy, name)
	delete(w.tries, name)
	w.mu.Unlock()
}

func (w *Worker) process(ctx context.Context, j job) {
	adopted, err := w.take(ctx, j.name, j.check)
	switch {
	case errors.Is(err, errGone):
		w.forget(j.name)
	case err != nil && ctx.Err() == nil:
		w.mu.Lock()
		tries := w.tries[j.name]
		w.tries[j.name]++
		w.mu.Unlock()
		if w.giveUp(j.name, err, tries+1) {
			return
		}
		after := min(again<<min(tries, 20), wait)
		w.Log.Error("a message in the queue folder waits", "name", j.name, "again", after, "error", err)
		time.AfterFunc(after, func() { w.jobs <- j })
	case err == nil:
		w.finished(j.name, adopted)
	}
}

// permanent tells whether an error stays when a message is tried again.
func permanent(err error) bool {
	return errors.Is(err, queuedir.ErrUnreadable) || errors.Is(err, store.ErrNotFound) || errors.Is(err, store.ErrInvalid)
}

// giveUp moves a message to the folder failed when it was tried long enough, and tells whether
// it did.
func (w *Worker) giveUp(name string, err error, tries int) bool {
	made, madeErr := w.Dir.Made(name)
	if madeErr != nil || !(permanent(err) && tries >= permanentTries || time.Since(made) > lifetime) {
		return false
	}
	if err := w.Dir.Fail(name, err.Error()); err != nil {
		w.Log.Error("a message in the queue folder cannot go to the folder failed", "name", name, "error", err)
		return false
	}
	stats.Count(stats.QueueFailed)
	w.Log.Error("a message in the queue folder failed for good, and is in the folder failed now", "name", name, "tries", tries, "error", err)
	w.forget(name)
	// Somebody can have put it back already, before it was forgotten.
	if w.Dir.Exists(name) {
		w.found(name, false)
	}
	return true
}

// take takes a message into the database. adopted tells that its file is a blob now, or that
// its bytes are in the blob store without a sync: SyncAdopted comes before the file goes.
func (w *Worker) take(ctx context.Context, name string, check bool) (adopted bool, err error) {
	e, m, err := w.Dir.Read(name)
	if errors.Is(err, queuedir.ErrDone) {
		return false, nil
	}
	if errors.Is(err, fs.ErrNotExist) {
		return false, errGone
	}
	if err != nil {
		return false, err
	}
	defer m.Close()
	var content *blob.Spool
	var isBlob bool
	if e.Ref != (blob.Ref{}) {
		if check && !whole(m, e.Ref) {
			// Its sender never heard that it was safe.
			w.Log.Warn("a queue file that is not whole is removed", "name", name)
			return false, nil
		}
		// A blob store that cannot adopt it, or a message in the log, gets its bytes with the
		// message: one that defers needs SyncAdopted too before it leaves the queue folder.
		err := store.ErrNoAdopt
		if !queuedir.InLog(name) {
			err = w.Store.Adopt(w.Dir.Path(name), e.Ref.ID)
		}
		switch {
		case err == nil:
			adopted, isBlob = true, true
		case errors.Is(err, store.ErrNoAdopt):
			adopted = w.Store.Defers()
		default:
			return false, err
		}
		content = blob.ReaderSpool(m, nil, e.Ref)
	}
	var due []store.Due
	switch {
	case e.Kind == queuedir.In && e.Route != nil && content != nil:
		var arrival store.Arrival
		arrival, err = w.Store.DeliverQueued(ctx, name, isBlob, *e.Route, e.Role, content, e.Received, e.Forwards, e.Junk)
		if errors.Is(err, store.ErrExists) {
			// It was taken in before the server stopped.
			return adopted, nil
		}
		if err != nil {
			if route, changed := w.withoutRemoved(ctx, name, *e.Route); changed {
				if len(route.Accounts) == 0 && len(e.Forwards) == 0 {
					return adopted, errNowhere
				}
				if arrival, err = w.Store.DeliverQueued(ctx, name, isBlob, route, e.Role, content, e.Received, e.Forwards, e.Junk); errors.Is(err, store.ErrExists) {
					return adopted, nil
				}
			}
		}
		due = arrival.Due
	case e.Kind == queuedir.Out && e.Out != nil:
		o := *e.Out
		o.Content = content
		if _, due, err = w.Store.AddOutgoingQueued(ctx, o, isBlob); errors.Is(err, store.ErrExists) {
			// It was taken in before the server stopped.
			err = nil
		}
	default:
		err = fmt.Errorf("%w: of kind %q", queuedir.ErrUnreadable, e.Kind)
	}
	if err != nil {
		return adopted, err
	}
	if len(due) > 0 && w.Outbox != nil {
		w.Outbox.Publish(due)
	}
	return adopted, nil
}

// withoutRemoved takes the accounts that were removed since a message came out of its route,
// and tells whether there were any. Those of a message have gone.
func (w *Worker) withoutRemoved(ctx context.Context, name string, route store.Route) (store.Route, bool) {
	removed, err := w.Store.RemovedAccounts(ctx, route.Accounts)
	if err != nil || len(removed) == 0 {
		return route, false
	}
	w.Log.Warn("accounts were removed before a message for them was taken in, so it is not for them", "name", name, "accounts", removed)
	for _, account := range removed {
		route.Drop(account)
	}
	return route, true
}

// whole tells whether a message has the bytes of the hash.
func whole(m queuedir.Message, ref blob.Ref) bool {
	h := sha256.New()
	n, err := io.Copy(h, io.NewSectionReader(m, 0, 1<<62))
	return err == nil && n == ref.Size && blob.ID(h.Sum(nil)) == ref.ID
}

func (w *Worker) finished(name string, adopted bool) {
	w.mu.Lock()
	w.done = append(w.done, done{name, adopted, time.Now()})
	w.mu.Unlock()
}

// clean removes the files that are done, once the database and the blob store have them on
// their disks, until the context is done.
func (w *Worker) clean(ctx context.Context) {
	tick := time.NewTicker(cleanEvery)
	defer tick.Stop()
	lastLeft := time.Time{}
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
		w.remove(time.Now().Add(-w.keep))
		if time.Since(lastLeft) > leftEvery {
			lastLeft = time.Now()
			if err := w.Dir.Leftovers(); err != nil {
				w.Log.Error("removing envelopes without a message", "error", err)
			}
		}
	}
}

// remove removes the files that were done before a time.
func (w *Worker) remove(before time.Time) {
	w.mu.Lock()
	n := 0
	for n < len(w.done) && !w.done[n].at.After(before) {
		n++
	}
	ready := append([]done(nil), w.done[:n]...)
	w.done = w.done[n:]
	w.mu.Unlock()
	if len(ready) == 0 {
		return
	}
	if slices.ContainsFunc(ready, func(d done) bool { return d.adopted }) {
		if err := w.Store.SyncAdopted(); err != nil {
			// They stay, and are tried again.
			w.Log.Error("syncing blobs", "error", err)
			w.mu.Lock()
			w.done = append(ready, w.done...)
			w.mu.Unlock()
			return
		}
	}
	for _, d := range ready {
		if err := w.Dir.Remove(d.name); err != nil {
			w.Log.Error("removing a queue file", "name", d.name, "error", err)
		}
		w.forget(d.name)
	}
}

// Through puts messages in the folder and takes them in at once, where Run does that a moment
// later: for tests, which look at what it did right after.
type Through struct{ *Worker }

// Put is queuedir.Dir.Put, and takes the message in.
func (t Through) Put(e queuedir.Envelope, content *blob.Spool) (string, error) {
	name, err := t.Dir.Put(e, content)
	if err != nil {
		return name, err
	}
	adopted, err := t.take(context.Background(), name, false)
	if err != nil {
		return name, err
	}
	t.finished(name, adopted)
	t.remove(time.Now())
	return name, nil
}

// NewThrough makes a Through with a queue folder in path, for an outbox, which it is the folder
// of then.
func NewThrough(path string, s *store.Store, box *outbox.Outbox, log *slog.Logger) (Through, error) {
	dir, err := queuedir.Open(path)
	if err != nil {
		return Through{}, err
	}
	t := Through{New(Options{Dir: dir, Store: s, Outbox: box, Log: log})}
	if box != nil {
		box.Folder = t
	}
	return t, nil
}
