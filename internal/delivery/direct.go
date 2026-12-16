// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

package delivery

import (
	"context"
	"sync"
	"time"

	"github.com/gsid-nl/misiv-server/internal/queue"
	"github.com/gsid-nl/misiv-server/internal/store"
)

const (
	// directWaiting is how many deliveries can wait for room in this process.
	directWaiting = 1000
	// directFor is how long. It is much shorter than the time after which the database says that a
	// delivery is lost: another server could get it then.
	directFor = time.Minute
)

// Direct hands a new delivery to the role delivery in the same process, so the first attempt does
// not go through the queue. Nothing is lost when that process stops: the database knows what is not
// delivered.
type Direct struct {
	mu      sync.RWMutex
	open    bool
	waiting chan offered
}

type offered struct {
	store.Due
	at time.Time
}

func (o offered) job() job { return job{Job: queue.Job{Delivery: o.Delivery}, direct: true} }

// NewDirect makes one. It takes nothing until Run has it.
func NewDirect() *Direct { return &Direct{waiting: make(chan offered, directWaiting)} }

// Offer gives a delivery that is due now. It is false when the queue must have it.
func (d *Direct) Offer(due store.Due) bool {
	d.mu.RLock()
	defer d.mu.RUnlock()
	if !d.open {
		return false
	}
	select {
	case d.waiting <- offered{due, time.Now()}:
		return true
	default:
		return false
	}
}

func (d *Direct) set(open bool) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.open = open
}

// takeDirect gets deliveries from the other roles in this process, until the context is done.
func (d *deliverer) takeDirect(ctx context.Context) {
	d.Direct.set(true)
	defer func() {
		d.Direct.set(false)
		d.toQueue(nil)
	}()
	for {
		// A slot first: what waits for one can still go to the queue.
		select {
		case d.slots <- struct{}{}:
		case <-ctx.Done():
			return
		case <-time.After(directFor):
			d.toQueue(nil)
			continue
		}
		var jobs []job
		slots := 1
		select {
		case o := <-d.Direct.waiting:
			if time.Since(o.at) > directFor {
				// Those behind it wait long too.
				d.toQueue(&o)
				break
			}
			jobs = append(jobs, o.job())
			for more := true; more && len(jobs) < 100; {
				if more = d.moreSlots(1) == 1; !more {
					break
				}
				slots++
				select {
				case o := <-d.Direct.waiting:
					jobs = append(jobs, o.job())
				default:
					more = false
				}
			}
		case <-ctx.Done():
		}
		used := 0
		if len(jobs) > 0 {
			var err error
			if used, err = d.begin(jobs); err != nil {
				d.Log.Error("beginning with new messages failed, they are tried again", "count", len(jobs), "error", err)
			}
		}
		for range slots - used {
			<-d.slots
		}
		if ctx.Err() != nil {
			return
		}
	}
}

// toQueue gives everything that waits to the queue, and first when there is one.
func (d *deliverer) toQueue(first *offered) {
	var list []store.Due
	if first != nil {
		list = append(list, first.Due)
	}
	for more := true; more; {
		select {
		case o := <-d.Direct.waiting:
			list = append(list, o.Due)
		default:
			more = false
		}
	}
	if len(list) == 0 {
		return
	}
	if err := d.Queue.Add(context.WithoutCancel(d.ctx), list); err != nil {
		// The database says later that they are lost.
		d.Log.Warn("putting messages in LessorMQ failed, so they go minutes later", "count", len(list), "error", err)
	}
}
