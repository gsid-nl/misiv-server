// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

package mailauth

import (
	"fmt"
	"runtime/debug"
	"sync"
)

// group runs functions at the same time. When one panics, Wait does: there it ends the
// connection that the message came from. In a goroutine of its own it ends the server.
type group struct {
	wait  sync.WaitGroup
	mu    sync.Mutex
	panic error
}

func (g *group) Go(f func()) {
	g.wait.Go(func() {
		defer func() {
			if p := recover(); p != nil {
				g.mu.Lock()
				defer g.mu.Unlock()
				g.panic = fmt.Errorf("%v\n%s", p, debug.Stack())
			}
		}()
		f()
	})
}

func (g *group) Wait() {
	g.wait.Wait()
	if g.panic != nil {
		panic(g.panic)
	}
}
