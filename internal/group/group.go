// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

// Package group runs functions at the same time.
package group

import (
	"fmt"
	"runtime/debug"
	"sync"
)

// Group runs functions at the same time. When one panics, Wait does: there the server can catch
// it, and it ends only the connection that it was for. In a goroutine of its own it would end
// the server.
type Group struct {
	wait  sync.WaitGroup
	mu    sync.Mutex
	panic error
}

// Go runs a function.
func (g *Group) Go(f func()) {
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

// Wait waits until all are done.
func (g *Group) Wait() {
	g.wait.Wait()
	if g.panic != nil {
		panic(g.panic)
	}
}
