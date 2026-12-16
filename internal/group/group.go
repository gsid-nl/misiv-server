// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

// Package group runs functions at the same time, and keeps a bug in one thing the server does from
// ending everything else: a panic that nobody catches ends the whole program.
package group

import (
	"fmt"
	"runtime/debug"
	"sync"
)

// Crash is the error that Try makes of a panic.
type Crash struct {
	Value any
	Stack []byte
}

func (c *Crash) Error() string { return fmt.Sprintf("crash: %v\n%s", c.Value, c.Stack) }

// crash is for what recover gives. A crash that went through Wait keeps the stack of where it was.
func crash(p any) *Crash {
	if c, ok := p.(*Crash); ok {
		return c
	}
	return &Crash{p, debug.Stack()}
}

// Try runs a function, and gives a panic in it as an error, a *Crash. Locks that the function takes
// need a defer to let them go.
func Try(f func() error) (err error) {
	defer func() {
		if p := recover(); p != nil {
			err = crash(p)
		}
	}()
	return f()
}

// Group runs functions at the same time. When one panics, Wait does: there the server can catch
// it, and it ends only the connection that it was for. In a goroutine of its own it would end
// the server.
type Group struct {
	wait  sync.WaitGroup
	mu    sync.Mutex
	panic *Crash
}

// Go runs a function.
func (g *Group) Go(f func()) {
	g.wait.Go(func() {
		defer func() {
			if p := recover(); p != nil {
				g.mu.Lock()
				defer g.mu.Unlock()
				g.panic = crash(p)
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
