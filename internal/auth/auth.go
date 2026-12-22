// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

// Package auth checks the passwords people log in with, in the same way for every protocol.
package auth

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"log/slog"
	"net/netip"
	"runtime"
	"sync"
	"time"

	"golang.org/x/sync/singleflight"

	"github.com/gsid-nl/misiv-server/internal/address"
	"github.com/gsid-nl/misiv-server/internal/password"
	"github.com/gsid-nl/misiv-server/internal/stats"
	"github.com/gsid-nl/misiv-server/internal/store"
)

var (
	// ErrWrong: there is no account with this address and this password.
	ErrWrong = errors.New("wrong address or password")
	// ErrTooMany: too many logins failed from this network. Try again later.
	ErrTooMany = errors.New("too many failed logins")
)

const (
	// maxFailures is how many passwords a network may get wrong in failureWindow.
	maxFailures   = 20
	failureWindow = 10 * time.Minute
	// An answer is remembered for one to two times cacheTime, and for less when there are
	// more than maxCached of them.
	cacheTime = 30 * time.Minute
	maxCached = 50_000
	// For this long after a login the database is not even asked whether the account and the
	// password are still the same: a program often does many requests in a row.
	recentTime = 5 * time.Second
)

// User is someone who logged in.
type User struct {
	Account uint64
	// Address is the one used to log in, which can be an alias.
	Address address.Address
	// hash is of the password it was compared with.
	hash string
	// noSending and noReading are what the account cannot do now.
	noSending, noReading bool
}

// PasswordHash gives the hash of the password that somebody logged in with.
func (u User) PasswordHash() string { return u.hash }

// MaySend tells whether the account can send mail now. Who cannot, can still log in to read it.
func (u User) MaySend() bool { return !u.noSending }

// MayRead tells whether the account can get at its mail now. Who cannot, can still log in to send.
func (u User) MayRead() bool { return !u.noReading }

// key stands for an address, a password and the hash it was compared with. So a new
// password makes the old answers useless at once.
type key [sha256.Size]byte

// Authenticator is safe for use by many connections at once.
//
// Clients log in for every request or connection, and a password hash is slow on purpose,
// so it remembers the answers. It does not keep the passwords, but a keyed hash of them.
type Authenticator struct {
	store  *store.Store
	log    *slog.Logger
	now    func() time.Time
	secret [32]byte
	// nobody is compared with when there is no such account, so that takes as long.
	nobody string
	// slots bounds how many hashes are made at one time: each takes 19 MB and a processor.
	slots    chan struct{}
	verify   singleflight.Group
	mu       sync.Mutex
	answers  map[key]bool
	older    map[key]bool // answers from before rotated
	rotated  time.Time
	recent   map[key]recent
	failures map[netip.Prefix]*failures
}

type recent struct {
	user  User
	until time.Time
}

type failures struct {
	count int
	until time.Time
}

// New makes an Authenticator.
func New(s *store.Store, log *slog.Logger) *Authenticator {
	a := &Authenticator{
		store: s, log: log, now: time.Now, nobody: password.Hash(rand.Text()),
		slots: make(chan struct{}, runtime.GOMAXPROCS(0)), answers: map[key]bool{}, recent: map[key]recent{}, failures: map[netip.Prefix]*failures{},
	}
	rand.Read(a.secret[:])
	return a
}

// Login checks a password. username is an address of the account, and protocol the role that
// asks, such as imap: a wrong password is in the log with it.
func (a *Authenticator) Login(ctx context.Context, protocol string, from netip.Addr, username, pw string) (User, error) {
	return a.login(ctx, protocol, from, username, pw, true)
}

// login is Login. With ask, a wrong password makes it ask the directory whether the account has
// another one now, and then try once more.
func (a *Authenticator) login(ctx context.Context, protocol string, from netip.Addr, username, pw string, ask bool) (User, error) {
	short := a.key(username, pw)
	if user, ok := a.justNow(short); ok {
		return user, nil
	}
	var user User
	var hash string
	addr, err := address.Parse(username)
	if err == nil {
		user.Address, username = addr, addr.String()
		// So a removed account or a new password counts within seconds.
		var c store.Credentials
		c, err = a.store.Login(ctx, addr.Local, addr.Domain)
		user.Account, hash, user.noSending, user.noReading = c.Account, c.PasswordHash, c.NoSending, c.NoReading
		user.hash = hash
		if err != nil && !errors.Is(err, store.ErrNotFound) {
			return User{}, err
		}
	}
	k := a.key(username, hash, pw)
	ok, known := a.answer(k)
	if !known {
		// Only for what is new here: someone who logged in before is never shut out by
		// others, and a program with an old password that tries all day is one failure.
		network := networkOf(from)
		if a.blocked(network) {
			stats.Count(stats.LoginsBlocked, user.Address.Domain)
			return User{}, ErrTooMany
		}
		result, err, _ := a.verify.Do(string(k[:]), func() (any, error) {
			if ok, known := a.answer(k); known {
				return verified{ok: ok}, nil
			}
			// Others can be waiting for this too, so it does not stop when one leaves.
			ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 20*time.Second)
			defer cancel()
			select {
			case a.slots <- struct{}{}:
				defer func() { <-a.slots }()
			case <-ctx.Done():
				return verified{}, ctx.Err()
			}
			compare := hash
			if hash == "" {
				compare = a.nobody
			}
			ok, err := password.Verify(compare, pw)
			if err != nil {
				return verified{}, err
			}
			ok = ok && hash != ""
			a.remember(k, ok)
			if !ok && hash != "" && ask && a.store.Refresh(ctx, user.Address) {
				return verified{again: true}, nil
			}
			if !ok {
				a.failed(network)
				stats.Count(stats.LoginsFailed, user.Address.Domain)
				// packaging/crowdsec reads this line.
				a.log.Warn("login failed", "role", protocol, "address", username, "ip", from.String())
				return verified{}, nil
			}
			return verified{ok: true, hash: a.upgrade(ctx, user.Account, username, hash, pw)}, nil
		})
		if err != nil {
			return User{}, err
		}
		v := result.(verified)
		if v.again {
			return a.login(ctx, protocol, from, username, pw, false)
		}
		if ok = v.ok; v.hash != "" {
			user.hash = v.hash
		}
	}
	if !ok {
		return User{}, ErrWrong
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	now := a.now()
	if len(a.recent) >= 10_000 {
		clear(a.recent)
	}
	a.recent[short] = recent{user, now.Add(recentTime)}
	return user, nil
}

// verified is what a check of a password found: whether it was right, and the new hash of an
// outdated one.
type verified struct {
	ok   bool
	hash string
	// again: the directory had a change of the account, so the password is checked once more.
	again bool
}

// upgrade gives an account that came from another mail server, with a hash of another kind, one
// of Argon2id for the password that was right, and returns that hash. It returns "" when the hash
// was not outdated, or when it changed meanwhile. Who logged in with the old hash elsewhere is
// out within minutes, as after a new password, and logs in again with the new one.
func (a *Authenticator) upgrade(ctx context.Context, account uint64, username, hash, pw string) string {
	if !password.Outdated(hash) {
		return ""
	}
	newHash := password.Hash(pw)
	changed, err := a.store.UpgradePassword(ctx, account, hash, newHash)
	if err != nil {
		a.log.Error("storing a new hash of a password", "address", username, "error", err)
		return ""
	}
	if !changed {
		return ""
	}
	a.remember(a.key(username, newHash, pw), true)
	a.log.Info("a password got a hash of Argon2id", "address", username)
	return newHash
}

// Still tells whether somebody who logged in before still can: a connection can be open for
// weeks, and by then the account is gone or has another password.
func (a *Authenticator) Still(ctx context.Context, user User) (bool, error) {
	c, err := a.store.Login(ctx, user.Address.Local, user.Address.Domain)
	if errors.Is(err, store.ErrNotFound) {
		return false, nil
	}
	return c.Account == user.Account && c.PasswordHash == user.hash && c.NoSending == user.noSending && c.NoReading == user.noReading, err
}

func (a *Authenticator) justNow(k key) (User, bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	r, ok := a.recent[k]
	if ok && !a.now().Before(r.until) {
		delete(a.recent, k)
		ok = false
	}
	return r.user, ok
}

func (a *Authenticator) key(parts ...string) key {
	mac := hmac.New(sha256.New, a.secret[:])
	for _, part := range parts {
		sum := sha256.Sum256([]byte(part))
		mac.Write(sum[:])
	}
	return key(mac.Sum(nil))
}

func (a *Authenticator) answer(k key) (ok, known bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.rotate()
	if ok, known = a.answers[k]; known {
		return ok, true
	}
	if ok, known = a.older[k]; known {
		a.answers[k] = ok
	}
	return ok, known
}

func (a *Authenticator) remember(k key, ok bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.rotate()
	a.answers[k] = ok
}

// rotate forgets the answers that were not used for a while.
func (a *Authenticator) rotate() {
	now := a.now()
	if len(a.answers) < maxCached && now.Sub(a.rotated) < cacheTime {
		return
	}
	a.older, a.answers, a.rotated = a.answers, map[key]bool{}, now
}

func networkOf(ip netip.Addr) netip.Prefix {
	ip = ip.Unmap().WithZone("")
	bits := 32
	if ip.Is6() {
		bits = 64 // what one customer gets, at least
	}
	network, _ := ip.Prefix(bits)
	return network
}

func (a *Authenticator) blocked(network netip.Prefix) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	f := a.failures[network]
	return f != nil && f.count >= maxFailures && a.now().Before(f.until)
}

func (a *Authenticator) failed(network netip.Prefix) {
	a.mu.Lock()
	defer a.mu.Unlock()
	now := a.now()
	f := a.failures[network]
	if f == nil || !now.Before(f.until) {
		if len(a.failures) >= 10_000 {
			for n, f := range a.failures {
				if !now.Before(f.until) {
					delete(a.failures, n)
				}
			}
		}
		f = &failures{until: now.Add(failureWindow)}
		a.failures[network] = f
	}
	f.count++
}
