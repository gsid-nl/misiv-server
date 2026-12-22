// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

package auth

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/gsid-nl/misiv-server/internal/address"
	"github.com/gsid-nl/misiv-server/internal/changes"
	"github.com/gsid-nl/misiv-server/internal/password"
	"github.com/gsid-nl/misiv-server/internal/stats"
	"github.com/gsid-nl/misiv-server/internal/store"
	"github.com/gsid-nl/misiv-server/internal/testblobs"
	"github.com/gsid-nl/misiv-server/internal/testdb"
)

func TestLogin(t *testing.T) {
	database := testdb.New(t)
	blobs := testblobs.New(t, database, t.TempDir())
	s := store.New(database, blobs, changes.NewHub())
	ctx := context.Background()
	if err := s.AddDomain(ctx, "example.com"); err != nil {
		t.Fatal(err)
	}
	add := func(name, hash string) uint64 {
		id, err := s.AddAccount(ctx, store.NewAccount{Address: address.Address{Local: name, Domain: "example.com"}, PasswordHash: hash})
		if err != nil {
			t.Fatal(err)
		}
		return id
	}
	ada := add("ada", password.Hash("correct horse"))
	add("none", "")
	a := New(s, slog.New(slog.DiscardHandler))
	stats.Take()
	now := time.Now()
	a.now = func() time.Time { return now }
	home, elsewhere := netip.MustParseAddr("2001:db8::1"), netip.MustParseAddr("192.0.2.1")
	login := func(from netip.Addr, username, pw string, want error) {
		t.Helper()
		user, err := a.Login(ctx, "imap", from, username, pw)
		if !errors.Is(err, want) || err == nil && user.Account != ada {
			t.Errorf("%s with %q: %+v, %v; want %v", username, pw, user, err, want)
		}
	}

	login(home, "Ada@Example.com", "correct horse", nil)
	login(home, "ada@example.com", "battery staple", ErrWrong)
	login(home, "nobody@example.com", "correct horse", ErrWrong)
	login(home, "not an address", "", ErrWrong)
	login(home, "none@example.com", "", ErrWrong)
	// The same mistake again and again is one.
	for range 50 {
		login(home, "ada@example.com", "battery staple", ErrWrong)
	}
	for i := range maxFailures - 4 {
		login(netip.MustParseAddr(fmt.Sprintf("2001:db8::%d", i+2)), "ada@example.com", fmt.Sprint("guess ", i), ErrWrong)
	}
	login(home, "ada@example.com", "another guess", ErrTooMany)
	login(elsewhere, "ada@example.com", "another guess", ErrWrong)
	login(home, "ada@example.com", "correct horse", nil) // was right before
	now = now.Add(failureWindow)
	login(home, "ada@example.com", "a guess later", ErrWrong)

	if _, err := database.Exec("UPDATE accounts SET password_hash = ? WHERE id = ?", password.Hash("battery staple"), ada); err != nil {
		t.Fatal(err)
	}
	now = now.Add(recentTime)
	login(home, "ada@example.com", "correct horse", ErrWrong)
	login(home, "ada@example.com", "battery staple", nil)

	var group sync.WaitGroup
	for i := range 50 {
		group.Go(func() {
			if _, err := a.Login(ctx, "imap", elsewhere, "ada@example.com", []string{"battery staple", "wrong"}[i%2]); (err == nil) != (i%2 == 0) {
				t.Error(err)
			}
		})
	}
	group.Wait()
	for range 3 {
		now = now.Add(cacheTime)
		login(home, "ada@example.com", "battery staple", nil)
	}
	if len(a.older)+len(a.answers) > 2 {
		t.Errorf("%d answers are kept", len(a.older)+len(a.answers))
	}
	got := counted()
	for name, want := range map[string]int64{"logins.failed": maxFailures + 4, "logins.failed/example.com": maxFailures + 3, "logins.blocked/example.com": 1} {
		if got[name] != want {
			t.Errorf("%s: %d counted, expected %d", name, got[name], want)
		}
	}
}

// counted gives what was counted since the last time, as name/domain.
// An account from another mail server gets a hash of Argon2id when it logs in.
func TestUpgrade(t *testing.T) {
	database := testdb.New(t)
	blobs := testblobs.New(t, database, t.TempDir())
	s := store.New(database, blobs, changes.NewHub())
	ctx := context.Background()
	if err := s.AddDomain(ctx, "example.com"); err != nil {
		t.Fatal(err)
	}
	old := "$6$saltstring$svn8UoSVapNtMuq1ukKS4tPQd8iKwSMHWjl/O817G3uBnIFNjnQJuesI68u4OTLiBFdcbYEdFCoEOfaS35inz1"
	ada, err := s.AddAccount(ctx, store.NewAccount{Address: address.Address{Local: "ada", Domain: "example.com"}, PasswordHash: old})
	if err != nil {
		t.Fatal(err)
	}
	a := New(s, slog.New(slog.DiscardHandler))
	from := netip.MustParseAddr("192.0.2.1")
	if _, err := a.Login(ctx, "imap", from, "ada@example.com", "Hello world"); !errors.Is(err, ErrWrong) {
		t.Errorf("a wrong password: %v", err)
	}
	if c, _ := s.Login(ctx, "ada", "example.com"); c.PasswordHash != old {
		t.Errorf("a wrong password changed the hash to %q", c.PasswordHash)
	}
	user, err := a.Login(ctx, "imap", from, "ada@example.com", "Hello world!")
	if err != nil || user.Account != ada {
		t.Fatalf("%+v, %v", user, err)
	}
	c, err := s.Login(ctx, "ada", "example.com")
	hash := c.PasswordHash
	if err != nil || password.Outdated(hash) || user.PasswordHash() != hash {
		t.Errorf("the hash is %q, the login has %q: %v", hash, user.PasswordHash(), err)
	}
	if still, err := a.Still(ctx, user); !still || err != nil {
		t.Errorf("still: %v, %v", still, err)
	}
	if again, err := a.Login(ctx, "imap", from, "ada@example.com", "Hello world!"); err != nil || again.PasswordHash() != hash {
		t.Errorf("again: %+v, %v", again, err)
	}

	// A hash of DES does not look further than the first eight characters, the new one does.
	old, err = password.Imported("{CRYPT}./DA5yokVJ1R2")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.AddAccount(ctx, store.NewAccount{Address: address.Address{Local: "grace", Domain: "example.com"}, PasswordHash: old}); err != nil {
		t.Fatal(err)
	}
	for _, login := range []struct {
		password string
		want     error
	}{{"correct-horse", ErrWrong}, {"correct horse", nil}, {"correct house", ErrWrong}, {"correct horse", nil}} {
		if _, err := a.Login(ctx, "imap", from, "grace@example.com", login.password); !errors.Is(err, login.want) {
			t.Errorf("grace with %q: %v, want %v", login.password, err, login.want)
		}
	}
	if c, err := s.Login(ctx, "grace", "example.com"); err != nil || password.Outdated(c.PasswordHash) {
		t.Errorf("the hash of grace is %q, %v", c.PasswordHash, err)
	}
}

func counted() map[string]int64 {
	m := map[string]int64{}
	for _, st := range stats.Take() {
		k := st.Name
		if st.Domain != "" {
			k += "/" + st.Domain
		}
		m[k] = st.Count
	}
	return m
}

// Who switched off sending or reading has to log in again, and then knows what it may do.
func TestSwitches(t *testing.T) {
	database := testdb.New(t)
	s := store.New(database, testblobs.New(t, database, t.TempDir()), changes.NewHub())
	ctx := context.Background()
	if err := s.AddDomain(ctx, "example.com"); err != nil {
		t.Fatal(err)
	}
	account, err := s.AddAccount(ctx, store.NewAccount{Address: address.Address{Local: "ada", Domain: "example.com"}, PasswordHash: password.Hash("battery staple")})
	if err != nil {
		t.Fatal(err)
	}
	a := New(s, slog.New(slog.DiscardHandler))
	from := netip.MustParseAddr("192.0.2.1")
	user, err := a.Login(ctx, "imap", from, "ada@example.com", "battery staple")
	if err != nil || !user.MaySend() || !user.MayRead() {
		t.Fatal(user, err)
	}
	yes := true
	if err := s.UpdateAccount(ctx, account, store.AccountUpdate{NoSending: &yes}); err != nil {
		t.Fatal(err)
	}
	if still, err := a.Still(ctx, user); still || err != nil {
		t.Errorf("still logged in: %v", err)
	}
	a.now = func() time.Time { return time.Now().Add(time.Minute) }
	if user, err = a.Login(ctx, "imap", from, "ada@example.com", "battery staple"); err != nil || user.MaySend() || !user.MayRead() {
		t.Errorf("may send %v, read %v: %v", user.MaySend(), user.MayRead(), err)
	}
}

// A wrong password is in the log with the protocol it came over, for those who look and for
// CrowdSec.
func TestFailedLoginLog(t *testing.T) {
	database := testdb.New(t)
	s := store.New(database, testblobs.New(t, database, t.TempDir()), changes.NewHub())
	ctx := context.Background()
	if err := s.AddDomain(ctx, "example.com"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.AddAccount(ctx, store.NewAccount{Address: address.Address{Local: "ada", Domain: "example.com"}, PasswordHash: password.Hash("correct horse")}); err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	a := New(s, slog.New(slog.NewJSONHandler(&buf, nil)))
	if _, err := a.Login(ctx, "submission", netip.MustParseAddr("192.0.2.1"), "ada@example.com", "wrong"); !errors.Is(err, ErrWrong) {
		t.Fatalf("a wrong password: %v", err)
	}
	var line struct{ Msg, Role, Address, IP string }
	if err := json.Unmarshal(buf.Bytes(), &line); err != nil {
		t.Fatalf("%q: %v", buf.String(), err)
	}
	if want := (struct{ Msg, Role, Address, IP string }{"login failed", "submission", "ada@example.com", "192.0.2.1"}); line != want {
		t.Errorf("the log has %+v, want %+v", line, want)
	}
}
