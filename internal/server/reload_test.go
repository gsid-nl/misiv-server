// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

package server

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/gsid-nl/misiv-server/internal/config"
	"github.com/gsid-nl/misiv-server/internal/smtpin"
	"github.com/gsid-nl/misiv-server/internal/store"
)

// line is one line of the log, with what the test looks at.
type line struct {
	Level, Msg        string
	Changed, Settings []string
}

func TestReload(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "misiv-server.conf")
	write := func(content string) {
		t.Helper()
		if err := os.WriteFile(path, []byte("MISIV_DATABASE_URL=mysql://a@b/c\n"+content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	_, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(private)
	if err != nil {
		t.Fatal(err)
	}
	key := filepath.Join(dir, "dkim.pem")
	if err := os.WriteFile(key, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}

	write("MISIV_HOSTNAME=mail.example.com\n")
	c, err := config.Load(path)
	if err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	level := new(slog.LevelVar)
	log := slog.New(slog.NewJSONHandler(&buf, &slog.HandlerOptions{Level: level}))
	s := &Server{Store: store.New(nil, nil, nil), config: c, applied: c, log: log}
	o := smtpin.Options{Log: log}
	if err := receive(&o, c); err != nil {
		t.Fatal(err)
	}
	s.receiving.Store(&o)
	r := Reload{Load: func() (config.Config, error) { return config.Load(path) }, Level: level}
	logged := func() []line {
		t.Helper()
		var lines []line
		for raw := range bytes.Lines(buf.Bytes()) {
			var l line
			if err := json.Unmarshal(raw, &l); err != nil {
				t.Fatalf("%q: %v", raw, err)
			}
			lines = append(lines, l)
		}
		buf.Reset()
		return lines
	}

	write("MISIV_HOSTNAME=other.example.com\nMISIV_TRUSTED_NETWORKS=127.0.0.1\nMISIV_LOG_LEVEL=debug\nMISIV_CLAMD=/run/clamav/clamd.ctl\n" +
		"MISIV_DKIM_KEY=" + key + "\nMISIV_DKIM_SELECTOR=s1\n")
	s.reload(r)
	if now := s.receiving.Load(); !slices.Equal(now.Trusted, []netip.Prefix{netip.MustParsePrefix("127.0.0.1/32")}) || now.Clamd == nil {
		t.Errorf("smtp-in has %v and ClamAV %v", now.Trusted, now.Clamd)
	}
	if level.Level() != slog.LevelDebug {
		t.Errorf("the log is at %v", level.Level())
	}
	if k, ok := s.Store.PlatformKey("example.com"); !ok || k.Selector != "s1" {
		t.Errorf("the DKIM key: %+v, %v", k, ok)
	}
	want := []line{
		{Level: "INFO", Msg: "settings read again", Changed: []string{"MISIV_CLAMD", "MISIV_DKIM_KEY", "MISIV_DKIM_SELECTOR", "MISIV_LOG_LEVEL", "MISIV_TRUSTED_NETWORKS"}},
		{Level: "WARN", Msg: "settings changed that count after a restart", Settings: []string{"MISIV_HOSTNAME"}},
	}
	if got := logged(); !slices.EqualFunc(got, want, equal) {
		t.Errorf("the log has %+v, want %+v", got, want)
	}

	// A mistake changes nothing, and neither does a key that is not there.
	for _, wrong := range []string{"MISIV_TRUSTED_NETWORKS=nonsense\n", "MISIV_TRUSTED_NETWORKS=::1\nMISIV_DKIM_KEY=/nowhere\nMISIV_DKIM_SELECTOR=s2\n"} {
		write(wrong)
		s.reload(r)
		if now := s.receiving.Load(); !slices.Equal(now.Trusted, []netip.Prefix{netip.MustParsePrefix("127.0.0.1/32")}) {
			t.Errorf("%q: smtp-in has %v", wrong, now.Trusted)
		}
		if got := logged(); len(got) != 1 || got[0].Level != "ERROR" {
			t.Errorf("%q: the log has %+v", wrong, got)
		}
	}
	if k, ok := s.Store.PlatformKey("example.com"); !ok || k.Selector != "s1" {
		t.Errorf("the DKIM key after mistakes: %+v, %v", k, ok)
	}

	// Back as it started: what needed a restart does not any more, and what is gone is gone.
	write("MISIV_HOSTNAME=mail.example.com\n")
	s.reload(r)
	if now := s.receiving.Load(); now.Trusted != nil || now.Clamd != nil {
		t.Errorf("smtp-in has %v and ClamAV %v", now.Trusted, now.Clamd)
	}
	if _, ok := s.Store.PlatformKey("example.com"); ok {
		t.Error("the DKIM key is still there")
	}
	want = []line{{Level: "INFO", Msg: "settings read again", Changed: []string{"MISIV_CLAMD", "MISIV_DKIM_KEY", "MISIV_DKIM_SELECTOR", "MISIV_LOG_LEVEL", "MISIV_TRUSTED_NETWORKS"}}}
	if got := logged(); !slices.EqualFunc(got, want, equal) {
		t.Errorf("the log has %+v, want %+v", got, want)
	}
}

func equal(a, b line) bool {
	return a.Level == b.Level && a.Msg == b.Msg && slices.Equal(a.Changed, b.Changed) && slices.Equal(a.Settings, b.Settings)
}

// A port that another program has gives the setting to change.
func TestListenTaken(t *testing.T) {
	taken, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer taken.Close()
	address := taken.Addr().String()
	_, err = listen("MISIV_HTTP_LISTEN", address)
	if err == nil || !strings.Contains(err.Error(), "MISIV_HTTP_LISTEN="+address+": another program has this port already. Give MISIV_HTTP_LISTEN another address") {
		t.Errorf("got %v", err)
	}
	l, err := listen("MISIV_HTTP_LISTEN", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	l.Close()
}
