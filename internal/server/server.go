// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

// Package server runs the roles of one server in one process.
package server

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"golang.org/x/sync/errgroup"

	"github.com/gsid-nl/misiv-server/internal/auth"
	"github.com/gsid-nl/misiv-server/internal/blob"
	"github.com/gsid-nl/misiv-server/internal/certs"
	"github.com/gsid-nl/misiv-server/internal/changes"
	"github.com/gsid-nl/misiv-server/internal/config"
	"github.com/gsid-nl/misiv-server/internal/db"
	"github.com/gsid-nl/misiv-server/internal/jmap"
	"github.com/gsid-nl/misiv-server/internal/mailauth"
	"github.com/gsid-nl/misiv-server/internal/smtpin"
	"github.com/gsid-nl/misiv-server/internal/store"
	"github.com/gsid-nl/misiv-server/internal/worker"
)

// Server is what the roles share.
type Server struct {
	Store  *store.Store
	Hub    *changes.Hub
	config config.Config
	log    *slog.Logger
	close  func() error
}

// A role is a part of the server that can run in a process of its own, on another server.
// start opens what it listens on and returns the function that runs it. That one returns
// nil once the context is done; an error stops the whole process, so that systemd starts it
// again.
type role struct {
	name  string
	start func(s *Server) (run func(ctx context.Context) error, err error)
}

var roles = []role{
	{"smtp-in", startSMTPIn},
	{"jmap", startJMAP},
	{"worker", func(s *Server) (func(context.Context) error, error) {
		return func(ctx context.Context) error { return worker.Run(ctx, s.Store, s.log) }, nil
	}},
}

func startSMTPIn(s *Server) (func(context.Context) error, error) {
	if s.config.Hostname == "" {
		return nil, errors.New("MISIV_HOSTNAME is not set: it is the name of this server in the MX records")
	}
	options := smtpin.Options{
		Hostname: s.config.Hostname, MaxMessageBytes: s.config.MaxMessageBytes,
		Store: s.Store, Checker: mailauth.New(net.DefaultResolver, s.config.TrustedARCSealers...), Log: s.log.With("role", "smtp-in"),
		MaxConnections: s.config.SMTPMaxConnections, MaxConnectionsPerIP: s.config.SMTPMaxConnectionsPerIP,
	}
	var err error
	if options.Spooler, err = blob.NewSpooler(filepath.Join(s.config.DataDir, "spool")); err != nil {
		return nil, err
	}
	if s.config.TLSCertificate == "" {
		s.log.Warn("MISIV_TLS_CERTIFICATE is not set: mail comes in without encryption")
	} else if options.TLS, err = certs.Load(s.config.TLSCertificate, s.config.TLSKey, s.log); err != nil {
		return nil, err
	}
	listener, err := net.Listen("tcp", s.config.SMTPListen)
	if err != nil {
		return nil, err
	}
	return func(ctx context.Context) error { return smtpin.Serve(ctx, listener, options) }, nil
}

func startJMAP(s *Server) (func(context.Context) error, error) {
	listener, err := net.Listen("tcp", s.config.JMAPListen)
	if err != nil {
		return nil, err
	}
	log := s.log.With("role", "jmap")
	var encryption *tls.Config
	if addr, ok := listener.Addr().(*net.TCPAddr); ok && addr.IP.IsLoopback() {
		log.Info("only for this machine, so without encryption: put a reverse proxy in front of it", "address", addr.String())
	} else if s.config.TLSCertificate == "" {
		return nil, errors.Join(errors.New("MISIV_TLS_CERTIFICATE is not set, and passwords are not read without encryption: "+
			"set it, or make MISIV_JMAP_LISTEN an address of this machine only, for a reverse proxy"), listener.Close())
	} else if encryption, err = certs.Load(s.config.TLSCertificate, s.config.TLSKey, s.log); err != nil {
		return nil, errors.Join(err, listener.Close())
	}
	spooler, err := blob.NewSpooler(filepath.Join(s.config.DataDir, "spool"))
	if err != nil {
		return nil, errors.Join(err, listener.Close())
	}
	handler := jmap.New(jmap.Options{
		Store: s.Store, Hub: s.Hub, Auth: auth.New(s.Store, log), Spooler: spooler, MaxUploadBytes: s.config.MaxMessageBytes, Log: log,
	})
	return func(ctx context.Context) error { return jmap.Serve(ctx, listener, encryption, handler) }, nil
}

// Open connects to the database, brings its schema up to date and opens the messages.
func Open(ctx context.Context, c config.Config, log *slog.Logger) (*Server, error) {
	blobs, err := blob.NewDisk(filepath.Join(c.DataDir, "blobs"))
	if err != nil {
		return nil, err
	}
	database, err := db.Open(ctx, c.DatabaseURL, c.DatabaseMaxConnections)
	if err != nil {
		return nil, err
	}
	if err := db.Migrate(ctx, database, log); err != nil {
		database.Close()
		return nil, err
	}
	hub := changes.NewHub()
	return &Server{Store: store.New(database, blobs, hub), Hub: hub, config: c, log: log, close: database.Close}, nil
}

// Close closes the database.
func (s *Server) Close() error { return s.close() }

// Run runs the roles of the configuration until the context is done.
func Run(ctx context.Context, c config.Config, version string, log *slog.Logger) error {
	selected, err := selectRoles(c.Roles)
	if err != nil {
		return err
	}
	s, err := Open(ctx, c, log)
	if err != nil {
		return err
	}
	defer s.Close()

	listener, err := net.Listen("tcp", c.HTTPListen)
	if err != nil {
		return err
	}
	names := make([]string, len(selected))
	runs := make([]func(context.Context) error, len(selected))
	for i, r := range selected {
		names[i] = r.name
		if runs[i], err = r.start(s); err != nil {
			return fmt.Errorf("role %s: %w", r.name, err)
		}
	}
	group, ctx := errgroup.WithContext(ctx)
	group.Go(func() error { return serveHTTP(ctx, listener, s.handler()) })
	for i, run := range runs {
		group.Go(func() error {
			if err := run(ctx); err != nil {
				return fmt.Errorf("role %s: %w", names[i], err)
			}
			return nil
		})
	}
	log.Info("started", "version", version, "roles", strings.Join(names, ","), "http", listener.Addr().String())
	err = group.Wait()
	log.Info("stopped")
	return err
}

func selectRoles(names []string) ([]role, error) {
	if len(names) == 0 {
		return roles, nil
	}
	var selected []role
	for _, name := range names {
		i := slices.IndexFunc(roles, func(r role) bool { return r.name == name })
		if i < 0 {
			known := make([]string, len(roles))
			for j, r := range roles {
				known[j] = r.name
			}
			return nil, fmt.Errorf("unknown role %q; the roles are %s", name, strings.Join(known, ", "))
		}
		selected = append(selected, roles[i])
	}
	return selected, nil
}

func serveHTTP(ctx context.Context, listener net.Listener, handler http.Handler) error {
	srv := &http.Server{Handler: handler, ReadHeaderTimeout: 10 * time.Second, IdleTimeout: 2 * time.Minute}
	stopped := make(chan error, 1)
	go func() {
		<-ctx.Done()
		deadline, cancel := context.WithTimeout(context.WithoutCancel(ctx), 20*time.Second)
		defer cancel()
		stopped <- srv.Shutdown(deadline)
	}()
	if err := srv.Serve(listener); !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return <-stopped
}

func (s *Server) handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) {
		ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
		defer cancel()
		if err := s.Store.Check(ctx); err != nil {
			s.log.Error("not healthy", "error", err)
			http.Error(w, "the database or the disk is not available", http.StatusServiceUnavailable)
			return
		}
		fmt.Fprintln(w, "ok")
	})
	return mux
}
