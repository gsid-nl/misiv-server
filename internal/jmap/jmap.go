// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

// Package jmap is the server for mail clients over HTTP: JMAP (RFC 8620) and JMAP for Mail
// (RFC 8621).
package jmap

import (
	"compress/gzip"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/gsid-nl/misiv-server/internal/auth"
	"github.com/gsid-nl/misiv-server/internal/blob"
	"github.com/gsid-nl/misiv-server/internal/changes"
	"github.com/gsid-nl/misiv-server/internal/outbox"
	"github.com/gsid-nl/misiv-server/internal/queuedir"
	"github.com/gsid-nl/misiv-server/internal/store"
)

// Options is what the handler works with.
type Options struct {
	Store   *store.Store
	Hub     *changes.Hub
	Auth    *auth.Authenticator
	Spooler *blob.Spooler
	// Outbox is nil on a server that does not send mail.
	Outbox *outbox.Outbox
	// Folder is the queue folder, where a message that is sent waits a moment before it is a
	// submission. It can be nil.
	Folder *queuedir.Dir
	// PushKey is the public key that push messages are signed with, as webpush.Key gives it.
	PushKey string
	// MaxUploadBytes is the size of the largest message or file a client can upload.
	MaxUploadBytes int64
	Log            *slog.Logger
}

// Handler answers the requests of clients.
type Handler struct {
	Options
	mux *http.ServeMux
	// stopping is closed when the server stops, for the requests that never end by
	// themselves.
	stopping chan struct{}
	stop     func()

	mu     sync.Mutex
	active map[activity]int
	// sessions are the states of sessions.
	sessions map[sessionKey]string
	// pushes is how many push subscriptions an account made since pushesSince.
	pushes      map[uint64]int
	pushesSince time.Time
}

// activity is something an account can do only so many times at once.
type activity struct {
	account uint64
	limit   string
}

// New makes a Handler.
func New(o Options) *Handler {
	h := &Handler{Options: o, mux: http.NewServeMux(), stopping: make(chan struct{}), active: map[activity]int{}, sessions: map[sessionKey]string{}, pushes: map[uint64]int{}}
	h.stop = sync.OnceFunc(func() { close(h.stopping) })
	h.mux.HandleFunc("GET /.well-known/jmap", h.user(h.serveSession))
	h.mux.HandleFunc("POST /jmap/api", h.user(h.serveAPI))
	h.mux.HandleFunc("GET /jmap/download/{account}/{blob}/{name...}", h.user(h.serveDownload))
	h.mux.HandleFunc("POST /jmap/upload/{account}/{$}", h.user(h.serveUpload))
	h.mux.HandleFunc("GET /jmap/events", h.user(h.serveEvents))
	for _, method := range []string{"GET", "PUT", "DELETE"} {
		h.mux.HandleFunc(method+" /jmap/openpgp/{address}", h.user(h.serveKey))
	}
	h.mux.HandleFunc("GET /.well-known/openpgpkey/{path...}", h.serveKeyDirectory)
	return h
}

// ServeHTTP answers one request.
func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	// A client can be a web page of another site. It has to know the password, because a
	// browser keeps nothing that logs in by itself, so every site is welcome.
	header := w.Header()
	header.Set("Access-Control-Allow-Origin", "*")
	header.Set("X-Content-Type-Options", "nosniff")
	if r.Method == http.MethodOptions {
		header.Set("Access-Control-Allow-Methods", "GET, POST, PUT, DELETE, OPTIONS")
		header.Set("Access-Control-Allow-Headers", "Authorization, Content-Type, Last-Event-ID")
		header.Set("Access-Control-Max-Age", "86400")
		w.WriteHeader(http.StatusNoContent)
		return
	}
	header.Set("Access-Control-Expose-Headers", "Content-Disposition, Retry-After")
	h.mux.ServeHTTP(w, r)
}

// Serve answers clients until the context is done. Without TLS it must only be reachable
// for a reverse proxy.
func Serve(ctx context.Context, listener net.Listener, tlsConfig *tls.Config, h *Handler) error {
	srv := &http.Server{
		Handler: h, ReadHeaderTimeout: 10 * time.Second, IdleTimeout: 2 * time.Minute,
		// Mostly scanners that do not speak TLS.
		ErrorLog: slog.NewLogLogger(h.Log.Handler(), slog.LevelDebug),
	}
	srv.RegisterOnShutdown(h.stop)
	stopped := make(chan error, 1)
	go func() {
		<-ctx.Done()
		deadline, cancel := context.WithTimeout(context.WithoutCancel(ctx), 20*time.Second)
		defer cancel()
		stopped <- srv.Shutdown(deadline)
	}()
	var err error
	if tlsConfig == nil {
		err = srv.Serve(listener)
	} else {
		srv.TLSConfig = tlsConfig.Clone()
		err = srv.ServeTLS(listener, "", "")
	}
	if !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return <-stopped
}

// user lets only people in who logged in, with HTTP Basic authentication.
func (h *Handler) user(next func(http.ResponseWriter, *http.Request, auth.User)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		username, password, ok := r.BasicAuth()
		if !ok {
			h.unauthorized(w)
			return
		}
		user, err := h.Auth.Login(r.Context(), "jmap", remoteIP(r), username, password)
		switch {
		case errors.Is(err, auth.ErrWrong):
			h.unauthorized(w)
		case errors.Is(err, auth.ErrTooMany):
			w.Header().Set("Retry-After", "600")
			h.problem(w, http.StatusTooManyRequests, problem{Type: "about:blank", Detail: "Too many failed logins, try again later."})
		case err != nil:
			h.fail(w, r, err)
		case !user.MayRead():
			h.problem(w, http.StatusForbidden, problem{Type: "about:blank", Detail: "This account cannot get at its mail now."})
		default:
			next(w, r, user)
		}
	}
}

func (h *Handler) unauthorized(w http.ResponseWriter) {
	w.Header().Set("WWW-Authenticate", `Basic realm="Misiv server", charset="UTF-8"`)
	h.problem(w, http.StatusUnauthorized, problem{Type: "about:blank", Detail: "The address or the password is wrong."})
}

// fail answers a request that went wrong here. The reason is for the log.
func (h *Handler) fail(w http.ResponseWriter, r *http.Request, err error) {
	if r.Context().Err() == nil {
		h.Log.Error("request failed", "path", r.URL.Path, "error", err)
	}
	h.problem(w, http.StatusInternalServerError, problem{Type: "about:blank", Detail: "Something went wrong on the server."})
}

// remoteIP gives the address of the client. Only a reverse proxy on this machine is believed
// when it says that it is another one.
func remoteIP(r *http.Request) netip.Addr {
	from, _ := netip.ParseAddrPort(r.RemoteAddr)
	if !from.Addr().IsLoopback() {
		return from.Addr()
	}
	// The last one is what the proxy saw; the client can write the ones before that.
	list := strings.Split(strings.Join(r.Header.Values("X-Forwarded-For"), ","), ",")
	if ip, err := netip.ParseAddr(strings.TrimSpace(list[len(list)-1])); err == nil {
		return ip
	}
	return from.Addr()
}

// problem is an error about a whole request (RFC 7807).
type problem struct {
	Type   string `json:"type"`
	Status int    `json:"status"`
	Detail string `json:"detail,omitempty"`
	// Limit is the name of the limit that was passed.
	Limit string `json:"limit,omitempty"`
}

const errorURN = "urn:ietf:params:jmap:error:"

func (h *Handler) problem(w http.ResponseWriter, status int, p problem) {
	p.Status = status
	w.Header().Set("Content-Type", "application/problem+json")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(p)
}

func (h *Handler) limitReached(w http.ResponseWriter, status int, limit string) {
	h.problem(w, status, problem{Type: errorURN + "limit", Limit: limit, Detail: "The request is over the limit " + limit + "."})
}

// enter counts something an account does. Call leave when it is done.
func (h *Handler) enter(account uint64, limit string, most int) (leave func(), ok bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	a := activity{account, limit}
	if h.active[a] >= most {
		return nil, false
	}
	h.active[a]++
	return func() {
		h.mu.Lock()
		defer h.mu.Unlock()
		if h.active[a]--; h.active[a] == 0 {
			delete(h.active, a)
		}
	}, true
}

// slowBody gives a client time to send a body as long as it keeps sending.
type slowBody struct {
	http.ResponseWriter
	r *http.Request
}

func (b slowBody) Read(p []byte) (int, error) {
	http.NewResponseController(b.ResponseWriter).SetReadDeadline(time.Now().Add(time.Minute))
	return b.r.Body.Read(p)
}

// slowWriter is the same for an answer.
type slowWriter struct{ http.ResponseWriter }

func (s slowWriter) Write(p []byte) (int, error) {
	http.NewResponseController(s.ResponseWriter).SetWriteDeadline(time.Now().Add(time.Minute))
	return s.ResponseWriter.Write(p)
}

func (s slowWriter) Unwrap() http.ResponseWriter { return s.ResponseWriter }

var gzips = sync.Pool{New: func() any {
	w, _ := gzip.NewWriterLevel(nil, gzip.BestSpeed)
	return w
}}

// writeJSON sends a JSON body, compressed when that is worth it: a list of messages gets
// about five times smaller, and many clients are on a telephone.
func writeJSON(w http.ResponseWriter, r *http.Request, body []byte) {
	out := slowWriter{w}
	header := w.Header()
	header.Set("Content-Type", "application/json")
	header.Add("Vary", "Accept-Encoding")
	if len(body) < 1400 || !strings.Contains(r.Header.Get("Accept-Encoding"), "gzip") {
		header.Set("Content-Length", fmt.Sprint(len(body)))
		out.Write(body)
		return
	}
	header.Set("Content-Encoding", "gzip")
	z := gzips.Get().(*gzip.Writer)
	defer gzips.Put(z)
	z.Reset(out)
	z.Write(body)
	z.Close()
}
