// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

// Package admin is the HTTP API for whoever manages the server, such as a control panel:
// domains, accounts, addresses, forwards, keys and the queue. docs/admin-api.md describes it.
package admin

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strconv"
	"strings"

	"github.com/gsid-nl/misiv-server/internal/address"
	"github.com/gsid-nl/misiv-server/internal/blob"
	"github.com/gsid-nl/misiv-server/internal/queuedir"
	"github.com/gsid-nl/misiv-server/internal/smtpin"
	"github.com/gsid-nl/misiv-server/internal/store"
)

const (
	// maxBody is the size of the largest request, and maxMessage of a message to scan or learn from.
	maxBody    = 1 << 20
	maxMessage = 25 << 20
	// maxPage is how many domains or accounts are in one answer.
	maxPage = 1000
)

// Options is what the API works with.
type Options struct {
	Store *store.Store
	// Hostname is the name of the server in the MX records.
	Hostname string
	Version  string
	// Sends tells whether the server can send mail, and so forward it to others.
	Sends bool
	// Queue is nil when it cannot.
	Queue Queue
	// Folder is the queue folder, nil when there is none.
	Folder *queuedir.Dir
	// Directory tells what comes from the directory (MISIV_DIRECTORY_URL), which is not changed
	// here; nil when there is none.
	Directory *store.DirectoryHas
	// Scan judges a message as smtp-in does, and Spooler holds one to learn from; nil when there
	// is none.
	Scan    func(context.Context, smtpin.ScanRequest) (smtpin.ScanResult, error)
	Spooler *blob.Spooler
	// Spam gives the settings for spam as the server goes by them now, or is nil.
	Spam func() SpamSettings
	Log  *slog.Logger
}

type handler struct{ Options }

// An answer is what a request gives: a status, and something to write as JSON, or nothing.
type answer struct {
	status int
	body   any
}

// New makes the handler of the API.
func New(o Options) http.Handler {
	h := &handler{o}
	mux := http.NewServeMux()
	for pattern, do := range map[string]func(r *http.Request) (answer, error){
		"GET /v1/server": h.server,

		"GET /v1/domains":             h.listDomains,
		"POST /v1/domains":            h.addDomain,
		"GET /v1/domains/{domain}":    h.showDomain,
		"PATCH /v1/domains/{domain}":  h.changeDomain,
		"DELETE /v1/domains/{domain}": h.removeDomain,

		"GET /v1/domains/{domain}/dns":                h.listRecords,
		"GET /v1/domains/{domain}/dkim":               h.listKeys,
		"POST /v1/domains/{domain}/dkim":              h.addKey,
		"PATCH /v1/domains/{domain}/dkim/{selector}":  h.changeKey,
		"DELETE /v1/domains/{domain}/dkim/{selector}": h.removeKey,
		"GET /v1/domains/{domain}/spam":               h.showDomainSpam,
		"PUT /v1/domains/{domain}/spam":               h.setDomainSpam,
		"DELETE /v1/domains/{domain}/spam":            h.removeDomainSpam,

		"GET /v1/accounts":                              h.listAccounts,
		"POST /v1/accounts":                             h.addAccount,
		"GET /v1/accounts/{address}":                    h.showAccount,
		"PATCH /v1/accounts/{address}":                  h.changeAccount,
		"DELETE /v1/accounts/{address}":                 h.removeAccount,
		"POST /v1/accounts/{address}/aliases":           h.addAlias,
		"DELETE /v1/accounts/{address}/aliases/{alias}": h.removeAlias,
		"GET /v1/accounts/{address}/spam":               h.showAccountSpam,
		"PUT /v1/accounts/{address}/spam":               h.setAccountSpam,
		"DELETE /v1/accounts/{address}/spam":            h.removeAccountSpam,
		"GET /v1/accounts/{address}/vacation":           h.showVacation,
		"PUT /v1/accounts/{address}/vacation":           h.setVacation,
		"DELETE /v1/accounts/{address}/vacation":        h.removeVacation,
		"GET /v1/accounts/{address}/sieve":              h.listSieve,
		"GET /v1/accounts/{address}/sieve/{name}":       h.showSieve,
		"PUT /v1/accounts/{address}/sieve/{name}":       h.setSieve,
		"DELETE /v1/accounts/{address}/sieve/{name}":    h.removeSieve,

		"GET /v1/forwards":              h.listForwards,
		"GET /v1/forwards/{address}":    h.showForwards,
		"PUT /v1/forwards/{address}":    h.setForwards,
		"DELETE /v1/forwards/{address}": h.removeForwards,

		"GET /v1/queue":             h.listWaiting,
		"DELETE /v1/queue":          h.removeManyWaiting,
		"POST /v1/queue/retry":      h.retryManyWaiting,
		"GET /v1/queue/totals":      h.countWaiting,
		"GET /v1/queue/{id}":        h.showWaiting,
		"DELETE /v1/queue/{id}":     h.removeWaiting,
		"POST /v1/queue/{id}/retry": h.retryWaiting,

		"GET /v1/queue/failed":               h.listFailed,
		"GET /v1/queue/failed/{name}":        h.showFailed,
		"POST /v1/queue/failed/{name}/retry": h.retryFailed,
		"DELETE /v1/queue/failed/{name}":     h.removeFailed,

		"GET /v1/stats":                      h.statDays,
		"GET /v1/stats/minutes":              h.statMinutes,
		"GET /v1/stats/domains":              h.statDomains,
		"GET /v1/clients":                    h.clients,
		"GET /v1/blocked":                    h.blocked,
		"GET /v1/spam/history":               h.spamHistory,
		"GET /v1/spam/history/{id}":          h.showSpamHistory,
		"GET /v1/spam/throughput":            h.spamThroughput,
		"GET /v1/spam/status":                h.spamStatus,
		"POST /v1/spam/scan":                 h.spamScan,
		"POST /v1/spam/learn":                h.spamLearn,
		"GET /v1/spam/settings":              h.spamSettings,
		"GET /v1/accounts/{address}/clients": h.accountClients,

		"GET /v1/openpgp/{address}":    h.showOpenPGPKey,
		"PUT /v1/openpgp/{address}":    h.setOpenPGPKey,
		"DELETE /v1/openpgp/{address}": h.removeOpenPGPKey,
	} {
		mux.HandleFunc(pattern, func(w http.ResponseWriter, r *http.Request) { h.serve(w, r, do) })
	}
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		h.serve(w, r, func(r *http.Request) (answer, error) {
			return answer{}, &problem{http.StatusNotFound, "not_found", "there is nothing at " + r.Method + " " + r.URL.Path}
		})
	})
	return mux
}

// problem is an error for whoever did the request.
type problem struct {
	status int
	// code is for programs, text for people.
	code, text string
}

func (p *problem) Error() string { return p.text }

// fromDirectory is the problem of a change of what comes from the directory.
func fromDirectory(what string) error {
	return &problem{http.StatusConflict, "directory", what + " comes from the directory (MISIV_DIRECTORY_URL): change it there"}
}

func invalid(format string, args ...any) error {
	return &problem{http.StatusBadRequest, "invalid", fmt.Sprintf(format, args...)}
}

// problemOf gives the problem for an error, or nil when it is one of the server.
func problemOf(err error) *problem {
	var p *problem
	if errors.As(err, &p) {
		return p
	}
	for _, known := range []struct {
		err    error
		status int
		code   string
	}{
		{store.ErrNotFound, http.StatusNotFound, "not_found"},
		{store.ErrExists, http.StatusConflict, "exists"},
		{store.ErrInUse, http.StatusConflict, "in_use"},
		{store.ErrAliasDomain, http.StatusConflict, "alias_domain"},
		{store.ErrLoop, http.StatusBadRequest, "invalid"},
		{store.ErrInvalid, http.StatusBadRequest, "invalid"},
	} {
		if errors.Is(err, known.err) {
			return &problem{known.status, known.code, err.Error()}
		}
	}
	return nil
}

// serve lets only requests in that have a key, does what they ask and writes the answer.
func (h *handler) serve(w http.ResponseWriter, r *http.Request, do func(r *http.Request) (answer, error)) {
	log := h.Log.With("method", r.Method, "path", r.URL.Path, "ip", r.RemoteAddr)
	limit := int64(maxBody)
	if strings.HasPrefix(r.URL.Path, "/v1/spam/scan") || strings.HasPrefix(r.URL.Path, "/v1/spam/learn") {
		limit = maxMessage
	}
	r.Body = http.MaxBytesReader(w, r.Body, limit)
	var a answer
	key, err := h.key(r)
	if err == nil {
		log = log.With("key", key)
		a, err = do(r)
	}
	if err != nil {
		p := problemOf(err)
		if p == nil {
			if r.Context().Err() == nil {
				log.Error("request failed", "error", err)
			}
			p = &problem{http.StatusInternalServerError, "failed", "something went wrong on the server, its log says what"}
		}
		if p.status == http.StatusUnauthorized {
			w.Header().Set("WWW-Authenticate", "Bearer")
			log.Warn("request without a key that is right")
		}
		a = answer{p.status, map[string]string{"error": p.code, "message": p.text}}
	} else if r.Method != http.MethodGet {
		log.Info("changed by the administration API", "status", a.status)
	}
	w.Header().Set("Cache-Control", "no-store")
	if a.body == nil {
		w.WriteHeader(a.status)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(a.status)
	// An address can have a & in it, which is fine here.
	encoder := json.NewEncoder(w)
	encoder.SetEscapeHTML(false)
	encoder.Encode(a.body)
}

// key gives the name of the key of a request.
func (h *handler) key(r *http.Request) (string, error) {
	scheme, key, _ := strings.Cut(r.Header.Get("Authorization"), " ")
	if strings.EqualFold(scheme, "Bearer") && key != "" {
		name, err := h.Store.CheckAPIKey(r.Context(), strings.TrimSpace(key))
		if !errors.Is(err, store.ErrNotFound) {
			return name, err
		}
	}
	return "", &problem{http.StatusUnauthorized, "unauthorized", "the Authorization header needs a key of this server: Bearer misiv_..."}
}

// read reads the JSON of a request. A field that does not exist is an error, because it would
// be a wish that nobody hears.
func read(r *http.Request, into any) error {
	decoder := json.NewDecoder(r.Body)
	decoder.DisallowUnknownFields()
	err := decoder.Decode(into)
	if err == nil {
		if _, err := decoder.Token(); err != io.EOF {
			return invalid("the body has more than one JSON value")
		}
		return nil
	}
	var large *http.MaxBytesError
	if errors.As(err, &large) {
		return &problem{http.StatusRequestEntityTooLarge, "too_large", "the body is too large"}
	}
	return invalid("the body is not the JSON it should be: %s", strings.TrimPrefix(err.Error(), "json: "))
}

// maybe is a field that can be left out, or be null.
type maybe[T any] struct {
	set   bool
	value *T
}

func (m *maybe[T]) UnmarshalJSON(text []byte) error {
	m.set = true
	return json.Unmarshal(text, &m.value)
}

func domainOf(r *http.Request) (string, error) { return parseDomain(r.PathValue("domain")) }

func parseDomain(s string) (string, error) {
	name, err := address.Domain(s)
	if err != nil {
		return "", invalid("%v", err)
	}
	return name, nil
}

func parseAddress(s string) (address.Address, error) {
	a, err := address.Parse(s)
	if err != nil {
		return a, invalid("%v", err)
	}
	return a, nil
}

// limitOf gives how many things the request wants, at most most.
func limitOf(r *http.Request, most int) (int, error) {
	text := r.URL.Query().Get("limit")
	if text == "" {
		return most, nil
	}
	n, err := strconv.Atoi(text)
	if err != nil || n < 1 || n > most {
		return 0, invalid("limit is a number from 1 to %d", most)
	}
	return n, nil
}

// afterOf gives after which thing the list has to go on, for a list in the order of numbers.
func afterOf(r *http.Request) (uint64, error) {
	text := r.URL.Query().Get("after")
	if text == "" {
		return 0, nil
	}
	after, err := strconv.ParseUint(text, 10, 64)
	if err != nil {
		return 0, invalid("after is what next was in the answer before")
	}
	return after, nil
}

func (h *handler) server(*http.Request) (answer, error) {
	return answer{http.StatusOK, map[string]any{"hostname": h.Hostname, "version": h.Version, "sends": h.Sends}}, nil
}
