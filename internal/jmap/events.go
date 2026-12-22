// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

package jmap

import (
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/gsid-nl/misiv-server/internal/auth"
	"github.com/gsid-nl/misiv-server/internal/blob"
	"github.com/gsid-nl/misiv-server/internal/store"
)

// serveUpload keeps a file for a day, or longer when a message uses it.
func (h *Handler) serveUpload(w http.ResponseWriter, r *http.Request, user auth.User) {
	if r.PathValue("account") != formatID(accountPrefix, user.Account) {
		h.problem(w, http.StatusNotFound, problem{Type: "about:blank", Detail: "There is no such account."})
		return
	}
	leave, ok := h.enter(user.Account, "maxConcurrentUpload", maxConcurrentUpload)
	if !ok {
		h.limitReached(w, http.StatusTooManyRequests, "maxConcurrentUpload")
		return
	}
	defer leave()
	spool := h.Spooler.New(h.MaxUploadBytes)
	defer spool.Close()
	var err error = blob.ErrTooLarge
	if r.ContentLength <= h.MaxUploadBytes {
		_, err = io.Copy(spool, slowBody{w, r})
	}
	if errors.Is(err, blob.ErrTooLarge) {
		h.limitReached(w, http.StatusRequestEntityTooLarge, "maxSizeUpload")
		return
	}
	var ref blob.Ref
	if err == nil {
		ref, err = h.Store.Upload(r.Context(), user.Account, spool)
	}
	if err != nil {
		h.fail(w, r, err)
		return
	}
	contentType := "application/octet-stream"
	if _, _, err := mime.ParseMediaType(r.Header.Get("Content-Type")); err == nil {
		contentType = r.Header.Get("Content-Type")
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusCreated)
	w.Write(encode(object{
		"accountId": formatID(accountPrefix, user.Account), "blobId": blobRef{id: ref.ID}.String(), "type": contentType, "size": ref.Size,
	}))
}

const (
	// maxEventStreams is how many an account can have open: one for each program that runs.
	maxEventStreams = 50
	// lookEvery is how often a stream looks for changes that were not signalled, because
	// another process made them.
	lookEvery = 30 * time.Second
	// The pings a client can ask for, in seconds.
	minPing, maxPing = 15, 900
)

// typeNames are the names of the types that can change.
var typeNames = []struct {
	kind store.Kind
	name string
}{
	{store.KindMessage, "Email"}, {store.KindMailbox, "Mailbox"}, {store.KindThread, "Thread"}, {store.KindDelivery, "EmailDelivery"},
	{store.KindIdentity, "Identity"}, {store.KindSubmission, "EmailSubmission"}, {store.KindVacation, "VacationResponse"},
	{store.KindSieve, "SieveScript"},
}

// changedTypes gives the names of kinds, as far as somebody wants to hear about them.
func changedTypes(kinds []store.Kind, all bool, wanted []string) (names []string) {
	for _, t := range typeNames {
		if slices.Contains(kinds, t.kind) && (all || slices.Contains(wanted, t.name)) {
			names = append(names, t.name)
		}
	}
	return names
}

// stateChange is what a client gets when something changed (RFC 8620, section 7.1).
func stateChange(account uint64, types []string, state store.State) object {
	changed := object{}
	for _, name := range types {
		changed[name] = state.String()
	}
	return object{"@type": "StateChange", "changed": object{formatID(accountPrefix, account): changed}}
}

// serveEvents tells a client when something changed, as long as it stays (RFC 8620,
// section 7.3).
func (h *Handler) serveEvents(w http.ResponseWriter, r *http.Request, user auth.User) {
	query := r.URL.Query()
	types := strings.Split(query.Get("types"), ",")
	all := slices.Contains(types, "*")
	ping, err := strconv.Atoi(query.Get("ping"))
	if err != nil && query.Get("ping") != "" || ping < 0 {
		h.problem(w, http.StatusBadRequest, problem{Type: "about:blank", Detail: "ping must be a number of seconds."})
		return
	}
	leave, ok := h.enter(user.Account, "maxEventStreams", maxEventStreams)
	if !ok {
		h.limitReached(w, http.StatusTooManyRequests, "maxEventStreams")
		return
	}
	defer leave()
	signal, stop := h.Hub.Subscribe(user.Account)
	defer stop()
	state, err := h.Store.State(r.Context(), user.Account)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	// A client that comes back says what it had last.
	if last, err := store.ParseState(r.Header.Get("Last-Event-ID")); err == nil && last.ModSeq < state.ModSeq {
		state = last
	}

	header := w.Header()
	header.Set("Content-Type", "text/event-stream")
	header.Set("Cache-Control", "no-store")
	header.Set("X-Accel-Buffering", "no") // nginx must not keep it
	out := slowWriter{w}
	flush := http.NewResponseController(w).Flush
	if flush() != nil {
		return
	}
	look := time.NewTicker(lookEvery)
	defer look.Stop()
	var pings <-chan time.Time
	if ping > 0 {
		ping = min(max(ping, minPing), maxPing)
		ticker := time.NewTicker(time.Duration(ping) * time.Second)
		defer ticker.Stop()
		pings = ticker.C
	}
	for {
		now, kinds, err := h.Store.ChangedSince(r.Context(), user.Account, state)
		if err != nil {
			if r.Context().Err() == nil {
				h.Log.Error("events failed", "account", user.Account, "error", err)
			}
			return
		}
		state = now
		if changed := changedTypes(kinds, all, types); len(changed) > 0 {
			data := encode(stateChange(user.Account, changed, state))
			if _, err := fmt.Fprintf(out, "event: state\nid: %s\ndata: %s\n\n", state, data); err != nil || flush() != nil {
				return
			}
			if query.Get("closeafter") == "state" {
				return
			}
		}
		for waiting := true; waiting; {
			select {
			case <-signal:
				waiting = false
			case <-look.C:
				waiting = false
				// The password can be another one by now.
				username, password, _ := r.BasicAuth()
				if user, err := h.Auth.Login(r.Context(), "jmap", remoteIP(r), username, password); errors.Is(err, auth.ErrWrong) || err == nil && !user.MayRead() {
					return
				}
			case <-pings:
				if _, err := fmt.Fprintf(out, "event: ping\ndata: {\"interval\":%d}\n\n", ping); err != nil || flush() != nil {
					return
				}
			case <-h.stopping:
				return
			case <-r.Context().Done():
				return
			}
		}
	}
}
