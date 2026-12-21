// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

package jmap

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/netip"

	"github.com/gsid-nl/misiv-server/internal/auth"
	"github.com/gsid-nl/misiv-server/internal/clients"
	"github.com/gsid-nl/misiv-server/internal/openpgp"
	"github.com/gsid-nl/misiv-server/internal/stats"
	"github.com/gsid-nl/misiv-server/internal/store"
)

// The capabilities of the server.
const (
	coreCapability = "urn:ietf:params:jmap:core"
	mailCapability = "urn:ietf:params:jmap:mail"
	// submissionCapability is only there on a server that sends.
	submissionCapability = "urn:ietf:params:jmap:submission"
	vacationCapability   = "urn:ietf:params:jmap:vacationresponse"
	// openpgpCapability is of this server: people can publish the OpenPGP keys of their addresses.
	openpgpCapability = "https://misiv.dev/jmap/openpgp"
	// vapidCapability has the key that push messages are signed with (RFC 9749).
	vapidCapability = "urn:ietf:params:jmap:webpush-vapid"
)

// The limits a client gets to know.
const (
	maxConcurrentUpload   = 4
	maxSizeRequest        = 10_000_000
	maxConcurrentRequests = 8
	maxCallsInRequest     = 64
	maxObjectsInGet       = 500
	maxObjectsInSet       = 500
)

type object map[string]any

// has tells whether the server has a capability.
func (h *Handler) has(capability string) bool {
	switch capability {
	case coreCapability, mailCapability, vapidCapability, openpgpCapability, sieveCapability:
		return true
	case submissionCapability, vacationCapability:
		return h.Outbox != nil
	}
	return false
}

// baseURL is the start of the URLs of this server. They are on the name the client found it by,
// so there is nothing to configure, also behind a reverse proxy.
func baseURL(r *http.Request) string {
	if r.TLS != nil || r.Header.Get("X-Forwarded-Proto") == "https" {
		return "https://" + r.Host
	}
	return "http://" + r.Host
}

// sessionKey is all that makes the session of one client another one than that of another.
type sessionKey struct {
	base string
	user auth.User
}

// sessionState gives the state of session, which is in every answer, without making it again.
func (h *Handler) sessionState(r *http.Request, user auth.User) string {
	key := sessionKey{baseURL(r), user}
	h.mu.Lock()
	state, known := h.sessions[key]
	h.mu.Unlock()
	if known {
		return state
	}
	_, state = h.session(r, user)
	h.mu.Lock()
	defer h.mu.Unlock()
	if len(h.sessions) >= 10_000 {
		clear(h.sessions)
	}
	if len(key.base) < 300 {
		h.sessions[key] = state
	}
	return state
}

// session describes the server to someone who logged in, and state changes when that does.
func (h *Handler) session(r *http.Request, user auth.User) (session object, state string) {
	base := baseURL(r)
	account := formatID(accountPrefix, user.Account)
	address := user.Address.String()
	session = object{
		"capabilities": object{
			coreCapability: object{
				"maxSizeUpload": h.MaxUploadBytes, "maxConcurrentUpload": maxConcurrentUpload, "maxSizeRequest": maxSizeRequest,
				"maxConcurrentRequests": maxConcurrentRequests, "maxCallsInRequest": maxCallsInRequest,
				"maxObjectsInGet": maxObjectsInGet, "maxObjectsInSet": maxObjectsInSet,
				"collationAlgorithms": []string{collation},
			},
			mailCapability:    object{},
			vapidCapability:   object{"applicationServerKey": h.PushKey},
			openpgpCapability: object{"keyUrl": base + "/jmap/openpgp/{address}", "maxSizeKey": openpgp.MaxKey},
			sieveCapability:   object{"implementation": "Misiv server"},
		},
		"accounts": object{account: object{
			"name": address, "isPersonal": true, "isReadOnly": false,
			"accountCapabilities": object{mailCapability: object{
				"maxMailboxesPerEmail": nil, "maxMailboxDepth": store.MaxMailboxDepth, "maxSizeMailboxName": 255,
				// In a message a file is a third larger, because of base64.
				"maxSizeAttachmentsPerEmail": h.MaxUploadBytes / 4 * 3, "emailQuerySortOptions": sortOptions, "mayCreateTopLevelMailbox": true,
			}, sieveCapability: sieveAccountCapability()},
		}},
		"primaryAccounts": object{mailCapability: account, sieveCapability: account},
		"username":        address,
		"apiUrl":          base + "/jmap/api",
		"downloadUrl":     base + "/jmap/download/{accountId}/{blobId}/{name}?type={type}",
		"uploadUrl":       base + "/jmap/upload/{accountId}/",
		"eventSourceUrl":  base + "/jmap/events?types={types}&closeafter={closeafter}&ping={ping}",
	}
	if h.Outbox != nil {
		ofAccount := session["accounts"].(object)[account].(object)["accountCapabilities"].(object)
		ofAccount[submissionCapability] = object{"maxDelayedSend": maxDelayedSend, "submissionExtensions": submissionExtensions}
		ofAccount[vacationCapability] = object{}
		for _, capability := range []string{submissionCapability, vacationCapability} {
			session["capabilities"].(object)[capability] = object{}
			session["primaryAccounts"].(object)[capability] = account
		}
	}
	text, _ := json.Marshal(session) // it only has strings and numbers
	sum := sha256.Sum256(text)
	state = hex.EncodeToString(sum[:8])
	session["state"] = state
	return session, state
}

func (h *Handler) serveSession(w http.ResponseWriter, r *http.Request, user auth.User) {
	// A client asks for this when it starts, and after that it only gives its password.
	stats.Count(stats.Logins+".jmap", user.Address.Domain)
	program := r.UserAgent()
	if len(program) > 200 {
		program = program[:200]
	}
	h.Log.Info("logged in", "address", user.Address.String(), "ip", remoteIP(r).String(), "program", program)
	client := clients.Connection(clients.JMAP, remoteIP(r), true, r.TLS)
	if from, _ := netip.ParseAddrPort(r.RemoteAddr); r.TLS == nil && from.Addr().IsLoopback() && r.Header.Get("X-Forwarded-Proto") == "https" {
		// A reverse proxy on this machine did the encryption, and does not say which version.
		client.Security = clients.TLS
	}
	clients.FromUserAgent(&client, r.UserAgent())
	clients.Seen(user.Account, client)
	session, _ := h.session(r, user)
	body, err := json.Marshal(session)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	w.Header().Set("Cache-Control", "no-cache, no-store, must-revalidate")
	writeJSON(w, r, body)
}
