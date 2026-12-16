// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

package jmap

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"

	"github.com/gsid-nl/misiv-server/internal/auth"
	"github.com/gsid-nl/misiv-server/internal/openpgp"
	"github.com/gsid-nl/misiv-server/internal/store"
)

// The capabilities of the server.
const (
	coreCapability = "urn:ietf:params:jmap:core"
	mailCapability = "urn:ietf:params:jmap:mail"
	// submissionCapability is only there on a server that sends.
	submissionCapability = "urn:ietf:params:jmap:submission"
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

// session describes the server to someone who logged in, and state changes when that does.
func (h *Handler) session(r *http.Request, user auth.User) (session object, state string) {
	// The URLs are on the name the client found this server by, so there is nothing to
	// configure, also behind a reverse proxy.
	scheme := "http"
	if r.TLS != nil || r.Header.Get("X-Forwarded-Proto") == "https" {
		scheme = "https"
	}
	base := scheme + "://" + r.Host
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
		},
		"accounts": object{account: object{
			"name": address, "isPersonal": true, "isReadOnly": false,
			"accountCapabilities": object{mailCapability: object{
				"maxMailboxesPerEmail": nil, "maxMailboxDepth": store.MaxMailboxDepth, "maxSizeMailboxName": 255,
				// In a message a file is a third larger, because of base64.
				"maxSizeAttachmentsPerEmail": h.MaxUploadBytes / 4 * 3, "emailQuerySortOptions": sortOptions, "mayCreateTopLevelMailbox": true,
			}},
		}},
		"primaryAccounts": object{mailCapability: account},
		"username":        address,
		"apiUrl":          base + "/jmap/api",
		"downloadUrl":     base + "/jmap/download/{accountId}/{blobId}/{name}?type={type}",
		"uploadUrl":       base + "/jmap/upload/{accountId}/",
		"eventSourceUrl":  base + "/jmap/events?types={types}&closeafter={closeafter}&ping={ping}",
	}
	if h.Outbox != nil {
		session["capabilities"].(object)[submissionCapability] = object{}
		session["accounts"].(object)[account].(object)["accountCapabilities"].(object)[submissionCapability] = object{
			"maxDelayedSend": maxDelayedSend, "submissionExtensions": submissionExtensions,
		}
		session["primaryAccounts"].(object)[submissionCapability] = account
	}
	text, _ := json.Marshal(session) // it only has strings and numbers
	sum := sha256.Sum256(text)
	state = hex.EncodeToString(sum[:8])
	session["state"] = state
	return session, state
}

func (h *Handler) serveSession(w http.ResponseWriter, r *http.Request, user auth.User) {
	session, _ := h.session(r, user)
	body, err := json.Marshal(session)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	w.Header().Set("Cache-Control", "no-cache, no-store, must-revalidate")
	writeJSON(w, r, body)
}
