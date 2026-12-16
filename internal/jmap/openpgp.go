// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

package jmap

import (
	"errors"
	"io"
	"net/http"
	"strings"

	"github.com/gsid-nl/misiv-server/internal/address"
	"github.com/gsid-nl/misiv-server/internal/auth"
	"github.com/gsid-nl/misiv-server/internal/openpgp"
	"github.com/gsid-nl/misiv-server/internal/store"
)

// maxKeyUpload is more than openpgp.MaxKey, because a key can come with other addresses, a
// photo and signatures, which do not go out.
const maxKeyUpload = 1 << 20

// serveKeyDirectory gives the OpenPGP keys of addresses to everybody who asks, as a Web Key
// Directory (draft-koch-openpgp-webkey-service). Programs ask openpgpkey.example.com for
// /.well-known/openpgpkey/example.com/hu/HASH, and when that name does not exist example.com for
// /.well-known/openpgpkey/hu/HASH, which can get here through a reverse proxy.
func (h *Handler) serveKeyDirectory(w http.ResponseWriter, r *http.Request) {
	domain, path := r.Host, r.PathValue("path")
	if i := strings.LastIndexByte(domain, ':'); i >= 0 {
		domain = domain[:i]
	}
	if path != "policy" && !strings.HasPrefix(path, "hu/") {
		domain, path, _ = strings.Cut(path, "/")
	}
	domain, err := address.Domain(domain)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	if path == "policy" {
		// It has to be there, and the policy is nothing special.
		if has, err := h.Store.HasOpenPGPKeys(r.Context(), domain); err != nil {
			h.fail(w, r, err)
		} else if !has {
			http.NotFound(w, r)
		} else {
			w.Header().Set("Content-Type", "text/plain")
		}
		return
	}
	// What follows the hash in the address, ?l=ada, is for servers that have no list of hashes.
	name, found := strings.CutPrefix(path, "hu/")
	hash, valid := openpgp.ParseHash(name)
	if !found || !valid {
		http.NotFound(w, r)
		return
	}
	key, err := h.Store.OpenPGPKeyByHash(r.Context(), domain, hash)
	h.writeKey(w, r, key, err)
}

func (h *Handler) writeKey(w http.ResponseWriter, r *http.Request, key []byte, err error) {
	switch {
	case errors.Is(err, store.ErrNotFound):
		http.NotFound(w, r)
	case err != nil:
		h.fail(w, r, err)
	default:
		w.Header().Set("Content-Type", "application/octet-stream")
		w.Write(key)
	}
}

// serveKey lets people publish the key of one of their own addresses, look at it and take it
// away.
func (h *Handler) serveKey(w http.ResponseWriter, r *http.Request, user auth.User) {
	a, err := address.Parse(r.PathValue("address"))
	if err == nil {
		var owner uint64
		if owner, err = h.Store.FindAccount(r.Context(), a); err == nil && owner != user.Account {
			err = store.ErrNotFound
		}
		if err != nil && !errors.Is(err, store.ErrNotFound) {
			h.fail(w, r, err)
			return
		}
	}
	if err != nil {
		h.problem(w, http.StatusNotFound, problem{Type: "about:blank", Detail: "This is not an address of yours."})
		return
	}
	switch r.Method {
	case http.MethodPut:
		data, readErr := io.ReadAll(http.MaxBytesReader(w, r.Body, maxKeyUpload))
		if readErr != nil {
			h.problem(w, http.StatusRequestEntityTooLarge, problem{Type: "about:blank", Detail: "The key is too large."})
			return
		}
		key, keyErr := openpgp.ReadKey(data, a)
		if keyErr != nil {
			h.problem(w, http.StatusBadRequest, problem{Type: "about:blank", Detail: keyErr.Error()})
			return
		}
		err = h.Store.SetOpenPGPKey(r.Context(), user.Account, a, key)
	case http.MethodDelete:
		err = h.Store.RemoveOpenPGPKey(r.Context(), user.Account, a)
	default:
		key, err := h.Store.OpenPGPKey(r.Context(), a)
		h.writeKey(w, r, key.Content, err)
		return
	}
	switch {
	case errors.Is(err, store.ErrNotFound):
		http.NotFound(w, r)
	case err != nil:
		h.fail(w, r, err)
	default:
		h.Log.Info("OpenPGP key changed", "account", user.Account, "address", a.String(), "method", r.Method)
		w.WriteHeader(http.StatusNoContent)
	}
}
