// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

package jmap

import (
	"io"
	"mime"
	"net/http"
	"strings"
	"time"

	"github.com/gsid-nl/misiv-server/internal/auth"
)

// serveDownload sends a blob: a message, a part of one, or an upload.
func (h *Handler) serveDownload(w http.ResponseWriter, r *http.Request, user auth.User) {
	ref, ok := parseBlobID(r.PathValue("blob"))
	if !ok || r.PathValue("account") != formatID(accountPrefix, user.Account) {
		h.problem(w, http.StatusNotFound, problem{Type: "about:blank", Detail: "There is no such blob."})
		return
	}
	blob, err := h.openBlob(r.Context(), user.Account, ref)
	if isNotFound(err) {
		h.problem(w, http.StatusNotFound, problem{Type: "about:blank", Detail: "There is no such blob."})
		return
	}
	if err != nil {
		h.fail(w, r, err)
		return
	}
	defer blob.Close()

	header := w.Header()
	// What is in a mail is of a stranger. It is a file to save, and never a page or a script
	// of this site.
	contentType := "application/octet-stream"
	if t, params, err := mime.ParseMediaType(r.URL.Query().Get("type")); err == nil && strings.Contains(t, "/") {
		contentType = mime.FormatMediaType(t, params)
	}
	header.Set("Content-Type", contentType)
	disposition := mime.FormatMediaType("attachment", map[string]string{"filename": r.PathValue("name")})
	if disposition == "" {
		disposition = "attachment"
	}
	header.Set("Content-Disposition", disposition)
	header.Set("Content-Security-Policy", "sandbox; default-src 'none'")
	// A blob never changes.
	header.Set("Cache-Control", "private, immutable, max-age=31536000")
	header.Set("ETag", `"`+ref.String()+`"`)
	out := slowWriter{w}
	if seeker, ok := blob.Reader.(io.ReadSeeker); ok {
		http.ServeContent(out, r, "", time.Time{}, seeker)
		return
	}
	io.Copy(out, blob)
}
