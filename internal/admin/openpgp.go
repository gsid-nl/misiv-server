// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

package admin

import (
	"context"
	"encoding/hex"
	"net/http"
	"time"

	"github.com/gsid-nl/misiv-server/internal/address"
	"github.com/gsid-nl/misiv-server/internal/openpgp"
	"github.com/gsid-nl/misiv-server/internal/store"
)

type openpgpKey struct {
	Address     string    `json:"address"`
	Fingerprint string    `json:"fingerprint"`
	PublicKey   string    `json:"publicKey"`
	ChangedAt   time.Time `json:"changedAt"`
}

// SetOpenPGPKey publishes the key of an address of an account. It takes it as text or in binary.
func SetOpenPGPKey(ctx context.Context, s *store.Store, a address.Address, data []byte) error {
	account, err := s.FindAccount(ctx, a)
	if err != nil {
		return err
	}
	key, err := openpgp.ReadKey(data, a)
	if err != nil {
		return invalid("%v", err)
	}
	return s.SetOpenPGPKey(ctx, account, a, key)
}

// RemoveOpenPGPKey stops publishing it.
func RemoveOpenPGPKey(ctx context.Context, s *store.Store, a address.Address) error {
	account, err := s.FindAccount(ctx, a)
	if err != nil {
		return err
	}
	return s.RemoveOpenPGPKey(ctx, account, a)
}

func (h *handler) showOpenPGPKey(r *http.Request) (answer, error) {
	a, err := parseAddress(r.PathValue("address"))
	if err != nil {
		return answer{}, err
	}
	key, err := h.Store.OpenPGPKey(r.Context(), a)
	return answer{http.StatusOK, openpgpKey{a.String(), hex.EncodeToString(key.Fingerprint), openpgp.Text(key.Content), key.ChangedAt}}, err
}

func (h *handler) setOpenPGPKey(r *http.Request) (answer, error) {
	a, err := parseAddress(r.PathValue("address"))
	if err != nil {
		return answer{}, err
	}
	var in struct{ PublicKey string }
	if err := read(r, &in); err != nil {
		return answer{}, err
	}
	if err := SetOpenPGPKey(r.Context(), h.Store, a, []byte(in.PublicKey)); err != nil {
		return answer{}, err
	}
	return h.showOpenPGPKey(r)
}

func (h *handler) removeOpenPGPKey(r *http.Request) (answer, error) {
	a, err := parseAddress(r.PathValue("address"))
	if err != nil {
		return answer{}, err
	}
	return answer{status: http.StatusNoContent}, RemoveOpenPGPKey(r.Context(), h.Store, a)
}
