// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"context"
	"fmt"
	"io"

	"github.com/gsid-nl/misiv-server/internal/address"
	"github.com/gsid-nl/misiv-server/internal/admin"
	"github.com/gsid-nl/misiv-server/internal/store"
)

// addOpenPGPKey publishes the key that it reads.
func addOpenPGPKey(ctx context.Context, s *store.Store, addr string, in io.Reader, out io.Writer) error {
	a, err := address.Parse(addr)
	if err != nil {
		return err
	}
	data, err := io.ReadAll(io.LimitReader(in, 1<<20))
	if err != nil {
		return err
	}
	had, err := s.HasOpenPGPKeys(ctx, a.Domain)
	if err != nil {
		return err
	}
	if err := admin.SetOpenPGPKey(ctx, s, a, data); err != nil {
		return err
	}
	if !had {
		fmt.Fprintf(out, "This is the first key of %s, so it needs one more DNS record: see domain:dns.\n", a.Domain)
	}
	return nil
}

func removeOpenPGPKey(ctx context.Context, s *store.Store, addr string) error {
	a, err := address.Parse(addr)
	if err != nil {
		return err
	}
	return admin.RemoveOpenPGPKey(ctx, s, a)
}
