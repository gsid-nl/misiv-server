// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"context"
	"fmt"
	"io"
	"strings"

	"github.com/gsid-nl/misiv-server/internal/address"
	"github.com/gsid-nl/misiv-server/internal/store"
)

func changeForward(ctx context.Context, change func(ctx context.Context, a, to address.Address) error, from, to string) error {
	a, err := address.Parse(from)
	if err != nil {
		return err
	}
	destination, err := address.ParseRemote(to)
	if err != nil {
		return err
	}
	return change(ctx, a, destination)
}

func keepForwarded(ctx context.Context, s *store.Store, addr, keep string) error {
	a, err := address.Parse(addr)
	if err != nil {
		return err
	}
	if keep != "yes" && keep != "no" {
		return fmt.Errorf("%q: say yes or no", keep)
	}
	return s.KeepForwarded(ctx, a, keep == "yes")
}

// listForwards writes a line for each address.
func listForwards(ctx context.Context, s *store.Store, name string, out io.Writer) error {
	if name != "" {
		var err error
		if name, err = address.Domain(name); err != nil {
			return err
		}
	}
	list, err := s.Forwards(ctx, name)
	if err != nil {
		return err
	}
	for _, f := range list {
		to := make([]string, len(f.To))
		for i, a := range f.To {
			to[i] = a.String()
		}
		if f.Keep {
			to = append(to, "its own mailbox")
		}
		if _, err := fmt.Fprintf(out, "%s to %s\n", f.Address, strings.Join(to, ", ")); err != nil {
			return err
		}
	}
	return nil
}
