// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"context"
	"fmt"
	"io"
	"path/filepath"

	"github.com/gsid-nl/misiv-server/internal/address"
	"github.com/gsid-nl/misiv-server/internal/backup"
	"github.com/gsid-nl/misiv-server/internal/blob"
	"github.com/gsid-nl/misiv-server/internal/server"
)

func backupOptions(s *server.Server) backup.Options {
	o := backup.Options{Store: s.Store, WrittenBy: "misiv-server " + version}
	// Not a nil *segstore.Store in the interface.
	if segments := s.Segments(); segments != nil {
		o.Records = segments
	}
	return o
}

// sayBackup says what a backup of an account wrote.
func sayBackup(out io.Writer, a address.Address, dir string, stats backup.Stats) {
	fmt.Fprintf(out, "%s: %d messages, %d new in the packs (%.1f MB), in %s\n", a, stats.Messages, stats.Blobs, float64(stats.Bytes)/1e6, dir)
	if stats.Gone > 0 {
		fmt.Fprintf(out, "  %d messages were removed while this ran\n", stats.Gone)
	}
	for _, id := range stats.Broken {
		fmt.Fprintf(out, "  left out: blob %s does not have the bytes its name stands for\n", id)
	}
}

func backupAccount(ctx context.Context, s *server.Server, format, addr, dir string, out io.Writer) error {
	a, err := address.Parse(addr)
	if err != nil {
		return err
	}
	var stats backup.Stats
	switch format {
	case "":
		stats, err = backup.Write(ctx, backupOptions(s), a, dir)
	case "maildir":
		stats, err = backup.ExportMaildir(ctx, backupOptions(s), a, dir)
	case "mbox":
		stats, err = backup.ExportMbox(ctx, backupOptions(s), a, dir)
	default:
		return fmt.Errorf("--format %s: maildir or mbox", format)
	}
	if err != nil {
		return err
	}
	if format != "" {
		fmt.Fprintf(out, "%s: %d messages (%.1f MB) as %s in %s\n", a, stats.Messages, float64(stats.Bytes)/1e6, format, dir)
		return nil
	}
	sayBackup(out, a, dir, stats)
	return nil
}

func backupDomain(ctx context.Context, s *server.Server, name, dir string, out io.Writer) error {
	domain, err := address.Domain(name)
	if err != nil {
		return err
	}
	return backup.WriteDomain(ctx, backupOptions(s), domain, dir, func(a address.Address, stats backup.Stats) {
		sayBackup(out, a, filepath.Join(dir, a.String()), stats)
	})
}

func restoreAccount(ctx context.Context, s *server.Server, spooler *blob.Spooler, dir, addr string, out io.Writer) error {
	var as address.Address
	if addr != "" {
		var err error
		if as, err = address.Parse(addr); err != nil {
			return err
		}
	}
	done, err := backup.Restore(ctx, backup.RestoreOptions{Store: s.Store, Spooler: spooler, Out: out}, dir, as)
	if err != nil {
		if done.Account != 0 {
			return fmt.Errorf("%w; the account %s is there, but not all of it: remove it with account:remove before trying again", err, done.Address)
		}
		return err
	}
	fmt.Fprintf(out, "%s is back: %d messages in %d mailboxes\n", done.Address, done.Messages, done.Mailboxes)
	return nil
}

func importMbox(ctx context.Context, s *server.Server, spooler *blob.Spooler, addr, path string, out io.Writer) error {
	a, err := address.Parse(addr)
	if err != nil {
		return err
	}
	return backup.ImportMbox(ctx, backup.RestoreOptions{Store: s.Store, Spooler: spooler, Out: out}, a, path)
}
