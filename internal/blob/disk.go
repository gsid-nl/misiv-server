// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

package blob

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"time"
)

// Disk is a Store in a directory of a local disk: ab/cd/abcd... for every blob, and tmp/
// for the ones being written.
type Disk struct {
	dir string
}

// NewDisk opens the store in dir and makes the directory when it is not there. Files that
// a server that stopped left half written in tmp/ are removed.
func NewDisk(dir string) (*Disk, error) {
	d := &Disk{dir: dir}
	if err := os.MkdirAll(d.tmp(), 0o700); err != nil {
		return nil, err
	}
	if err := syncDir(dir); err != nil {
		return nil, err
	}
	return d, removeOld(d.tmp(), 24*time.Hour)
}

func (d *Disk) tmp() string { return filepath.Join(d.dir, "tmp") }

func (d *Disk) path(id ID) string {
	name := id.String()
	return filepath.Join(d.dir, name[:2], name[2:4], name)
}

// Put writes to tmp/ first and renames, so a file under its own name is always complete.
func (d *Disk) Put(ctx context.Context, id ID, r io.Reader) error {
	path := d.path(id)
	if _, err := os.Stat(path); err == nil {
		// The server that wrote it may have stopped between the rename and the sync.
		return syncDir(filepath.Dir(path))
	} else if !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	f, err := os.CreateTemp(d.tmp(), "put-")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	defer f.Close()
	hash := sha256.New()
	if _, err := io.Copy(io.MultiWriter(f, hash), &contextReader{ctx, r}); err != nil {
		return err
	}
	if ID(hash.Sum(nil)) != id {
		return ErrCorrupt
	}
	if err := f.Sync(); err != nil {
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := d.makeDirs(path); err != nil {
		return err
	}
	if err := os.Rename(f.Name(), path); err != nil {
		return err
	}
	return syncDir(filepath.Dir(path))
}

// makeDirs makes ab/ and ab/cd/ for a path, and syncs the directories above them: without
// that a power failure can take a new directory away with the file in it.
func (d *Disk) makeDirs(path string) error {
	second := filepath.Dir(path)
	first := filepath.Dir(second)
	for _, dir := range []string{first, second} {
		if err := os.Mkdir(dir, 0o700); err != nil && !errors.Is(err, fs.ErrExist) {
			return err
		}
		if err := syncDir(filepath.Dir(dir)); err != nil {
			return err
		}
	}
	return nil
}

func (d *Disk) Open(_ context.Context, id ID) (File, error) {
	f, err := os.Open(d.path(id))
	if errors.Is(err, fs.ErrNotExist) {
		return nil, fmt.Errorf("%w: %s", ErrNotFound, id)
	}
	if err != nil {
		return nil, err
	}
	return f, nil
}

func (d *Disk) Delete(_ context.Context, id ID) error {
	err := os.Remove(d.path(id))
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	return err
}

// Check writes a file and removes it: a disk that is full or turned read-only fails here.
func (d *Disk) Check(context.Context) error {
	f, err := os.CreateTemp(d.tmp(), "check-")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	_, err = f.Write([]byte("ok\n"))
	return errors.Join(err, f.Close())
}

func syncDir(dir string) error {
	f, err := os.Open(dir)
	if err != nil {
		return err
	}
	return errors.Join(f.Sync(), f.Close())
}

// removeOld removes the files in dir that were not written to for a while.
func removeOld(dir string, age time.Duration) error {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	for _, entry := range entries {
		info, err := entry.Info()
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return err
		}
		if info.Mode().IsRegular() && time.Since(info.ModTime()) > age {
			if err := os.Remove(filepath.Join(dir, entry.Name())); err != nil && !errors.Is(err, fs.ErrNotExist) {
				return err
			}
		}
	}
	return nil
}

// contextReader stops a copy when the context is done.
type contextReader struct {
	ctx context.Context
	r   io.Reader
}

func (c *contextReader) Read(p []byte) (int, error) {
	if err := c.ctx.Err(); err != nil {
		return 0, err
	}
	return c.r.Read(p)
}
