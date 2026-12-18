// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

package blob

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"time"

	"golang.org/x/sys/unix"

	"github.com/gsid-nl/misiv-server/internal/diskorder"
)

// Disk is a Store in a directory of a local disk: ab/abcd... for every blob, and tmp/ for
// the ones being written.
type Disk struct {
	dir string
	// syncNames: a file that is synced can still lose a name it was given, unless its
	// directory is synced as well.
	syncNames bool
	// ordered: the journal writes the changes of names in the order they were made, so one that
	// is on the disk has all before it there as well.
	ordered bool
	// deferred: PutDeferred wrote files that are not synced yet.
	deferred atomic.Bool
}

// NewDisk opens the store in dir and makes its directories when they are not there. Files
// that a server that stopped left half written in tmp/ are removed.
func NewDisk(dir string) (*Disk, error) {
	d := &Disk{dir: dir, syncNames: true}
	if err := os.MkdirAll(d.tmp(), 0o700); err != nil {
		return nil, err
	}
	var fileSystem unix.Statfs_t
	if err := unix.Statfs(dir, &fileSystem); err != nil {
		return nil, err
	}
	switch uint32(fileSystem.Type) {
	case unix.EXT4_SUPER_MAGIC, unix.XFS_SUPER_MAGIC:
		// A link changes the file and the directory in one transaction of their journal, and
		// the sync of the file writes that transaction. Postfix counts on this everywhere.
		d.syncNames, d.ordered = false, true
	case unix.BTRFS_SUPER_MAGIC:
		// The same, but the sync of one file writes only what is about that file.
		d.syncNames = false
	}
	// All at once and synced here, so Put never has to make and sync one.
	for i := range 256 {
		if err := os.Mkdir(filepath.Join(dir, fmt.Sprintf("%02x", i)), 0o700); err != nil && !errors.Is(err, fs.ErrExist) {
			return nil, err
		}
	}
	for _, name := range []string{dir, filepath.Dir(dir)} {
		if err := syncDir(name); err != nil {
			return nil, err
		}
	}
	return d, removeOld(d.tmp(), 24*time.Hour)
}

func (d *Disk) tmp() string { return filepath.Join(d.dir, "tmp") }

// Dir is the directory of the store.
func (d *Disk) Dir() string { return d.dir }

// RemoveIfEmpty removes the directory of the store when no blob is left in it: one that does not
// stay in use after its blobs moved elsewhere. Files in tmp/ are of Puts that never finished.
func (d *Disk) RemoveIfEmpty() error {
	entries, err := os.ReadDir(d.dir)
	if err != nil {
		return err
	}
	if tmp, err := os.ReadDir(d.tmp()); err == nil {
		for _, entry := range tmp {
			os.Remove(filepath.Join(d.tmp(), entry.Name()))
		}
	}
	for _, entry := range entries {
		if !entry.IsDir() {
			return fmt.Errorf("%s: %w", filepath.Join(d.dir, entry.Name()), fs.ErrExist)
		}
		// Fails for a directory with a blob in it.
		if err := unix.Rmdir(filepath.Join(d.dir, entry.Name())); err != nil {
			return fmt.Errorf("%s: %w", filepath.Join(d.dir, entry.Name()), err)
		}
	}
	return unix.Rmdir(d.dir)
}

func (d *Disk) path(id ID) string {
	name := id.String()
	return filepath.Join(d.dir, name[:2], name)
}

// Put gives the file its own name before the sync, not after it: the file and its name then
// get to the disk in one write. So after a power failure a file can be there without all of
// its bytes, and Put never trusts one it finds.
func (d *Disk) Put(ctx context.Context, content *Spool) error {
	sync, err := d.Place(ctx, content)
	if err != nil {
		return err
	}
	return sync()
}

// Place is Put up to the sync, which it gives: see Placer. A blob that was there already, whole
// or not, is safe when Place returns.
func (d *Disk) Place(ctx context.Context, content *Spool) (sync func() error, err error) {
	return d.place(ctx, content, true)
}

// PutDeferred is Put without the sync, see Deferrer.
func (d *Disk) PutDeferred(ctx context.Context, content *Spool) error {
	_, err := d.place(ctx, content, false)
	return err
}

// SyncDeferred syncs the file system once for all that PutDeferred wrote before.
func (d *Disk) SyncDeferred() error {
	if !d.deferred.Swap(false) {
		return nil
	}
	if err := d.syncAll(); err != nil {
		d.deferred.Store(true)
		return err
	}
	return nil
}

// place is Place, and with sync false it leaves the sync to SyncDeferred.
func (d *Disk) place(ctx context.Context, content *Spool, sync bool) (func() error, error) {
	ref, err := content.Ref()
	if err != nil {
		return nil, err
	}
	safe := func() error { return nil }
	path := d.path(ref.ID)
	if ok, err := d.keep(ctx, path, ref.ID); ok || err != nil {
		return safe, err
	}
	f, name, err := d.temporary(ctx, content)
	if err != nil {
		return nil, err
	}
	done := func() {
		f.Close()
		os.Remove(name)
	}
	err = os.Link(name, path)
	if errors.Is(err, fs.ErrExist) {
		// Somebody else was first, or it is a broken one. This one replaces it when it is
		// complete and synced, as somebody may count on the one that is there now.
		defer done()
		if err := f.Sync(); err != nil {
			return nil, err
		}
		if err := os.Rename(name, path); err != nil {
			return nil, err
		}
		return safe, syncDir(filepath.Dir(path))
	}
	if err != nil {
		done()
		return nil, err
	}
	if !sync {
		d.deferred.Store(true)
		done()
		return safe, nil
	}
	return func() error {
		defer done()
		if err := f.Sync(); err != nil {
			// Linux reports this once, and then believes that the bytes are on the disk.
			if ours, _ := f.Stat(); ours != nil {
				if there, err := os.Stat(path); err == nil && os.SameFile(ours, there) {
					os.Remove(path)
				}
			}
			return err
		}
		if !d.syncNames {
			return nil
		}
		return syncDir(filepath.Dir(path))
	}, nil
}

// Verify is keep: see Placer.
func (d *Disk) Verify(ctx context.Context, id ID) (bool, error) {
	return d.keep(ctx, d.path(id), id)
}

// temporary gives the content a name in tmp/: the file of the spool itself when it has one
// on the same file system, and otherwise a copy.
func (d *Disk) temporary(ctx context.Context, content *Spool) (*os.File, string, error) {
	if f, err := content.File(); err != nil {
		return nil, "", err
	} else if f != nil {
		name := filepath.Join(d.tmp(), "put-"+rand.Text())
		if err := link(content.file, name); err == nil {
			f, err := os.Open(name)
			if err != nil {
				os.Remove(name)
			}
			return f, name, err
		}
	}
	f, err := os.CreateTemp(d.tmp(), "put-")
	if err != nil {
		return nil, "", err
	}
	if _, err := io.Copy(f, &contextReader{ctx, content.Reader()}); err != nil {
		f.Close()
		os.Remove(f.Name())
		return nil, "", err
	}
	return f, f.Name(), nil
}

// link gives an open file that has no name a name.
func link(f *os.File, name string) error {
	return unix.Linkat(unix.AT_FDCWD, fmt.Sprintf("/proc/self/fd/%d", f.Fd()), unix.AT_FDCWD, name, unix.AT_SYMLINK_FOLLOW)
}

// keep tells whether a blob is there already with the right bytes, and syncs it then.
func (d *Disk) keep(ctx context.Context, path string, id ID) (bool, error) {
	f, err := os.Open(path)
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	defer f.Close()
	hash := sha256.New()
	if _, err := io.Copy(hash, &contextReader{ctx, f}); err != nil {
		return false, err
	}
	if ID(hash.Sum(nil)) != id {
		return false, nil
	}
	if err := f.Sync(); err != nil {
		return false, err
	}
	return true, syncDir(filepath.Dir(path))
}

// List gives the blobs whose ID starts with first.
func (d *Disk) List(ctx context.Context, first byte) ([]Ref, error) {
	entries, err := os.ReadDir(filepath.Join(d.dir, fmt.Sprintf("%02x", first)))
	if err != nil {
		return nil, err
	}
	var list []Ref
	for _, entry := range entries {
		name, lf := strings.CutSuffix(entry.Name(), lfSuffix)
		id, err := ParseID(name)
		if err != nil {
			continue
		}
		info, err := entry.Info()
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, err
		}
		size := info.Size()
		if lf {
			if size, err = d.sizeLF(filepath.Join(d.dir, name[:2], entry.Name())); errors.Is(err, fs.ErrNotExist) {
				continue
			} else if err != nil {
				return nil, err
			}
		}
		list = append(list, Ref{ID: id, Size: size})
	}
	return list, ctx.Err()
}

func (d *Disk) sizeLF(name string) (int64, error) {
	f, err := os.Open(name)
	if err != nil {
		return 0, err
	}
	defer f.Close()
	return SizeLF(f)
}

// PutAll does what Put does, but waits for the disk twice for all blobs together, where Put
// waits twice for each: it syncs the whole file system.
func (d *Disk) PutAll(ctx context.Context, blobs []Blob) (err error) {
	written := map[string]string{} // from the name in tmp/ to the own name
	defer func() {
		if err != nil {
			for name := range written {
				os.Remove(name)
			}
		}
	}()
	for _, b := range blobs {
		if err := ctx.Err(); err != nil {
			return err
		}
		if sha256.Sum256(b.Data) != b.ID {
			return ErrCorrupt
		}
		f, err := os.CreateTemp(d.tmp(), "put-")
		if err != nil {
			return err
		}
		written[f.Name()] = d.path(b.ID)
		_, err = f.Write(b.Data)
		if err := errors.Join(err, f.Close()); err != nil {
			return err
		}
	}
	if err := d.syncAll(); err != nil {
		return err
	}
	for name, path := range written {
		if err := os.Rename(name, path); err != nil {
			return err
		}
	}
	return d.syncAll()
}

// syncAll syncs the file system the store is on. Since Linux 5.8 it reports a write that
// failed.
func (d *Disk) syncAll() error {
	f, err := os.Open(d.dir)
	if err != nil {
		return err
	}
	return errors.Join(unix.Syncfs(int(f.Fd())), f.Close())
}

func (d *Disk) Open(_ context.Context, id ID) (File, error) {
	f, err := os.Open(d.path(id))
	if errors.Is(err, fs.ErrNotExist) {
		if f, err := os.Open(d.path(id) + lfSuffix); err == nil {
			return OpenLF(f)
		}
		return nil, fmt.Errorf("%w: %s", ErrNotFound, id)
	}
	if err != nil {
		return nil, err
	}
	return f, nil
}

// ReadInOrder reads the first blobs of ids that fit in limit bytes together, in the order of
// their places on the disk, see diskorder.Read, and gives their bytes in the order of ids. A blob
// without bytes there is not there, has lines that end in LF alone, or is too large: open it.
func (d *Disk) ReadInOrder(ids []ID, limit int64) [][]byte {
	names := make([]string, len(ids))
	for i, id := range ids {
		names[i] = d.path(id)
	}
	files := diskorder.Read(names, limit)
	out := make([][]byte, len(files))
	for i, f := range files {
		out[i] = f.Data
	}
	return out
}

func (d *Disk) Delete(_ context.Context, id ID) error {
	var failed []error
	for _, name := range []string{d.path(id), d.path(id) + lfSuffix} {
		if err := os.Remove(name); err != nil && !errors.Is(err, fs.ErrNotExist) {
			failed = append(failed, err)
		}
	}
	return errors.Join(failed...)
}

// lfSuffix ends the name of a blob whose file has lines that end in LF alone, as Dovecot keeps
// them, see AdoptLF.
const lfSuffix = ".lf"

// Path gives the file of a blob, for a maildir that has it too, and whether its lines can end in
// LF alone.
func (d *Disk) Path(id ID) (name string, lf bool, err error) {
	name = d.path(id)
	if _, err = os.Lstat(name); errors.Is(err, fs.ErrNotExist) {
		if _, err := os.Lstat(name + lfSuffix); err == nil {
			return name + lfSuffix, true, nil
		}
		return "", false, fmt.Errorf("%w: %s", ErrNotFound, id)
	}
	return name, false, err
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

// Adopt gives a file that is safe on the disk already the name of a blob, without writing its
// bytes again: the queue folder has it so. The name is safe once SyncAdopted returns. A blob that
// is there already stays.
func (d *Disk) Adopt(path string, id ID) error {
	err := os.Link(path, d.path(id))
	if errors.Is(err, fs.ErrExist) {
		return nil
	}
	return err
}

// AdoptLF is Adopt for a file of a maildir of Dovecot, whose lines can end in LF alone: id is that
// of its bytes with CRLF, as Open gives them. The file stays as it is, so the maildir and the
// blob store share it.
func (d *Disk) AdoptLF(path string, id ID) error {
	err := os.Link(path, d.path(id)+lfSuffix)
	if errors.Is(err, fs.ErrExist) {
		return nil
	}
	return err
}

// SyncAdopted makes the names that Adopt gave before safe, before the queue files they came
// from go. On ext4 and XFS that needs nothing: their journal writes changes in the order they
// were made, so the removal of a queue file is never on the disk without the name of its blob,
// which came first. A sync here would cost a wait for the disk that each new queue file waits
// for too (srv02: from 14 to 17 messages a second on one connection). On another file system
// it syncs the whole of it.
func (d *Disk) SyncAdopted() error {
	if d.ordered {
		return nil
	}
	return d.syncAll()
}
