// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

package maildirsync

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"syscall"

	"golang.org/x/sys/unix"

	"github.com/gsid-nl/misiv-server/internal/store"
)

// searchIndexes are the directories where Dovecot keeps what it found in the words of the mail.
// Misiv server has its own, so they do not go along to the backup.
var searchIndexes = map[string]bool{"fts-flatcurve": true}

// rename gives a maildir its new name when that is on the same file system; a test copies.
var rename = os.Rename

// ErrBackupThere: the place of the backup has something already, so the maildir stays.
var ErrBackupThere = errors.New("the backup is there already")

// BackupAccount moves the maildir of an account to its place by template, once its mail is in
// segments: there the files of the maildir would only keep the bytes of the mail on the disk.
// An account without a maildir, or whose maildir is gone, has nothing to move.
func BackupAccount(ctx context.Context, s *store.Store, template string, account uint64, log *slog.Logger) error {
	path, err := s.MaildirPath(ctx, account)
	if errors.Is(err, store.ErrNotFound) {
		return nil
	}
	if err != nil {
		return err
	}
	local, domain, err := s.PrimaryAddress(ctx, account)
	if err != nil {
		return err
	}
	to := Path(template, local, domain)
	moved, err := Backup(ctx, path, to)
	if err != nil {
		return fmt.Errorf("the maildir %s to %s: %w", path, to, err)
	}
	if err := s.ForgetMaildir(ctx, account); err != nil {
		return err
	}
	if moved.Files > 0 || moved.Dirs > 0 {
		log.Info("the maildir of an account is moved to its backup", "account", account, "from", path, "to", to,
			"files", moved.Files, "bytes", moved.Bytes, "search_index_bytes", moved.Index)
	}
	return nil
}

// Moved is what Backup moved: files and directories, the bytes of the files, and the bytes of
// the search indexes that it removed.
type Moved struct {
	Files, Dirs  int
	Bytes, Index int64
}

// Backup moves the maildir in path to to, without the search indexes of Dovecot. On another
// file system it copies it to to.partial, syncs that, gives it its name and then removes path:
// when it stops halfway, path is still whole and the next time starts again. A path that is not
// there is nothing to move. When to is there already, path stays.
func Backup(ctx context.Context, path, to string) (Moved, error) {
	var moved Moved
	for _, p := range []string{path, to} {
		if !filepath.IsAbs(p) || filepath.Clean(p) != p || filepath.Dir(p) == p {
			return moved, fmt.Errorf("%q is not a path of a directory", p)
		}
	}
	info, err := os.Lstat(path)
	if errors.Is(err, fs.ErrNotExist) {
		return moved, nil
	}
	if err != nil {
		return moved, err
	}
	if !info.IsDir() {
		return moved, fmt.Errorf("%s is not a directory", path)
	}
	if _, err := os.Lstat(to); err == nil {
		return moved, ErrBackupThere
	} else if !errors.Is(err, fs.ErrNotExist) {
		return moved, err
	}
	if moved.Index, err = removeIndexes(path); err != nil {
		return moved, err
	}
	if err := os.MkdirAll(filepath.Dir(to), 0o750); err != nil {
		return moved, err
	}
	if err := count(path, &moved); err != nil {
		return moved, err
	}
	// What a copy that stopped halfway left.
	partial := to + ".partial"
	if err := os.RemoveAll(partial); err != nil {
		return moved, err
	}
	err = rename(path, to)
	if err == nil {
		return moved, nil
	}
	if !errors.Is(err, syscall.EXDEV) {
		return moved, err
	}
	var free unix.Statfs_t
	if err := unix.Statfs(filepath.Dir(to), &free); err != nil {
		return moved, err
	}
	// Some room for the directories, and for the others who write there.
	if room := int64(free.Bavail) * free.Bsize; room < moved.Bytes+moved.Bytes/50+64<<20 {
		return moved, fmt.Errorf("%d bytes are free where the backup goes, and it needs %d", room, moved.Bytes)
	}
	if err := copyTree(ctx, path, partial); err != nil {
		if ctx.Err() != nil {
			// The server stops: the next time removes it.
			return moved, err
		}
		return moved, errors.Join(err, os.RemoveAll(partial))
	}
	if err := syncFS(partial); err != nil {
		return moved, err
	}
	if err := os.Rename(partial, to); err != nil {
		return moved, err
	}
	return moved, os.RemoveAll(path)
}

// removeIndexes removes the search indexes in a maildir, and tells how many bytes they had.
func removeIndexes(root string) (int64, error) {
	var bytes int64
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil || !d.IsDir() || !searchIndexes[d.Name()] {
			return err
		}
		var index Moved
		if err := count(p, &index); err != nil {
			return err
		}
		bytes += index.Bytes
		if err := os.RemoveAll(p); err != nil {
			return err
		}
		return filepath.SkipDir
	})
	return bytes, err
}

// count adds the files, directories and bytes in root to moved. A file with more names counts
// once.
func count(root string, moved *Moved) error {
	seen := map[uint64]bool{}
	return filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			moved.Dirs++
			return nil
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		if stat, ok := info.Sys().(*syscall.Stat_t); ok && stat.Nlink > 1 {
			if seen[stat.Ino] {
				return nil
			}
			seen[stat.Ino] = true
		}
		moved.Files++
		moved.Bytes += info.Size()
		return nil
	})
}

// copyTree copies the directory from to to, which is not there yet: directories, files with
// their times, links to files (both names to one file, as Dovecot makes them) and symbolic links.
func copyTree(ctx context.Context, from, to string) error {
	linked := map[uint64]string{}
	return filepath.WalkDir(from, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		rel, err := filepath.Rel(from, p)
		if err != nil {
			return err
		}
		target := filepath.Join(to, rel)
		info, err := d.Info()
		if err != nil {
			return err
		}
		switch mode := info.Mode(); {
		case mode.IsDir():
			return os.Mkdir(target, mode.Perm()|0o700)
		case mode&fs.ModeSymlink != 0:
			link, err := os.Readlink(p)
			if err != nil {
				return err
			}
			return os.Symlink(link, target)
		case !mode.IsRegular():
			return fmt.Errorf("%s is no file, directory or symbolic link", p)
		}
		if stat, ok := info.Sys().(*syscall.Stat_t); ok && stat.Nlink > 1 {
			if first, ok := linked[stat.Ino]; ok {
				return os.Link(first, target)
			}
			linked[stat.Ino] = target
		}
		return copyFile(p, target, info)
	})
}

func copyFile(from, to string, info fs.FileInfo) error {
	in, err := os.Open(from)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.OpenFile(to, os.O_WRONLY|os.O_CREATE|os.O_EXCL, info.Mode().Perm())
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		return errors.Join(err, out.Close())
	}
	if err := out.Close(); err != nil {
		return err
	}
	return os.Chtimes(to, info.ModTime(), info.ModTime())
}

// syncFS writes what is in the memory for the file system of path to the disk: the files of a
// copy are many, and one sync for all of them is much faster than one each.
func syncFS(path string) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	return unix.Syncfs(int(f.Fd()))
}
