// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

// Package queuedir is the queue folder. Every message that comes in or is sent is first a file
// there, with its envelope, before its sender hears that it is safe: one write and one wait for
// the disk. The role queue takes it into the database from there, and its file becomes the blob
// as it is.
//
// The envelope is an extended attribute of the file, so the file is synced once with both. One
// that is too large for that is a file of its own next to it, synced before the message gets its
// name.
package queuedir

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"

	"github.com/gsid-nl/misiv-server/internal/blob"
	"github.com/gsid-nl/misiv-server/internal/store"
)

// Kinds of messages in the queue folder.
const (
	In  = "in"  // came in over SMTP
	Out = "out" // to send
)

// Envelope is what a queue file says besides the message itself.
type Envelope struct {
	Kind string
	// Ref is the hash and size of the message; empty for one to send that is a blob already.
	Ref blob.Ref
	// For In, what Store.Deliver takes, with what the filters said.
	Route    *store.Route        `json:",omitempty"`
	Role     string              `json:",omitempty"`
	Received time.Time           `json:",omitzero"`
	Forwards []store.NewOutgoing `json:",omitempty"`
	Junk     map[uint64]float64  `json:",omitempty"`
	// For Out, what Store.AddOutgoing takes, without its content.
	Out *store.NewOutgoing `json:",omitempty"`
}

const (
	// attribute holds the envelope.
	attribute = "user.misiv.envelope"
	// inFile is the attribute of a message whose envelope is a file of its own.
	inFile = "file"
	// inAttribute is how large an envelope is at most in the attribute: ext4 has room for one
	// block of them.
	inAttribute = 3000
	// envelopeFile is the end of the name of such a file.
	envelopeFile = ".envelope"
)

// Errors of the queue folder.
var (
	ErrNoAttributes = errors.New("the queue folder needs a file system with extended attributes, such as ext4, XFS or Btrfs")
	// ErrDone: the file is done, and is being removed.
	ErrDone = errors.New("a queue file that is done")
)

// Dir is a queue folder.
type Dir struct {
	path string
	// syncNames: a name is only safe when its directory is synced as well, see blob.Disk.
	syncNames bool
}

// Open opens the queue folder in path, and makes it when it is not there.
func Open(path string) (*Dir, error) {
	if err := os.MkdirAll(path, 0o700); err != nil {
		return nil, err
	}
	d := &Dir{path: path, syncNames: true}
	var fileSystem unix.Statfs_t
	if err := unix.Statfs(path, &fileSystem); err != nil {
		return nil, err
	}
	switch uint32(fileSystem.Type) {
	case unix.EXT4_SUPER_MAGIC, unix.XFS_SUPER_MAGIC, unix.BTRFS_SUPER_MAGIC:
		d.syncNames = false
	}
	f, err := os.OpenFile(path, unix.O_TMPFILE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, fmt.Errorf("queue folder %s: %w", path, err)
	}
	defer f.Close()
	if err := unix.Fsetxattr(int(f.Fd()), attribute, []byte("{}"), 0); err != nil {
		return nil, fmt.Errorf("%w: %s: %v", ErrNoAttributes, path, err)
	}
	return d, nil
}

// Path gives the path of a queue file.
func (d *Dir) Path(name string) string { return filepath.Join(d.path, name) }

// OutName is the name of the queue file of a message to send with this ID.
func OutName(id uint64) string { return fmt.Sprintf("out-%d", id) }

// Put writes a message with its envelope, and returns when both are safe on the disk. content is
// nil for one to send that is a blob already. The file of a large spool gets a name in the
// folder; a smaller one is written once.
func (d *Dir) Put(e Envelope, content *blob.Spool) (err error) {
	name := fmt.Sprintf("in-%016x-%s", time.Now().UnixNano(), rand.Text()[:10])
	if e.Kind == Out {
		if e.Out == nil || e.Out.ID == 0 {
			return errors.New("a message to send without its ID")
		}
		name = OutName(e.Out.ID)
	}
	if content != nil {
		if e.Ref, err = content.Ref(); err != nil {
			return err
		}
	}
	data, err := json.Marshal(e)
	if err != nil {
		return err
	}
	if len(data) > inAttribute {
		if err := d.write(name+envelopeFile, data); err != nil {
			return err
		}
		defer func() {
			if err != nil {
				os.Remove(d.Path(name + envelopeFile))
			}
		}()
		data = []byte(inFile)
	}
	if content != nil {
		f, err := content.File()
		if err != nil {
			return err
		}
		if f != nil && d.place(f, name, data) == nil {
			return nil
		}
	}
	f, err := os.OpenFile(d.path, unix.O_TMPFILE|os.O_RDWR, 0o600)
	if err != nil {
		return err
	}
	defer f.Close()
	if content != nil {
		if _, err := io.Copy(f, content.Reader()); err != nil {
			return err
		}
	}
	return d.place(f, name, data)
}

// write writes a whole file that is safe when it returns.
func (d *Dir) write(name string, data []byte) error {
	f, err := os.OpenFile(d.path, unix.O_TMPFILE|os.O_RDWR, 0o600)
	if err != nil {
		return err
	}
	defer f.Close()
	if _, err := f.Write(data); err != nil {
		return err
	}
	return d.place(f, name, nil)
}

// place gives a file its envelope and its name, and syncs it. On ext4, XFS and Btrfs the sync of
// the file writes its new name as well.
func (d *Dir) place(f *os.File, name string, envelope []byte) error {
	if envelope != nil {
		if err := unix.Fsetxattr(int(f.Fd()), attribute, envelope, 0); err != nil {
			return err
		}
	}
	path := d.Path(name)
	if err := unix.Linkat(unix.AT_FDCWD, fmt.Sprintf("/proc/self/fd/%d", f.Fd()), unix.AT_FDCWD, path, unix.AT_SYMLINK_FOLLOW); err != nil {
		return err
	}
	err := f.Sync()
	if err == nil && d.syncNames {
		err = syncDir(d.path)
	}
	if err != nil {
		os.Remove(path)
	}
	return err
}

func syncDir(path string) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	return errors.Join(f.Sync(), f.Close())
}

// Read opens a queue file. Close the file when done. It returns ErrDone for one that is done,
// and an error of fs.ErrNotExist for one that is gone.
func (d *Dir) Read(name string) (Envelope, *os.File, error) {
	f, err := os.Open(d.Path(name))
	if err != nil {
		return Envelope{}, nil, err
	}
	e, err := d.envelope(f, name)
	if err != nil {
		f.Close()
		return Envelope{}, nil, err
	}
	return e, f, nil
}

func (d *Dir) envelope(f *os.File, name string) (Envelope, error) {
	buf := make([]byte, 4<<10)
	n, err := unix.Fgetxattr(int(f.Fd()), attribute, buf)
	if errors.Is(err, unix.ENODATA) {
		return Envelope{}, ErrDone
	}
	if err != nil {
		return Envelope{}, fmt.Errorf("queue file %s: %w", name, err)
	}
	data := buf[:n]
	if string(data) == inFile {
		if data, err = os.ReadFile(d.Path(name + envelopeFile)); errors.Is(err, fs.ErrNotExist) {
			// Remove takes it away first.
			return Envelope{}, ErrDone
		} else if err != nil {
			return Envelope{}, err
		}
	}
	var e Envelope
	if err := json.Unmarshal(data, &e); err != nil {
		return Envelope{}, fmt.Errorf("queue file %s: %w", name, err)
	}
	return e, nil
}

// Waiting gives the envelope of a message to send that is still in the folder.
func (d *Dir) Waiting(id uint64) (Envelope, bool) {
	e, f, err := d.Read(OutName(id))
	if err != nil {
		return Envelope{}, false
	}
	f.Close()
	return e, true
}

// Remove takes a file that is done out of the folder. Its envelope goes first: when the server
// stops in between, the file is seen to be done.
func (d *Dir) Remove(name string) error {
	path := d.Path(name)
	err := os.Remove(path + envelopeFile)
	if errors.Is(err, fs.ErrNotExist) {
		err = unix.Removexattr(path, attribute)
	}
	if err != nil && !errors.Is(err, unix.ENODATA) && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	if err := os.Remove(path); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	return nil
}

// rescan is how often Watch reads the whole folder, for what it did not hear about.
const rescan = 10 * time.Second

// Watch calls found for every message in the folder, first with first true for those there
// already, and then for new ones as they come, until the context is done. It can call found
// twice for the same one, and calls it from one goroutine at a time.
func (d *Dir) Watch(ctx context.Context, found func(name string, first bool)) error {
	fd, err := unix.InotifyInit1(unix.IN_CLOEXEC | unix.IN_NONBLOCK)
	if err != nil {
		return err
	}
	events := os.NewFile(uintptr(fd), "inotify")
	defer events.Close()
	if _, err := unix.InotifyAddWatch(fd, d.path, unix.IN_CREATE|unix.IN_MOVED_TO); err != nil {
		return err
	}
	scan := func(first bool) error {
		entries, err := os.ReadDir(d.path)
		if err != nil {
			return err
		}
		for _, entry := range entries {
			if message(entry.Name()) && entry.Type().IsRegular() {
				found(entry.Name(), first)
			}
		}
		return nil
	}
	if err := scan(true); err != nil {
		return err
	}
	stop := context.AfterFunc(ctx, func() { events.SetReadDeadline(time.Now()) })
	defer stop()
	buf := make([]byte, 64<<10)
	for {
		events.SetReadDeadline(time.Now().Add(rescan))
		n, err := events.Read(buf)
		if ctx.Err() != nil {
			return nil
		}
		if errors.Is(err, os.ErrDeadlineExceeded) {
			if err := scan(false); err != nil {
				return err
			}
			continue
		}
		if err != nil {
			return err
		}
		for at := 0; at+unix.SizeofInotifyEvent <= n; {
			event := (*unix.InotifyEvent)(unsafe.Pointer(&buf[at]))
			name := string(buf[at+unix.SizeofInotifyEvent : at+unix.SizeofInotifyEvent+int(event.Len)])
			at += unix.SizeofInotifyEvent + int(event.Len)
			if event.Mask&unix.IN_Q_OVERFLOW != 0 {
				if err := scan(false); err != nil {
					return err
				}
				continue
			}
			if name = strings.TrimRight(name, "\x00"); message(name) {
				found(name, false)
			}
		}
	}
}

// message tells whether a name is that of a message, and not of an envelope.
func message(name string) bool {
	return (strings.HasPrefix(name, In+"-") || strings.HasPrefix(name, Out+"-")) && !strings.HasSuffix(name, envelopeFile)
}

// Leftovers removes envelopes whose message never got its name, because the server stopped
// in between. Only call it when nobody puts messages in the folder.
func (d *Dir) Leftovers() error {
	entries, err := os.ReadDir(d.path)
	if err != nil {
		return err
	}
	for _, entry := range entries {
		name, isEnvelope := strings.CutSuffix(entry.Name(), envelopeFile)
		if !isEnvelope {
			continue
		}
		if _, err := os.Stat(d.Path(name)); errors.Is(err, fs.ErrNotExist) {
			if err := os.Remove(d.Path(entry.Name())); err != nil && !errors.Is(err, fs.ErrNotExist) {
				return err
			}
		}
	}
	return nil
}
