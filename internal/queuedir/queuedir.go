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
//
// A message gets its name in two steps: first with .new after it, then, once it is synced, the
// name itself. So the role queue never takes one that may not be on the disk yet. A .new file
// that stays is taken later, when its hash says it is whole: the server stopped before its
// sender heard that it was safe, or right after.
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
	// For In, what Store.Deliver takes, with what the filters said. Received is also when a
	// message to send came in the log.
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
	// newFile is the end of the name of a message that may not be synced yet.
	newFile = ".new"
	// stale is how old a .new file or an envelope without its message is when it was left.
	stale = time.Minute
)

// Errors of the queue folder.
var (
	ErrNoAttributes = errors.New("the queue folder needs a file system with extended attributes, such as ext4, XFS or Btrfs")
	// ErrDone: the file is done, and is being removed.
	ErrDone = errors.New("a queue file that is done")
	// ErrUnreadable: the envelope of a queue file cannot be read, and never will be.
	ErrUnreadable = errors.New("a queue file whose envelope cannot be read")
)

// Message is the message of a queue file, or of a record in the log. Close it when done.
type Message interface {
	io.ReaderAt
	io.Closer
}

// Putter puts messages in the queue folder: a Dir, or something that does more with them.
type Putter interface {
	Put(e Envelope, content *blob.Spool) (name string, err error)
}

// Dir is a queue folder.
type Dir struct {
	path string
	// syncNames: a name is only safe when its directory is synced as well, see blob.Disk.
	syncNames bool
	// failedDir is the folder failed in it; nil in that one.
	failedDir *Dir
	// log is the log folder in it, see log.go; nil in the folder failed. putLog: Put writes
	// messages that come in there.
	log    *queueLog
	putLog bool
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
	d.failedDir = &Dir{path: filepath.Join(path, failedFolder), syncNames: d.syncNames}
	if d.log, err = openLog(filepath.Join(path, logFolder), d.syncNames); err != nil {
		return nil, err
	}
	d.putLog = true
	return d, nil
}

// WriteLog says whether Put writes the messages that come in or are sent in the log (the default),
// or each in a file of its own. What is in the log is read either way.
func (d *Dir) WriteLog(on bool) { d.putLog = on }

// Path gives the path of a queue file.
func (d *Dir) Path(name string) string { return filepath.Join(d.path, name) }

// inName gives a new name for a message that comes in.
func inName() string { return fmt.Sprintf("%s-%016x-%s", In, time.Now().UnixNano(), rand.Text()[:10]) }

// Made gives when a message came in the queue folder.
func (d *Dir) Made(name string) (time.Time, error) {
	if n, ok := parseLogName(name); ok && d.log != nil {
		e, m, err := d.log.read(n)
		if err != nil {
			return time.Time{}, err
		}
		m.Close()
		if e.Received.IsZero() {
			return time.Now(), nil
		}
		return e.Received, nil
	}
	info, err := os.Stat(d.Path(name))
	if err != nil {
		return time.Time{}, err
	}
	return info.ModTime(), nil
}

// Exists tells whether a queue file is there; a message in the log never comes back once it is
// done.
func (d *Dir) Exists(name string) bool {
	if InLog(name) {
		return false
	}
	_, err := os.Stat(d.Path(name))
	return err == nil
}

// OutName is the name of the queue file of a message to send with this ID.
func OutName(id uint64) string { return fmt.Sprintf("out-%d", id) }

// Put writes a message with its envelope, and returns its name when both are safe on the disk.
// content is nil for one to send that is a blob already. One that is not large goes in the log;
// the file of a large spool gets a name in the folder, and a smaller one is written once.
func (d *Dir) Put(e Envelope, content *blob.Spool) (name string, err error) {
	name = inName()
	if e.Kind == Out {
		if e.Out == nil || e.Out.ID == 0 {
			return "", errors.New("a message to send without its ID")
		}
		name = OutName(e.Out.ID)
	}
	if content != nil {
		if e.Ref, err = content.Ref(); err != nil {
			return "", err
		}
	}
	inLog := d.putLog && (e.Kind == In && content != nil || e.Kind == Out) && e.Ref.Size <= logMax
	if inLog && e.Received.IsZero() {
		// When it came in the folder, see Made: a file has its time of its own.
		e.Received = time.Now().UTC()
	}
	data, err := json.Marshal(e)
	if err != nil {
		return "", err
	}
	if inLog {
		return d.log.put(data, content, e.Ref.Size)
	}
	if len(data) > inAttribute {
		if err := d.write(name+envelopeFile, data); err != nil {
			return "", err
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
			return "", err
		}
		if f != nil && d.place(f, name, data) == nil {
			return name, nil
		}
	}
	f, err := os.OpenFile(d.path, unix.O_TMPFILE|os.O_RDWR, 0o600)
	if err != nil {
		return "", err
	}
	defer f.Close()
	if content != nil {
		if _, err := io.Copy(f, content.Reader()); err != nil {
			return "", err
		}
	}
	return name, d.place(f, name, data)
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
	return d.link(f, d.Path(name))
}

// place gives a file its envelope and its name.
func (d *Dir) place(f *os.File, name string, envelope []byte) error {
	if err := unix.Fsetxattr(int(f.Fd()), attribute, envelope, 0); err != nil {
		return err
	}
	fresh := d.Path(name + newFile)
	if err := d.link(f, fresh); err != nil {
		return err
	}
	// It need not be synced: the .new file is found as well.
	if err := os.Rename(fresh, d.Path(name)); err != nil {
		os.Remove(fresh)
		return err
	}
	return nil
}

// link gives a file a name, and syncs it. On ext4, XFS and Btrfs the sync of the file writes
// its new name as well.
func (d *Dir) link(f *os.File, path string) error {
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

// Read opens a queue file, or a message in the log. Close the message when done. It returns
// ErrDone for one that is done, and an error of fs.ErrNotExist for one that is gone.
func (d *Dir) Read(name string) (Envelope, Message, error) {
	if n, ok := parseLogName(name); ok && d.log != nil {
		return d.log.read(n)
	}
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
		if data, err = os.ReadFile(d.Path(Base(name) + envelopeFile)); errors.Is(err, fs.ErrNotExist) {
			// Remove takes it away first.
			return Envelope{}, ErrDone
		} else if err != nil {
			return Envelope{}, err
		}
	}
	var e Envelope
	if err := json.Unmarshal(data, &e); err != nil {
		return Envelope{}, fmt.Errorf("%w: %s: %v", ErrUnreadable, name, err)
	}
	return e, nil
}

// Waiting gives the envelope of a message to send that is still in the folder.
func (d *Dir) Waiting(id uint64) (Envelope, bool) {
	for _, name := range []string{OutName(id), OutName(id) + newFile} {
		if e, f, err := d.Read(name); err == nil {
			f.Close()
			return e, true
		}
	}
	if d.log != nil {
		return d.log.out(id)
	}
	return Envelope{}, false
}

// Base gives the name of a message without .new.
func Base(name string) string { return strings.TrimSuffix(name, newFile) }

// Remove takes a file that is done out of the folder. Its envelope goes first: when the server
// stops in between, the file is seen to be done.
func (d *Dir) Remove(name string) error {
	if n, ok := parseLogName(name); ok && d.log != nil {
		return d.log.remove(n)
	}
	path := d.Path(name)
	err := os.Remove(d.Path(Base(name) + envelopeFile))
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

// Watch calls found for every message in the folder, those there already first, and then new ones
// as they come, until the context is done. check tells that it may not be whole: a .new file
// that was left. It can call found twice for the same one, and calls it from one goroutine at a
// time.
func (d *Dir) Watch(ctx context.Context, found func(name string, check bool)) error {
	fd, err := unix.InotifyInit1(unix.IN_CLOEXEC | unix.IN_NONBLOCK)
	if err != nil {
		return err
	}
	events := os.NewFile(uintptr(fd), "inotify")
	defer events.Close()
	if _, err := unix.InotifyAddWatch(fd, d.path, unix.IN_CREATE|unix.IN_MOVED_TO); err != nil {
		return err
	}
	// The writers of the log set an attribute after each sync.
	logWatch, err := unix.InotifyAddWatch(fd, d.log.dir, unix.IN_ATTRIB|unix.IN_CREATE|unix.IN_MOVED_TO)
	if err != nil {
		return err
	}
	inLog := func(name string) { found(name, false) }
	scan := func() error {
		if err := d.log.scan(inLog); err != nil {
			return err
		}
		entries, err := os.ReadDir(d.path)
		if err != nil {
			return err
		}
		for _, entry := range entries {
			if !entry.Type().IsRegular() {
				continue
			}
			if message(entry.Name()) {
				found(entry.Name(), false)
			} else if left(entry) {
				found(entry.Name(), true)
			}
		}
		return nil
	}
	if err := scan(); err != nil {
		return err
	}
	stop := context.AfterFunc(ctx, func() { events.SetReadDeadline(time.Now()) })
	defer stop()
	buf := make([]byte, 64<<10)
	for {
		events.SetReadDeadline(time.Now().Add(rescan))
		// Done before the deadline was set, its deadline of now is gone: stop at once.
		if ctx.Err() != nil {
			return nil
		}
		n, err := events.Read(buf)
		if ctx.Err() != nil {
			return nil
		}
		if errors.Is(err, os.ErrDeadlineExceeded) {
			if err := scan(); err != nil {
				return err
			}
			continue
		}
		if err != nil {
			return err
		}
		logChanged := false
		for at := 0; at+unix.SizeofInotifyEvent <= n; {
			event := (*unix.InotifyEvent)(unsafe.Pointer(&buf[at]))
			name := string(buf[at+unix.SizeofInotifyEvent : at+unix.SizeofInotifyEvent+int(event.Len)])
			at += unix.SizeofInotifyEvent + int(event.Len)
			if event.Mask&unix.IN_Q_OVERFLOW != 0 {
				if err := scan(); err != nil {
					return err
				}
				continue
			}
			if int(event.Wd) == logWatch {
				logChanged = true
				continue
			}
			if name = strings.TrimRight(name, "\x00"); message(name) {
				found(name, false)
			}
		}
		if logChanged {
			if err := d.log.scan(inLog); err != nil {
				return err
			}
		}
	}
}

// Removed sends on nudge, without waiting, when a message leaves the folder: the role queue took
// it in. It returns when the context is done.
func (d *Dir) Removed(ctx context.Context, nudge chan<- struct{}) error {
	fd, err := unix.InotifyInit1(unix.IN_CLOEXEC | unix.IN_NONBLOCK)
	if err != nil {
		return err
	}
	events := os.NewFile(uintptr(fd), "inotify")
	defer events.Close()
	if _, err := unix.InotifyAddWatch(fd, d.path, unix.IN_DELETE); err != nil {
		return err
	}
	// The role queue sets an attribute of a log file when it took messages in.
	if _, err := unix.InotifyAddWatch(fd, d.log.dir, unix.IN_ATTRIB); err != nil {
		return err
	}
	stop := context.AfterFunc(ctx, func() { events.SetReadDeadline(time.Now()) })
	defer stop()
	buf := make([]byte, 64<<10)
	for {
		_, err := events.Read(buf)
		if ctx.Err() != nil {
			return nil
		}
		if err != nil {
			return err
		}
		select {
		case nudge <- struct{}{}:
		default:
		}
	}
}

// message tells whether a name is that of a message that is safe, and not of an envelope.
func message(name string) bool {
	return (strings.HasPrefix(name, In+"-") || strings.HasPrefix(name, Out+"-")) && !strings.HasSuffix(name, envelopeFile) && !strings.HasSuffix(name, newFile)
}

// left tells whether an entry is a .new file that was left.
func left(entry fs.DirEntry) bool {
	if !message(Base(entry.Name())) || !strings.HasSuffix(entry.Name(), newFile) {
		return false
	}
	info, err := entry.Info()
	return err == nil && time.Since(info.ModTime()) > stale
}

// Leftovers removes envelopes whose message never got its name, because the server stopped in
// between, also in the failed folder.
func (d *Dir) Leftovers() error {
	if d.failedDir != nil {
		if err := d.failedDir.Leftovers(); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return err
		}
	}
	entries, err := os.ReadDir(d.path)
	if err != nil {
		return err
	}
	for _, entry := range entries {
		name, isEnvelope := strings.CutSuffix(entry.Name(), envelopeFile)
		if !isEnvelope {
			continue
		}
		if info, err := entry.Info(); err != nil || time.Since(info.ModTime()) <= stale {
			continue
		}
		_, there := os.Stat(d.Path(name))
		_, fresh := os.Stat(d.Path(name + newFile))
		if errors.Is(there, fs.ErrNotExist) && errors.Is(fresh, fs.ErrNotExist) {
			if err := os.Remove(d.Path(entry.Name())); err != nil && !errors.Is(err, fs.ErrNotExist) {
				return err
			}
		}
	}
	return nil
}
