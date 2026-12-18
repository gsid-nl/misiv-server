// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

package queuedir

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

// The folder failed in the queue folder has the messages that the role queue gave up on: after
// a few tries with an error that does not go away by itself, or after days with any other. A
// file there keeps its envelope, and has why it failed next to that. Retry puts it back.

const (
	failedFolder = "failed"
	// failedAttribute holds the Failure of a message in the failed folder.
	failedAttribute = "user.misiv.failed"
)

// ErrNoName: there is no message with that name in the failed folder.
var ErrNoName = errors.New("no such message in the failed folder")

// Failure is why a message is in the failed folder.
type Failure struct {
	At     time.Time
	Reason string
}

// FailedMessage is a message in the failed folder. Envelope is empty when it cannot be read,
// as Failure tells.
type FailedMessage struct {
	Name     string
	Envelope Envelope
	Size     int64
	// Made is when it came in the queue folder.
	Made time.Time
	Failure
}

// Fail moves a message to the failed folder, with the reason. One in the log goes there as a file
// of its own, with a new name.
func (d *Dir) Fail(name, reason string) error {
	if err := os.MkdirAll(d.failedDir.path, 0o700); err != nil {
		return err
	}
	data, err := json.Marshal(Failure{At: time.Now().UTC(), Reason: reason})
	if err != nil {
		return err
	}
	if n, ok := parseLogName(name); ok && d.log != nil {
		return d.failLog(n, data)
	}
	if err := unix.Setxattr(d.Path(name), failedAttribute, data, 0); err != nil {
		return err
	}
	return move(d, d.failedDir, name, Base(name))
}

// failLog copies a message in the log to the failed folder, and marks it as done in the log.
func (d *Dir) failLog(n logName, failure []byte) error {
	e, m, err := d.log.read(n)
	if err != nil {
		return err
	}
	defer m.Close()
	envelope, err := json.Marshal(e)
	if err != nil {
		return err
	}
	name := inName()
	if e.Kind == Out && e.Out != nil {
		name = OutName(e.Out.ID)
	}
	f, err := os.OpenFile(d.failedDir.path, unix.O_TMPFILE|os.O_RDWR, 0o600)
	if err != nil {
		return err
	}
	defer f.Close()
	if _, err := io.Copy(f, io.NewSectionReader(m, 0, 1<<62)); err != nil {
		return err
	}
	if len(envelope) > inAttribute {
		if err := d.failedDir.write(name+envelopeFile, envelope); err != nil {
			return err
		}
		envelope = []byte(inFile)
	}
	if err := errors.Join(unix.Fsetxattr(int(f.Fd()), attribute, envelope, 0), unix.Fsetxattr(int(f.Fd()), failedAttribute, failure, 0)); err != nil {
		return err
	}
	if err := d.failedDir.link(f, d.failedDir.Path(name)); err != nil {
		return err
	}
	if !e.Received.IsZero() {
		os.Chtimes(d.failedDir.Path(name), e.Received, e.Received)
	}
	return d.log.remove(n)
}

// move moves a message from one folder to another. An envelope in a file of its own goes along
// as a copy first, so the message is never without it.
func move(from, to *Dir, name, newName string) error {
	envelope, err := os.ReadFile(from.Path(Base(name) + envelopeFile))
	if err == nil {
		os.Remove(to.Path(newName + envelopeFile))
		err = to.write(newName+envelopeFile, envelope)
	} else if errors.Is(err, fs.ErrNotExist) {
		err = nil
	}
	if err != nil {
		return err
	}
	if err := os.Rename(from.Path(name), to.Path(newName)); err != nil {
		return err
	}
	if err := os.Remove(from.Path(Base(name) + envelopeFile)); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	// It is seldom, so both folders are synced on every file system.
	return errors.Join(syncDir(to.path), syncDir(from.path))
}

// Failed gives the messages in the failed folder.
func (d *Dir) Failed() ([]FailedMessage, error) {
	entries, err := os.ReadDir(d.failedDir.path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var list []FailedMessage
	for _, entry := range entries {
		if !entry.Type().IsRegular() || !message(entry.Name()) {
			continue
		}
		m, err := d.FailedOne(entry.Name())
		if errors.Is(err, ErrNoName) {
			continue
		}
		if err != nil {
			return nil, err
		}
		list = append(list, m)
	}
	return list, nil
}

// FailedOne gives a message in the failed folder.
func (d *Dir) FailedOne(name string) (FailedMessage, error) {
	if !validName(name) {
		return FailedMessage{}, ErrNoName
	}
	f, err := os.Open(d.failedDir.Path(name))
	if errors.Is(err, fs.ErrNotExist) {
		return FailedMessage{}, ErrNoName
	}
	if err != nil {
		return FailedMessage{}, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return FailedMessage{}, err
	}
	m := FailedMessage{Name: name, Size: info.Size(), Made: info.ModTime()}
	buf := make([]byte, 4<<10)
	if n, err := unix.Fgetxattr(int(f.Fd()), failedAttribute, buf); err == nil {
		json.Unmarshal(buf[:n], &m.Failure)
	}
	if e, err := d.failedDir.envelope(f, name); err == nil {
		m.Envelope = e
	}
	return m, nil
}

// Retry puts a message in the failed folder back in the queue folder, where the role queue
// tries it again.
func (d *Dir) Retry(name string) error {
	if _, err := d.FailedOne(name); err != nil {
		return err
	}
	if err := unix.Removexattr(d.failedDir.Path(name), failedAttribute); err != nil && !errors.Is(err, unix.ENODATA) {
		return err
	}
	return move(d.failedDir, d, name, name)
}

// RemoveFailed removes a message in the failed folder.
func (d *Dir) RemoveFailed(name string) error {
	if _, err := d.FailedOne(name); err != nil {
		return err
	}
	if err := d.failedDir.Remove(name); err != nil {
		return fmt.Errorf("removing %s: %w", name, err)
	}
	return nil
}

// validName tells whether a name, as somebody gave it, is that of a message in one folder.
func validName(name string) bool {
	return message(name) && !strings.ContainsAny(name, "/\x00") && filepath.Base(name) == name
}
