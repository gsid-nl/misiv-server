// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

package queuedir

// The queue log: a message that comes in or is sent and is not large is not a file of its own, but
// a record in a log file, after the others. One fdatasync makes all records that wait safe at the same time
// (group commit), and since a log file is written full of zeros before it is used, writing in it
// changes nothing but data: fdatasync needs no commit of the journal. A log file of which all
// records were taken in is used again. See docs/mailstore.md.
//
// A log file starts with a header of 64 bytes:
//
//	0   8  "MISIVQL1"
//	8   4  generation: one more each time the file is used again
//	12  1  state: 0 free, 1 in use
//	60  4  CRC-32C of bytes 0 to 60
//
// and has records after it, each a header of 24 bytes, the envelope (JSON) and the message:
//
//	0   4  "MQR1"
//	4   4  generation of the file when the record was written
//	8   1  kind: 1 a message, 2 the end of the file
//	12  4  length of the envelope
//	16  4  length of the message
//	20  4  CRC-32C of bytes 0 to 20, the envelope and the message
//
// Numbers are little-endian. One process writes in a log file at a time, with a lock (flock) on
// it. After each sync it sets the attribute user.misiv.synced to where its records are safe, and
// the role queue reads up to there. The role queue sets user.misiv.done to where all records before
// were taken in, and frees the file when all of them were. Both attributes say the generation too.

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"

	"golang.org/x/sys/unix"

	"github.com/gsid-nl/misiv-server/internal/blob"
)

// logSize is the size of a log file; smaller in tests.
var logSize int64 = 64 << 20

const (
	logFolder = "log"
	// logMax is how large a message in the log is at most: a larger one gets a file of its own, so
	// that it does not hold up the small ones behind it.
	logMax           = 4 << 20
	logHeaderSize    = 64
	recordHeaderSize = 24
	logMagic         = "MISIVQL1"
	recordMagic      = "MQR1"
	syncedAttribute  = "user.misiv.synced"
	doneAttribute    = "user.misiv.done"
	// logPrefix starts the name of a message in the log.
	logPrefix = In + "-log-"
	// batchBytes is how much a sync covers at most.
	batchBytes = 16 << 20
)

const (
	stateFree  = 0
	stateInUse = 1

	kindMessage = 1
	kindEnd     = 2
)

var castagnoli = crc32.MakeTable(crc32.Castagnoli)

// errRecord: there is no whole record there, or not of this generation.
var errRecord = errors.New("no whole record")

// logName is where a message in the log is.
type logName struct {
	no     uint64
	gen    uint32
	offset int64
}

func (n logName) String() string { return fmt.Sprintf("%s%d-%d-%d", logPrefix, n.no, n.gen, n.offset) }

// InLog tells whether a name is that of a message in the log, not of a file.
func InLog(name string) bool { return strings.HasPrefix(name, logPrefix) }

func parseLogName(name string) (logName, bool) {
	parts := strings.Split(strings.TrimPrefix(name, logPrefix), "-")
	if !InLog(name) || len(parts) != 3 {
		return logName{}, false
	}
	no, err1 := strconv.ParseUint(parts[0], 10, 64)
	gen, err2 := strconv.ParseUint(parts[1], 10, 32)
	offset, err3 := strconv.ParseInt(parts[2], 10, 64)
	if err1 != nil || err2 != nil || err3 != nil || offset < logHeaderSize {
		return logName{}, false
	}
	return logName{no, uint32(gen), offset}, true
}

func logFileName(no uint64) string { return fmt.Sprintf("%08d.log", no) }

func parseLogFileName(name string) (uint64, bool) {
	digits, ok := strings.CutSuffix(name, ".log")
	if !ok || len(digits) != 8 {
		return 0, false
	}
	no, err := strconv.ParseUint(digits, 10, 64)
	return no, err == nil
}

func logHeader(gen uint32, state byte) []byte {
	b := make([]byte, logHeaderSize)
	copy(b, logMagic)
	binary.LittleEndian.PutUint32(b[8:], gen)
	b[12] = state
	binary.LittleEndian.PutUint32(b[60:], crc32.Checksum(b[:60], castagnoli))
	return b
}

func readLogHeader(f *os.File) (gen uint32, state byte, err error) {
	b := make([]byte, logHeaderSize)
	if _, err := f.ReadAt(b, 0); err != nil {
		return 0, 0, err
	}
	if string(b[:8]) != logMagic || binary.LittleEndian.Uint32(b[60:]) != crc32.Checksum(b[:60], castagnoli) {
		return 0, 0, fmt.Errorf("%w: %s is not a log file", ErrUnreadable, f.Name())
	}
	return binary.LittleEndian.Uint32(b[8:]), b[12], nil
}

// record is the header of a record.
type record struct {
	kind     byte
	envelope int64
	message  int64
}

func (r record) length() int64 { return recordHeaderSize + r.envelope + r.message }

// readRecord reads the header of the record at offset, and with check its CRC as well.
func readRecord(f *os.File, offset int64, gen uint32, check bool) (record, error) {
	b := make([]byte, recordHeaderSize)
	if _, err := f.ReadAt(b, offset); err != nil {
		return record{}, errRecord
	}
	r := record{kind: b[8], envelope: int64(binary.LittleEndian.Uint32(b[12:])), message: int64(binary.LittleEndian.Uint32(b[16:]))}
	if string(b[:4]) != recordMagic || binary.LittleEndian.Uint32(b[4:]) != gen || offset+r.length() > logSize ||
		(r.kind != kindMessage && r.kind != kindEnd) || r.message > logMax {
		return record{}, errRecord
	}
	if !check {
		return r, nil
	}
	h := crc32.New(castagnoli)
	h.Write(b[:20])
	if _, err := io.Copy(h, io.NewSectionReader(f, offset+recordHeaderSize, r.envelope+r.message)); err != nil {
		return record{}, errRecord
	}
	if h.Sum32() != binary.LittleEndian.Uint32(b[20:]) {
		return record{}, errRecord
	}
	return r, nil
}

// mark reads an attribute of a log file: the generation and an offset.
func mark(f *os.File, attribute string) (gen uint32, offset int64, ok bool) {
	buf := make([]byte, 64)
	n, err := unix.Fgetxattr(int(f.Fd()), attribute, buf)
	if err != nil {
		return 0, 0, false
	}
	_, err = fmt.Sscanf(string(buf[:n]), "%d %d", &gen, &offset)
	return gen, offset, err == nil
}

func setMark(f *os.File, attribute string, gen uint32, offset int64) error {
	return unix.Fsetxattr(int(f.Fd()), attribute, []byte(fmt.Sprintf("%d %d", gen, offset)), 0)
}

// queueLog is the log folder of a queue folder: the writer of this process, and what the role queue
// knows of the log files.
type queueLog struct {
	dir       string
	syncNames bool

	puts  chan *logPut
	start sync.Once
	// The file this process writes in, of the goroutine of run.
	f    *os.File
	no   uint64
	gen  uint32
	size int64
	// making is held while a log file is made; makers has those made in the background.
	making sync.Mutex
	makers sync.WaitGroup

	mu    sync.Mutex
	files map[uint64]*logFile
}

func openLog(dir string, syncNames bool) (*queueLog, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	return &queueLog{dir: dir, syncNames: syncNames, puts: make(chan *logPut, 4096), files: map[uint64]*logFile{}}, nil
}

func (l *queueLog) path(no uint64) string { return filepath.Join(l.dir, logFileName(no)) }

// numbers gives the numbers of the log files, in order.
func (l *queueLog) numbers() ([]uint64, error) {
	entries, err := os.ReadDir(l.dir)
	if err != nil {
		return nil, err
	}
	var list []uint64
	for _, entry := range entries {
		if no, ok := parseLogFileName(entry.Name()); ok && entry.Type().IsRegular() {
			list = append(list, no)
		}
	}
	slices.Sort(list)
	return list, nil
}

// logPut is a message that waits to be written.
type logPut struct {
	envelope []byte
	content  *blob.Spool
	size     int64
	done     chan logResult
}

type logResult struct {
	name string
	err  error
}

// put writes a message in the log, and returns its name once it is safe.
func (l *queueLog) put(envelope []byte, content *blob.Spool, size int64) (string, error) {
	l.start.Do(func() { go l.run() })
	p := &logPut{envelope, content, size, make(chan logResult, 1)}
	l.puts <- p
	r := <-p.done
	return r.name, r.err
}

// run writes what waits, all of it with one sync, for as long as the process runs.
func (l *queueLog) run() {
	for first := range l.puts {
		batch, bytes := []*logPut{first}, first.size
	more:
		for bytes < batchBytes {
			select {
			case p := <-l.puts:
				batch, bytes = append(batch, p), bytes+p.size
			default:
				break more
			}
		}
		l.write(batch)
	}
}

func (l *queueLog) write(batch []*logPut) {
	results := make([]logResult, len(batch))
	var unsynced []int
	settle := func(err error) {
		for _, i := range unsynced {
			if err != nil {
				results[i] = logResult{err: err}
			}
		}
		unsynced = unsynced[:0]
	}
	for i, p := range batch {
		need := recordHeaderSize + int64(len(p.envelope)) + p.size
		// Room for the record and for the end after it.
		if l.f != nil && l.size+need+recordHeaderSize > logSize {
			settle(l.finish())
		}
		if l.f == nil {
			if err := l.take(); err != nil {
				results[i] = logResult{err: err}
				continue
			}
		}
		name, err := l.append(p, need)
		if err != nil {
			results[i] = logResult{err: err}
			continue
		}
		results[i] = logResult{name: name}
		unsynced = append(unsynced, i)
	}
	if len(unsynced) > 0 {
		settle(l.sync())
	}
	for i, p := range batch {
		p.done <- results[i]
	}
}

// append writes a record at the end, without the sync.
func (l *queueLog) append(p *logPut, need int64) (string, error) {
	offset := l.size
	h := make([]byte, recordHeaderSize)
	copy(h, recordMagic)
	binary.LittleEndian.PutUint32(h[4:], l.gen)
	h[8] = kindMessage
	binary.LittleEndian.PutUint32(h[12:], uint32(len(p.envelope)))
	binary.LittleEndian.PutUint32(h[16:], uint32(p.size))
	sum := crc32.New(castagnoli)
	sum.Write(h[:20])
	sum.Write(p.envelope)
	if _, err := l.f.WriteAt(p.envelope, offset+recordHeaderSize); err != nil {
		return "", err
	}
	w := io.MultiWriter(io.NewOffsetWriter(l.f, offset+recordHeaderSize+int64(len(p.envelope))), sum)
	var (
		n   int64
		err error
	)
	if p.content != nil {
		// A message to send that is a blob already has none.
		n, err = io.CopyBuffer(w, p.content.Reader(), make([]byte, min(p.size+1, 256<<10)))
	}
	if err == nil && n != p.size {
		err = fmt.Errorf("the message has %d bytes, not %d", n, p.size)
	}
	if err != nil {
		return "", err
	}
	binary.LittleEndian.PutUint32(h[20:], sum.Sum32())
	if _, err := l.f.WriteAt(h, offset); err != nil {
		return "", err
	}
	l.size = offset + need
	return logName{l.no, l.gen, offset}.String(), nil
}

// sync makes the records safe, and tells the role queue.
func (l *queueLog) sync() error {
	if err := unix.Fdatasync(int(l.f.Fd())); err != nil {
		return err
	}
	return setMark(l.f, syncedAttribute, l.gen, l.size)
}

// finish ends the file this process writes in: no more records come.
func (l *queueLog) finish() error {
	h := make([]byte, recordHeaderSize)
	copy(h, recordMagic)
	binary.LittleEndian.PutUint32(h[4:], l.gen)
	h[8] = kindEnd
	binary.LittleEndian.PutUint32(h[20:], crc32.Checksum(h[:20], castagnoli))
	_, err := l.f.WriteAt(h, l.size)
	if err == nil {
		l.size += recordHeaderSize
		err = l.sync()
	}
	// Without the lock the role queue sees that nobody writes in it any more.
	err = errors.Join(err, l.f.Close())
	l.f = nil
	return err
}

// take takes a free log file to write in, and makes one when there is none.
func (l *queueLog) take() error {
	for range 2 {
		took, last, err := l.takeFree()
		if err != nil {
			return err
		}
		if took {
			if last && l.making.TryLock() {
				// One ready for when this one is full.
				l.makers.Go(func() {
					defer l.making.Unlock()
					l.make()
				})
			}
			return nil
		}
		l.making.Lock()
		err = l.make()
		l.making.Unlock()
		if err != nil {
			return err
		}
	}
	return errors.New("no log file is free")
}

// takeFree takes a log file that is free, and tells whether it was the last one.
func (l *queueLog) takeFree() (took, last bool, err error) {
	list, err := l.numbers()
	if err != nil {
		return false, false, err
	}
	for i, no := range list {
		f, err := os.OpenFile(l.path(no), os.O_RDWR, 0)
		if err != nil {
			continue
		}
		if unix.Flock(int(f.Fd()), unix.LOCK_EX|unix.LOCK_NB) != nil {
			f.Close()
			continue
		}
		gen, state, err := readLogHeader(f)
		if err != nil || state != stateFree {
			f.Close()
			continue
		}
		gen++
		if _, err := f.WriteAt(logHeader(gen, stateInUse), 0); err != nil {
			f.Close()
			return false, false, err
		}
		if err := errors.Join(setMark(f, syncedAttribute, gen, logHeaderSize), unix.Fdatasync(int(f.Fd()))); err != nil {
			f.Close()
			return false, false, err
		}
		l.f, l.no, l.gen, l.size = f, no, gen, logHeaderSize
		return true, !l.freeAfter(list[i+1:]), nil
	}
	return false, false, nil
}

// freeAfter tells whether one of these log files is free.
func (l *queueLog) freeAfter(list []uint64) bool {
	for _, no := range list {
		f, err := os.Open(l.path(no))
		if err != nil {
			continue
		}
		_, state, err := readLogHeader(f)
		f.Close()
		if err == nil && state == stateFree {
			return true
		}
	}
	return false
}

// make makes a free log file, written full of zeros and synced, with the next number. The caller
// holds making.
func (l *queueLog) make() error {
	f, err := os.OpenFile(l.dir, unix.O_TMPFILE|os.O_RDWR, 0o600)
	if err != nil {
		return err
	}
	defer f.Close()
	zeros := make([]byte, 1<<20)
	for at := int64(0); at < logSize; at += int64(len(zeros)) {
		if _, err := f.WriteAt(zeros, at); err != nil {
			return err
		}
	}
	if _, err := f.WriteAt(logHeader(0, stateFree), 0); err != nil {
		return err
	}
	list, err := l.numbers()
	if err != nil {
		return err
	}
	next := uint64(1)
	if len(list) > 0 {
		next = list[len(list)-1] + 1
	}
	for ; ; next++ {
		err := unix.Linkat(unix.AT_FDCWD, fmt.Sprintf("/proc/self/fd/%d", f.Fd()), unix.AT_FDCWD, l.path(next), unix.AT_SYMLINK_FOLLOW)
		if errors.Is(err, unix.EEXIST) {
			continue
		}
		if err != nil {
			return err
		}
		break
	}
	// On ext4, XFS and Btrfs the sync of the file writes its name as well.
	err = f.Sync()
	if err == nil && l.syncNames {
		err = syncDir(l.dir)
	}
	if err != nil {
		os.Remove(l.path(next))
	}
	return err
}

// logFile is what the role queue knows of a log file.
type logFile struct {
	f   *os.File
	gen uint32
	// read is where the next record is looked for.
	read int64
	// ended: no more records come.
	ended bool
	// open has the records that were found and are not taken in yet.
	open map[int64]bool
	// done is up to where all records were taken in.
	done int64
}

// scan finds the records that are new in the log files, and calls found for each.
func (l *queueLog) scan(found func(name string)) error {
	list, err := l.numbers()
	if err != nil {
		return err
	}
	for _, no := range list {
		l.mu.Lock()
		names, err := l.scanFile(no)
		l.mu.Unlock()
		if err != nil {
			return err
		}
		for _, name := range names {
			found(name)
		}
	}
	return nil
}

// file gives what is known of a log file, and opens it the first time. The caller holds mu.
func (l *queueLog) file(no uint64) (*logFile, error) {
	lf := l.files[no]
	if lf == nil {
		f, err := os.OpenFile(l.path(no), os.O_RDWR, 0)
		if err != nil {
			return nil, err
		}
		lf = &logFile{f: f}
		l.files[no] = lf
	}
	return lf, nil
}

func (l *queueLog) scanFile(no uint64) ([]string, error) {
	lf, err := l.file(no)
	if err != nil {
		return nil, err
	}
	gen, state, err := readLogHeader(lf.f)
	if err != nil || state == stateFree {
		// Not used now; or a file that is not a log file, which is left alone.
		lf.read = 0
		return nil, nil
	}
	if lf.read == 0 || gen != lf.gen {
		// The first time, or used again.
		lf.gen, lf.ended, lf.open = gen, false, map[int64]bool{}
		lf.read, lf.done = logHeaderSize, logHeaderSize
		if g, offset, ok := mark(lf.f, doneAttribute); ok && g == gen && offset > logHeaderSize {
			lf.read, lf.done = offset, offset
		}
	}
	if lf.ended {
		return nil, nil
	}
	writing := locked(lf.f)
	limit := logSize
	if writing {
		limit = logHeaderSize
		if g, offset, ok := mark(lf.f, syncedAttribute); ok && g == gen {
			limit = offset
		}
	}
	var names []string
	for lf.read < limit {
		r, err := readRecord(lf.f, lf.read, gen, true)
		if err != nil || r.kind == kindEnd {
			// What comes after a sync that was not finished, when nobody writes in it any more.
			lf.ended = err == nil || !writing
			break
		}
		lf.open[lf.read] = true
		names = append(names, logName{no, gen, lf.read}.String())
		lf.read += r.length()
	}
	if !writing && lf.read >= limit {
		lf.ended = true
	}
	if lf.ended && len(lf.open) == 0 {
		l.free(lf)
	}
	return names, nil
}

// locked tells whether a writer has the file.
func locked(f *os.File) bool {
	if unix.Flock(int(f.Fd()), unix.LOCK_SH|unix.LOCK_NB) != nil {
		return true
	}
	unix.Flock(int(f.Fd()), unix.LOCK_UN)
	return false
}

// done marks a record as taken in. The caller holds mu.
func (l *queueLog) done(n logName) error {
	lf := l.files[n.no]
	if lf == nil || lf.gen != n.gen || lf.read == 0 {
		// Used again since: it was done.
		return nil
	}
	delete(lf.open, n.offset)
	done := lf.read
	for offset := range lf.open {
		done = min(done, offset)
	}
	if done > lf.done {
		if err := setMark(lf.f, doneAttribute, lf.gen, done); err != nil {
			return err
		}
		lf.done = done
	}
	if lf.ended && len(lf.open) == 0 {
		l.free(lf)
	}
	return nil
}

// free makes a log file of which all records were taken in free, for a writer to use again. Its
// header need not be synced: when the machine stops before it is on the disk, the role queue
// finds that all records were taken in already, and frees it again.
func (l *queueLog) free(lf *logFile) {
	if unix.Flock(int(lf.f.Fd()), unix.LOCK_EX|unix.LOCK_NB) != nil {
		// Its writer did not let go of it yet.
		return
	}
	defer unix.Flock(int(lf.f.Fd()), unix.LOCK_UN)
	if _, err := lf.f.WriteAt(logHeader(lf.gen, stateFree), 0); err == nil {
		lf.read = 0
	}
}

// remove marks a message in the log as taken in.
func (l *queueLog) remove(n logName) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.done(n)
}

// Close waits for a log file that is being made.
func (d *Dir) Close() error {
	if d.log != nil {
		d.log.makers.Wait()
	}
	return nil
}

// LogWaiting gives how many messages in the log were not taken in yet.
func (d *Dir) LogWaiting() (int, error) {
	if d.log == nil {
		return 0, nil
	}
	list, err := d.log.numbers()
	if err != nil {
		return 0, err
	}
	n := 0
	for _, no := range list {
		f, err := os.Open(d.log.path(no))
		if err != nil {
			continue
		}
		n += waiting(f)
		f.Close()
	}
	return n, nil
}

// waiting counts the records of a log file after where all were taken in.
func waiting(f *os.File) int {
	n := 0
	eachWaiting(f, func(int64, record) bool { n++; return true })
	return n
}

// eachWaiting calls do for the records of a log file after where all were taken in, up to where
// they are safe, while it returns true.
func eachWaiting(f *os.File, do func(at int64, r record) bool) {
	gen, state, err := readLogHeader(f)
	if err != nil || state == stateFree {
		return
	}
	at := int64(logHeaderSize)
	if g, offset, ok := mark(f, doneAttribute); ok && g == gen && offset > at {
		at = offset
	}
	limit := logSize
	if locked(f) {
		limit = logHeaderSize
		if g, offset, ok := mark(f, syncedAttribute); ok && g == gen {
			limit = offset
		}
	}
	for at < limit {
		r, err := readRecord(f, at, gen, false)
		if err != nil || r.kind != kindMessage || !do(at, r) {
			return
		}
		at += r.length()
	}
}

// out finds the envelope of a message to send that waits in the log. The role queue takes them in
// within moments, so there are few to look through.
func (l *queueLog) out(id uint64) (Envelope, bool) {
	list, err := l.numbers()
	if err != nil {
		return Envelope{}, false
	}
	var (
		found Envelope
		ok    bool
	)
	for _, no := range list {
		f, err := os.Open(l.path(no))
		if err != nil {
			continue
		}
		eachWaiting(f, func(at int64, r record) bool {
			data := make([]byte, r.envelope)
			if _, err := f.ReadAt(data, at+recordHeaderSize); err != nil || !bytes.Contains(data, []byte(`"Kind":"out"`)) {
				return true
			}
			var e Envelope
			if json.Unmarshal(data, &e) == nil && e.Kind == Out && e.Out != nil && e.Out.ID == id {
				found, ok = e, true
			}
			return !ok
		})
		f.Close()
		if ok {
			return found, true
		}
	}
	return Envelope{}, false
}

// logMessage is the message of a record.
type logMessage struct{ *io.SectionReader }

func (logMessage) Close() error { return nil }

// read reads the envelope of a message in the log, and gives its message.
func (l *queueLog) read(n logName) (Envelope, Message, error) {
	l.mu.Lock()
	lf, err := l.file(n.no)
	l.mu.Unlock()
	if errors.Is(err, os.ErrNotExist) {
		return Envelope{}, nil, ErrDone
	}
	if err != nil {
		return Envelope{}, nil, err
	}
	gen, state, err := readLogHeader(lf.f)
	if err != nil {
		return Envelope{}, nil, err
	}
	if gen != n.gen || state == stateFree {
		return Envelope{}, nil, ErrDone
	}
	r, err := readRecord(lf.f, n.offset, n.gen, false)
	if err != nil || r.kind != kindMessage {
		return Envelope{}, nil, fmt.Errorf("%w: %s", ErrUnreadable, n)
	}
	data := make([]byte, r.envelope)
	if _, err := lf.f.ReadAt(data, n.offset+recordHeaderSize); err != nil {
		return Envelope{}, nil, err
	}
	var e Envelope
	if err := json.Unmarshal(data, &e); err != nil {
		return Envelope{}, nil, fmt.Errorf("%w: %s: %v", ErrUnreadable, n, err)
	}
	return e, logMessage{io.NewSectionReader(lf.f, n.offset+recordHeaderSize+r.envelope, r.message)}, nil
}
