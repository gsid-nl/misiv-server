// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

package imap

import (
	"fmt"
	"math/rand/v2"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/gsid-nl/misiv-server/internal/store"
)

// mirror is a mail program that keeps a copy of a mailbox, with nothing but what the server
// tells it.
type mirror struct {
	*client
	random *rand.Rand
	// uids are by sequence number, 0 when it does not know the UID yet.
	uids  []uint32
	flags map[uint32][]string
}

var (
	numberLine   = regexp.MustCompile(`^\* (\d+) (EXISTS|EXPUNGE)$`)
	fetchLine    = regexp.MustCompile(`(?s)^\* (\d+) FETCH \((.*)\)$`)
	uidItem      = regexp.MustCompile(`UID (\d+)`)
	flagsItem    = regexp.MustCompile(`FLAGS \(([^)]*)\)`)
	vanishedLine = regexp.MustCompile(`^\* VANISHED (\S+)$`)
)

func (m *mirror) hear(lines []string) {
	for _, line := range lines {
		if found := numberLine.FindStringSubmatch(line); found != nil {
			n, _ := strconv.Atoi(found[1])
			if found[2] == "EXISTS" {
				if n < len(m.uids) {
					m.t.Errorf("%s, with %d messages", line, len(m.uids))
				}
				m.uids = append(m.uids, make([]uint32, n-len(m.uids))...)
				continue
			}
			if n > len(m.uids) {
				m.t.Errorf("%s, with %d messages", line, len(m.uids))
				continue
			}
			delete(m.flags, m.uids[n-1])
			m.uids = slices.Delete(m.uids, n-1, n)
		} else if found := vanishedLine.FindStringSubmatch(line); found != nil {
			p := &parser{c: &conn{}, rest: found[1]}
			for uid := range p.knownUIDs().All() {
				at := m.place(uid)
				if at < 0 {
					m.t.Errorf("%s, with %v", line, m.uids)
					continue
				}
				delete(m.flags, uid)
				m.uids = slices.Delete(m.uids, at, at+1)
			}
		} else if found := fetchLine.FindStringSubmatch(line); found != nil {
			n, _ := strconv.Atoi(found[1])
			if n > len(m.uids) {
				m.t.Errorf("%s, with %d messages", line, len(m.uids))
				continue
			}
			if found := uidItem.FindStringSubmatch(found[2]); found != nil {
				uid, _ := strconv.ParseUint(found[1], 10, 32)
				if known := m.uids[n-1]; known != 0 && known != uint32(uid) {
					m.t.Errorf("%s, and it was %d", line, known)
				}
				m.uids[n-1] = uint32(uid)
			}
			if flags := flagsItem.FindStringSubmatch(found[2]); flags != nil {
				if uid := m.uids[n-1]; uid != 0 { // otherwise it asks for them with the UID
					m.flags[uid] = strings.Fields(flags[1])
				}
			}
		}
	}
}

// place gives where a UID is, or one of the places where it must be when it is not known yet.
func (m *mirror) place(uid uint32) int {
	if at := slices.Index(m.uids, uid); at >= 0 {
		return at
	}
	unknown := -1
	for i, known := range m.uids {
		switch {
		case known == 0:
			unknown = i
		case known > uid:
			return unknown
		default:
			unknown = -1
		}
	}
	return unknown
}

// learn asks for what is new.
func (m *mirror) learn() {
	m.hear(m.ok("NOOP"))
	for i, uid := range m.uids {
		if _, known := m.flags[uid]; !known {
			m.hear(m.ok(fmt.Sprintf("FETCH %d:* (UID FLAGS)", i+1)))
			break
		}
	}
}

// act does something to a few messages.
func (m *mirror) act() {
	if len(m.uids) == 0 || m.random.IntN(8) == 0 {
		m.hear(m.ok("APPEND INBOX {4+}\r\nA: b"))
		return
	}
	first := m.random.IntN(len(m.uids))
	last := min(len(m.uids)-1, first+m.random.IntN(4))
	these := fmt.Sprintf("%d:%d", first+1, last+1)
	if m.random.IntN(2) == 0 && m.uids[first] != 0 && m.uids[last] != 0 {
		these = fmt.Sprintf("%d:%d", m.uids[first], m.uids[last])
		these = "UID " + these
	}
	command := func(name, rest string) string {
		if uids, ok := strings.CutPrefix(these, "UID "); ok {
			return "UID " + name + " " + uids + " " + rest
		}
		return name + " " + these + " " + rest
	}
	switch m.random.IntN(10) {
	case 0, 1:
		m.learn()
	case 2:
		m.hear(m.ok("EXPUNGE"))
	case 3:
		m.hear(m.ok(command("MOVE", "Archive")))
	case 4:
		m.hear(m.ok(command("COPY", "INBOX")))
	case 5:
		m.hear(m.ok(command("FETCH", "(UID BODY[])")))
	case 6:
		m.hear(m.ok(command("SEARCH", "ALL")))
	default:
		sign, flag := []string{"+", "-", ""}[m.random.IntN(3)], []string{`\Seen`, `\Flagged`, `\Deleted`, "$Forwarded", "blue"}[m.random.IntN(5)]
		silent := m.random.IntN(2) == 0
		if silent && !slices.Contains(m.uids[first:last+1], 0) {
			// It does not wait for the answer to show the change.
			for _, uid := range m.uids[first : last+1] {
				flags, known := m.flags[uid]
				if !known {
					continue
				}
				flags = slices.DeleteFunc(slices.Clone(flags), func(f string) bool { return f == flag || sign == "" })
				if sign != "-" {
					flags = append(flags, flag)
				}
				m.flags[uid] = flags
			}
			m.hear(m.ok(command("STORE", sign+"FLAGS.SILENT ("+flag+")")))
			return
		}
		if m.learn(); len(m.uids) > 0 {
			m.hear(m.ok(fmt.Sprintf("STORE 1:* %sFLAGS (%s)", sign, flag)))
		}
	}
}

func (m *mirror) String() string {
	var b strings.Builder
	for _, uid := range m.uids {
		flags := slices.Sorted(slices.Values(m.flags[uid]))
		fmt.Fprintf(&b, "%d %s\n", uid, strings.Join(flags, " "))
	}
	return b.String()
}

// Several programs change the same mailbox, one after the other or all at once, and JMAP does
// too. In the end each of them has to know what there is.
func TestMirrors(t *testing.T) {
	for _, together := range []bool{false, true} {
		t.Run(fmt.Sprintf("together=%v", together), func(t *testing.T) {
			f := newFixture(t, nil)
			for range 10 {
				f.deliver("Subject: Message\n\n")
			}
			var mirrors []*mirror
			for i := range 4 {
				enable := [][]string{nil, {"CONDSTORE"}, {"QRESYNC"}, {"IMAP4rev2"}}[i]
				m := &mirror{client: f.logIn(enable...), random: rand.New(rand.NewPCG(uint64(i), 1)), flags: map[uint32][]string{}}
				m.hear(m.open("INBOX"))
				m.learn()
				mirrors = append(mirrors, m)
			}
			web := func(random *rand.Rand) {
				list, err := f.store.MailboxMessages(f.ctx, f.ada, f.inbox, store.AllUIDs, false, store.WithMessage, 100)
				if err != nil || len(list) == 0 {
					return
				}
				m := list[random.IntN(len(list))]
				if random.IntN(4) == 0 {
					f.store.DestroyMessages(f.ctx, f.ada, []uint64{m.ID})
				} else {
					f.store.ChangeFlags(f.ctx, f.ada, []uint64{m.ID}, store.FlagChange{Add: store.Answered, Remove: store.Seen})
				}
			}
			compare := func() {
				t.Helper()
				fresh := &mirror{client: f.logIn(), flags: map[uint32][]string{}}
				fresh.hear(fresh.open("INBOX"))
				fresh.learn()
				for i, m := range mirrors {
					m.learn()
					if got, want := m.String(), fresh.String(); got != want {
						t.Fatalf("program %d has:\n%sand there is:\n%s", i, got, want)
					}
				}
				fresh.ok("LOGOUT")
			}
			random := rand.New(rand.NewPCG(5, 6))
			for range 12 {
				if together {
					var group sync.WaitGroup
					for _, m := range mirrors {
						group.Go(func() {
							for range 12 {
								m.act()
							}
						})
					}
					for range 5 {
						web(random)
					}
					group.Wait()
				} else {
					for range 40 {
						if random.IntN(6) == 0 {
							web(random)
						} else {
							mirrors[random.IntN(len(mirrors))].act()
						}
					}
				}
				if compare(); t.Failed() {
					return
				}
			}
		})
	}
}
