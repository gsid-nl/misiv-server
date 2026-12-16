// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

// Command read measures how fast a mail client can read a large mailbox, over JMAP from
// this server or over IMAP from another, and prints how long each step takes. The mailbox
// is the inbox of u0@example.com, filled by bench/load.
package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log"
	"math/rand/v2"
	"net"
	"net/http"
	"os/exec"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/gsid-nl/misiv-server/bench/words"
)

// client does the steps. Every step reads its whole answer.
type client interface {
	// list opens the inbox and gets the 50 messages that come after the newest skip.
	list(skip int)
	// search finds the messages with a word in the subject.
	search(word string)
	// searchText finds the messages with a text in the body, and tells how many.
	searchText(text string) int
	// read gets the text of a message, counted from the newest.
	read(n int)
	// news asks what changed since the last time.
	news()
	// flag marks the newest n messages as read, or as not read.
	flag(n int, read bool)
}

func main() {
	jmapURL := flag.String("jmap", "", "measure JMAP at this URL")
	imapAddr := flag.String("imap", "", "measure IMAP at this address")
	password := flag.String("password", "testtest", "of u0@example.com")
	count := flag.Int("n", 100_000, "messages in the mailbox")
	write := flag.Bool("write", true, "also change flags")
	idle := flag.Int("idle", 0, "instead of that, hold this many connections of IMAP in IDLE, of u0 to u99")
	show := flag.String("show", "", "a command to run while they are")
	flag.Parse()
	if *idle > 0 {
		waitTogether(*imapAddr, *password, *idle, *show)
		return
	}
	connect := func() client {
		if *jmapURL != "" {
			return newJMAP(*jmapURL, *password)
		}
		return newIMAP(*imapAddr, *password)
	}

	began := time.Now()
	c := connect()
	c.list(0)
	fmt.Printf("%-44s %v\n", "log in and open the inbox, the first time:", time.Since(began).Round(10*time.Microsecond))
	step := func(name string, times int, do func(c client, i int)) {
		all := make([]time.Duration, times)
		for i := range all {
			began := time.Now()
			do(c, i)
			all[i] = time.Since(began)
		}
		slices.Sort(all)
		fmt.Printf("%-44s p50 %v, max %v\n", name+":", all[times/2].Round(10*time.Microsecond), all[times-1].Round(10*time.Microsecond))
	}
	step("open the inbox and list the newest 50", 50, func(c client, _ int) { c.list(0) })
	step("list 50 halfway", 20, func(c client, i int) { c.list(*count/2 + 50*i) })
	step("read a message", 200, func(c client, _ int) { c.read(rand.IntN(*count)) })
	step("search the subjects", 10, func(c client, i int) { c.search(strconv.Itoa(*count - 1000 + i)) })
	if c, ok := c.(*imap); ok {
		// What a program does that keeps a copy of the mailbox.
		some := func() string { first := 1 + rand.IntN(*count-5000); return fmt.Sprintf("%d:%d", first, first+4999) }
		step("get the flags of all messages", 10, func(client, int) { c.do("UID FETCH 1:* (FLAGS)") })
		step("get the headers of 5000, the first time", 1, func(client, int) { c.headers("1:5000") })
		step("get the headers of 5000 again", 10, func(client, int) { c.headers("1:5000") })
		step("search what is not read", 10, func(client, int) { c.do("SEARCH UNSEEN") })
		// As webmail does. The first time another server can have to read the messages for it.
		for _, sorting := range [][2]string{{"sort by date", "SORT (REVERSE DATE)"}, {"sort by subject", "SORT (SUBJECT)"}, {"put in threads", "THREAD REFERENCES"}} {
			command := "UID " + sorting[1] + " UTF-8 ALL"
			step(sorting[0]+", the first time", 1, func(client, int) { c.do(command) })
			step(sorting[0]+" again", 10, func(client, int) { c.do(command) })
		}
		step("search the text of 5000", 10, func(client, int) { c.do("SEARCH " + some() + " BODY nowhere") })
	}
	// Two words that follow each other in a message: any, which are mostly common ones, and two that
	// somebody would look for.
	common := map[string]bool{}
	for i := range 200 {
		common[words.Word(i)] = true
	}
	var any, two string
	for n := *count / 2; two == ""; n++ {
		text := strings.Fields(words.Text(n, 1000))
		any = text[4] + " " + text[5]
		for i := range len(text) - 2 {
			if !common[text[i]] && !common[text[i+1]] {
				two = text[i] + " " + text[i+1]
			}
		}
	}
	for _, search := range [][2]string{{"a rare word", words.Word(30000)}, {"a common word", words.Word(20)}, {"a part of a word", words.Word(5000)[1:]}, {"two words", two}, {"two common words", any}} {
		found := 0
		step("search all texts for "+search[0], 5, func(c client, _ int) { found = c.searchText(search[1]) })
		fmt.Printf("%-44s %d messages\n", "", found)
	}
	step("ask for news", 200, func(c client, _ int) { c.news() })
	if *write {
		step("mark one as read", 50, func(c client, i int) { c.flag(1, i%2 == 0) })
		step("mark 500 as read", 10, func(c client, i int) { c.flag(500, i%2 == 0) })
	}

	parallel := func(name string, clients, times int, do func(c client, i int)) {
		connected := make([]client, clients)
		var ready sync.WaitGroup
		for i := range connected {
			ready.Go(func() { connected[i] = connect(); connected[i].list(0) })
		}
		ready.Wait()
		began := time.Now()
		var done sync.WaitGroup
		for _, c := range connected {
			done.Go(func() {
				for i := range times {
					do(c, i)
				}
			})
		}
		done.Wait()
		fmt.Printf("%-44s %.0f/s\n", fmt.Sprintf("%s, %d clients:", name, clients), float64(clients*times)/time.Since(began).Seconds())
	}
	parallel("open the inbox", 8, 50, func(c client, _ int) { c.list(0) })
	parallel("read a message", 8, 5000, func(c client, _ int) { c.read(rand.IntN(*count)) })
}

type jmap struct {
	url, password string
	http          *http.Client
	account       string
	inbox, state  string
}

func newJMAP(url, password string) *jmap {
	// One connection for each client, as browsers and telephones have.
	c := &jmap{url: url, password: password, http: &http.Client{Transport: &http.Transport{MaxIdleConnsPerHost: 1}}}
	var session struct{ PrimaryAccounts map[string]string }
	if err := json.Unmarshal(c.do("GET", "/.well-known/jmap", nil), &session); err != nil {
		log.Fatal(err)
	}
	c.account = session.PrimaryAccounts["urn:ietf:params:jmap:mail"]
	var mailboxes struct {
		List []struct{ ID, Role string }
	}
	c.call(&mailboxes, 0, "Mailbox/get", `"ids": null`)
	for _, m := range mailboxes.List {
		if m.Role == "inbox" {
			c.inbox = m.ID
		}
	}
	return c
}

func (c *jmap) do(method, path string, body []byte) []byte {
	r, err := http.NewRequest(method, c.url+path, bytes.NewReader(body))
	if err != nil {
		log.Fatal(err)
	}
	r.SetBasicAuth("u0@example.com", c.password)
	r.Header.Set("Content-Type", "application/json")
	res, err := c.http.Do(r)
	if err != nil {
		log.Fatal(err)
	}
	defer res.Body.Close()
	answer, err := io.ReadAll(res.Body)
	if err != nil || res.StatusCode != 200 {
		log.Fatal(res.Status, err, string(answer))
	}
	return answer
}

// call does methods, each a name and its arguments, and reads the answer of one of them.
func (c *jmap) call(into any, which int, calls ...string) {
	var list []string
	for i := 0; i < len(calls); i += 2 {
		list = append(list, fmt.Sprintf(`["%s", {"accountId": "%s", %s}, "%d"]`, calls[i], c.account, calls[i+1], i/2))
	}
	answer := c.do("POST", "/jmap/api", []byte(`{"using": ["urn:ietf:params:jmap:core", "urn:ietf:params:jmap:mail"], "methodCalls": [`+strings.Join(list, ",")+`]}`))
	var parsed struct{ MethodResponses [][3]json.RawMessage }
	if err := json.Unmarshal(answer, &parsed); err != nil {
		log.Fatal(err)
	}
	for _, r := range parsed.MethodResponses {
		if string(r[0]) == `"error"` {
			log.Fatal(string(answer))
		}
	}
	if err := json.Unmarshal(parsed.MethodResponses[which][1], into); err != nil {
		log.Fatal(err)
	}
}

func (c *jmap) query(position, limit int) string {
	return fmt.Sprintf(`"filter": {"inMailbox": "%s"}, "sort": [{"property": "receivedAt", "isAscending": false}], "position": %d, "limit": %d`, c.inbox, position, limit)
}

func (c *jmap) list(skip int) {
	var answer struct {
		State string
		List  []any
	}
	c.call(&answer, 2, "Mailbox/get", `"ids": null`, "Email/query", c.query(skip, 50), "Email/get",
		`"#ids": {"resultOf": "1", "name": "Email/query", "path": "/ids"}, "properties": ["threadId", "mailboxIds", "keywords", "size", "receivedAt", "from", "to", "subject", "sentAt", "hasAttachment", "preview"]`)
	if len(answer.List) != 50 {
		log.Fatalf("%d messages", len(answer.List))
	}
	c.state = answer.State
}

func (c *jmap) search(word string) {
	var answer struct{ IDs []string }
	c.call(&answer, 0, "Email/query", fmt.Sprintf(`"filter": {"inMailbox": "%s", "subject": "%s"}, "limit": 50`, c.inbox, word))
	if len(answer.IDs) != 1 {
		log.Fatalf("found %d", len(answer.IDs))
	}
}

func (c *jmap) searchText(text string) int {
	var answer struct{ Total int }
	c.call(&answer, 0, "Email/query", fmt.Sprintf(`"filter": {"inMailbox": "%s", "body": "\"%s\""}, "limit": 50, "calculateTotal": true`, c.inbox, text))
	return answer.Total
}

func (c *jmap) read(n int) {
	var answer struct{ List []any }
	c.call(&answer, 0, "Email/get", fmt.Sprintf(`"ids": ["m%d"], "fetchTextBodyValues": true, "fetchHTMLBodyValues": true`, n+1))
	if len(answer.List) != 1 {
		log.Fatal("no message")
	}
}

func (c *jmap) news() {
	var answer struct{ NewState string }
	c.call(&answer, 0, "Email/changes", fmt.Sprintf(`"sinceState": "%s"`, c.state), "Mailbox/changes", fmt.Sprintf(`"sinceState": "%s"`, c.state))
	c.state = answer.NewState
}

func (c *jmap) flag(n int, read bool) {
	var found struct{ IDs []string }
	c.call(&found, 0, "Email/query", c.query(0, n))
	value := "null"
	if read {
		value = "true"
	}
	var updates []string
	for _, id := range found.IDs {
		updates = append(updates, fmt.Sprintf(`"%s": {"keywords/$seen": %s}`, id, value))
	}
	var answer struct{ Updated map[string]any }
	c.call(&answer, 0, "Email/set", `"update": {`+strings.Join(updates, ",")+`}`)
	if len(answer.Updated) != n {
		log.Fatalf("%d changed", len(answer.Updated))
	}
}

type imap struct {
	conn  net.Conn
	r     *bufio.Reader
	tag   int
	count int
}

func newIMAP(addr, password string) *imap { return newIMAPOf("u0@example.com", addr, password) }

func newIMAPOf(user, addr, password string) *imap {
	conn, err := net.Dial("tcp", addr)
	if err != nil {
		log.Fatal(err)
	}
	c := &imap{conn: conn, r: bufio.NewReaderSize(conn, 64<<10)}
	if _, err := c.r.ReadString('\n'); err != nil {
		log.Fatal(err)
	}
	c.do("LOGIN " + user + " " + password)
	return c
}

// do sends a command and gives the lines of the answer, without literals.
func (c *imap) do(command string) []string {
	c.tag++
	tag := fmt.Sprintf("a%d ", c.tag)
	if _, err := io.WriteString(c.conn, tag+command+"\r\n"); err != nil {
		log.Fatal(err)
	}
	var lines []string
	for {
		line, err := c.r.ReadString('\n')
		if err != nil {
			log.Fatal(err)
		}
		if strings.HasSuffix(line, "}\r\n") {
			size, err := strconv.Atoi(line[strings.LastIndexByte(line, '{')+1 : len(line)-3])
			if err == nil {
				if _, err := c.r.Discard(size); err != nil {
					log.Fatal(err)
				}
			}
		}
		if rest, ok := strings.CutPrefix(line, tag); ok {
			if !strings.HasPrefix(rest, "OK") {
				log.Fatalf("%s: %s", command, rest)
			}
			return lines
		}
		lines = append(lines, line)
	}
}

func (c *imap) list(skip int) {
	for _, line := range c.do("SELECT INBOX") {
		var n int
		if _, err := fmt.Sscanf(line, "* %d EXISTS", &n); err == nil {
			c.count = n
		}
	}
	c.do("STATUS INBOX (MESSAGES UNSEEN)")
	c.do(fmt.Sprintf("FETCH %d:%d (UID FLAGS INTERNALDATE RFC822.SIZE ENVELOPE BODYSTRUCTURE BODY.PEEK[TEXT]<0.256>)", c.count-skip-49, c.count-skip))
}

func (c *imap) search(word string) {
	if lines := c.do(`SEARCH SUBJECT "` + word + `"`); len(lines) != 1 || len(strings.Fields(lines[0])) != 3 {
		log.Fatalf("found %q", lines)
	}
}

func (c *imap) searchText(text string) int {
	return len(strings.Fields(c.do(fmt.Sprintf("UID SEARCH BODY %q", text))[0])) - 2
}

func (c *imap) read(n int) { c.do(fmt.Sprintf("FETCH %d (FLAGS BODY.PEEK[])", c.count-n)) }

func (c *imap) news() { c.do("NOOP") }

func (c *imap) flag(n int, read bool) {
	sign := "-"
	if read {
		sign = "+"
	}
	c.do(fmt.Sprintf(`STORE %d:%d %sFLAGS (\Seen)`, c.count-n+1, c.count, sign))
}

func (c *imap) headers(messages string) {
	c.do("FETCH " + messages + " (UID FLAGS RFC822.SIZE INTERNALDATE BODY.PEEK[HEADER.FIELDS (DATE FROM TO CC SUBJECT MESSAGE-ID REFERENCES CONTENT-TYPE)])")
}

// waitTogether opens connections that all wait in IDLE, runs a command, and then measures how
// long it takes until they hear of a new message.
func waitTogether(addr, password string, count int, show string) {
	const users = 100
	connected := make([]*imap, count)
	began := time.Now()
	var ready sync.WaitGroup
	for worker := range 50 {
		ready.Go(func() {
			for i := worker; i < count; i += 50 {
				c := newIMAPOf(fmt.Sprintf("u%d@example.com", i%users), addr, password)
				c.do("SELECT INBOX")
				if _, err := io.WriteString(c.conn, "i IDLE\r\n"); err != nil {
					log.Fatal(err)
				}
				if line, err := c.r.ReadString('\n'); err != nil || line[0] != '+' {
					log.Fatal(line, err)
				}
				connected[i] = c
			}
		})
	}
	ready.Wait()
	fmt.Printf("%d connections in IDLE after %v\n", count, time.Since(began).Round(time.Millisecond))
	if show != "" {
		time.Sleep(3 * time.Second)
		out, err := exec.Command("sh", "-c", show).CombinedOutput()
		fmt.Print(string(out))
		if err != nil {
			log.Fatal(err)
		}
	}
	var heard sync.WaitGroup
	late := make([]time.Duration, count)
	c := newIMAPOf("u0@example.com", addr, password)
	told := 0
	began = time.Now()
	for i := 0; i < count; i += users {
		told++
		heard.Go(func() {
			for {
				line, err := connected[i].r.ReadString('\n')
				if err != nil {
					log.Fatal(err)
				}
				if strings.HasSuffix(line, " EXISTS\r\n") {
					late[i] = time.Since(began)
					return
				}
			}
		})
	}
	const text = "Subject: News\r\n\r\nNews\r\n"
	c.do(fmt.Sprintf("APPEND INBOX {%d+}\r\n%s", len(text), text))
	heard.Wait()
	slices.Sort(late)
	fmt.Printf("%d connections of one account heard of a new message within %v\n", told, late[count-1].Round(10*time.Microsecond))
}
