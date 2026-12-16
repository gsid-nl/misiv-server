// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

// Command load sends messages to a mail server as fast as it takes them and prints how
// many that was and how long each took, from MAIL to the answer after the content.
package main

import (
	"bufio"
	"crypto/rand"
	"encoding/base64"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/gsid-nl/misiv-server/bench/words"
)

func main() {
	addr := flag.String("addr", "127.0.0.1:25", "the server")
	connections := flag.Int("c", 10, "connections at one time")
	count := flag.Int("n", 1000, "messages")
	size := flag.Int("size", 4096, "bytes of a message")
	recipients := flag.Int("rcpt", 1, "recipients of a message")
	users := flag.Int("users", 100, "the recipients are u0 to u99")
	from := flag.String("from", "load@bench.invalid", "who sends")
	domain := flag.String("domain", "example.com", "the domain of the recipients")
	login := flag.String("login", "", "the password to log in with, for the address in -from")
	asWords := flag.Bool("words", false, "every message has a text of its own, of words, to search in")
	maildir := flag.String("maildir", "", "do not send the messages, but put them in this directory")
	flush := flag.String("flush", "", "only measure how long the disk of this directory takes to make 4 KB safe")
	flag.Parse()
	if *flush != "" {
		fmt.Printf("%v\n", flushTime(*flush))
		return
	}

	body := text(*size)
	content := func(n int) []byte {
		if *asWords {
			return append(header(*from, n), words.Text(n, *size)...)
		}
		return append(header(*from, n), body...)
	}
	if *maildir != "" {
		fill(*maildir, *count, content)
		return
	}
	var next atomic.Int64
	times := make([][]time.Duration, *connections)
	var wg sync.WaitGroup
	start := time.Now()
	for c := range *connections {
		wg.Go(func() {
			conn, err := net.Dial("tcp", *addr)
			if err != nil {
				log.Fatal(err)
			}
			defer conn.Close()
			s := &session{w: conn, r: bufio.NewReader(conn)}
			s.expect("220")
			s.do("EHLO load.bench.invalid\r\n", "250")
			if *login != "" {
				s.do("AUTH PLAIN "+base64.StdEncoding.EncodeToString([]byte("\x00"+*from+"\x00"+*login))+"\r\n", "235")
			}
			for {
				n := int(next.Add(1)) - 1
				if n >= *count {
					// Saying goodbye takes Exim 200 ms, and that is not what is measured.
					io.WriteString(conn, "QUIT\r\n")
					return
				}
				message := append(content(n), ".\r\n"...)
				began := time.Now()
				s.do("MAIL FROM:<"+*from+">\r\n", "250")
				for r := range *recipients {
					s.do(fmt.Sprintf("RCPT TO:<u%d@%s>\r\n", (n+r)%*users, *domain), "250")
				}
				s.do("DATA\r\n", "354")
				s.do(string(message), "250")
				times[c] = append(times[c], time.Since(began))
			}
		})
	}
	wg.Wait()
	total := time.Since(start)
	all := slices.Concat(times...)
	slices.Sort(all)
	at := func(p float64) time.Duration {
		return all[min(len(all)-1, int(p*float64(len(all))))].Round(10 * time.Microsecond)
	}
	fmt.Printf("%d messages in %.2fs: %.0f/s, p50 %v, p99 %v, max %v\n",
		len(all), total.Seconds(), float64(len(all))/total.Seconds(), at(0.5), at(0.99), at(1))
}

// flushTime tells how fast the disk is now. Other programs, and the disk itself, can make it
// twice as slow from one minute to the next, and then results cannot be compared.
func flushTime(dir string) time.Duration {
	f, err := os.CreateTemp(dir, "flush-")
	if err != nil {
		log.Fatal(err)
	}
	defer os.Remove(f.Name())
	defer f.Close()
	times := make([]time.Duration, 100)
	for i := range times {
		began := time.Now()
		if _, err := f.Write(make([]byte, 4096)); err != nil {
			log.Fatal(err)
		}
		if err := f.Sync(); err != nil {
			log.Fatal(err)
		}
		times[i] = time.Since(began)
	}
	slices.Sort(times)
	return times[len(times)/2].Round(10 * time.Microsecond)
}

// header makes a header that no other message has, so no two messages are the same.
func header(from string, n int) []byte {
	return fmt.Appendf(nil, "From: Load <%s>\r\nTo: list@example.com\r\nSubject: message %d\r\nMessage-ID: <%d.%s@bench.invalid>\r\nDate: %s\r\n\r\n",
		from, n, n, rand.Text(), time.Now().Format(time.RFC1123Z))
}

// text makes the body, as an attachment looks. It is the same for all messages: making it
// every time takes longer than receiving it.
func text(size int) []byte {
	var b []byte
	line := make([]byte, 57)
	for len(b) < size {
		rand.Read(line)
		b = append(base64.StdEncoding.AppendEncode(b, line), "\r\n"...)
	}
	return b
}

// fill puts messages in a directory of Dovecot, where another server would get them one by one.
func fill(dir string, count int, content func(n int) []byte) {
	for _, name := range []string{"new", "cur", "tmp"} {
		if err := os.MkdirAll(filepath.Join(dir, name), 0o700); err != nil {
			log.Fatal(err)
		}
	}
	var files sync.WaitGroup
	for worker := range 8 {
		files.Go(func() {
			for n := worker; n < count; n += 8 {
				if err := os.WriteFile(filepath.Join(dir, "new", fmt.Sprintf("%d.M1P1.bench", 1765000000+n)), content(n), 0o600); err != nil {
					log.Fatal(err)
				}
			}
		})
	}
	files.Wait()
}

type session struct {
	w net.Conn
	r *bufio.Reader
}

func (s *session) do(send, want string) {
	if _, err := io.WriteString(s.w, send); err != nil {
		log.Fatal(err)
	}
	s.expect(want)
}

func (s *session) expect(want string) {
	for {
		line, err := s.r.ReadString('\n')
		if err != nil {
			log.Fatal(err)
		}
		if !strings.HasPrefix(line, want) {
			log.Fatalf("got %q, want %s", line, want)
		}
		if len(line) > 3 && line[3] == ' ' {
			return
		}
	}
}
