// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

// Command sink is a mail server that takes every message and throws it away, to measure how
// fast another one delivers. It tells how many it got with HTTP.
package main

import (
	"bufio"
	"bytes"
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"sync/atomic"
	"time"
)

func main() {
	addr := flag.String("addr", "127.0.0.1:2600", "where mail comes in")
	status := flag.String("http", "127.0.0.1:2601", "where it tells how many messages it got")
	delay := flag.Duration("delay", 0, "how long it thinks about every answer, as a server far away does")
	flag.Parse()
	var count, open, most atomic.Int64
	http.HandleFunc("GET /", func(w http.ResponseWriter, r *http.Request) { fmt.Fprintln(w, count.Load()) })
	http.HandleFunc("GET /connections", func(w http.ResponseWriter, r *http.Request) { fmt.Fprintln(w, most.Swap(0)) })
	// To see what a server added, as its signatures.
	http.HandleFunc("GET /last", func(w http.ResponseWriter, r *http.Request) {
		if header := last.Load(); header != nil {
			w.Write(*header)
		}
	})
	go func() { log.Fatal(http.ListenAndServe(*status, nil)) }()
	listener, err := net.Listen("tcp", *addr)
	if err != nil {
		log.Fatal(err)
	}
	for {
		conn, err := listener.Accept()
		if err != nil {
			log.Fatal(err)
		}
		go func() {
			defer conn.Close()
			for n := open.Add(1); n > most.Load(); {
				most.Store(n)
			}
			defer open.Add(-1)
			serve(conn, *delay, &count)
		}()
	}
}

// last is the header of the last message.
var last atomic.Pointer[[]byte]

func serve(conn net.Conn, delay time.Duration, count *atomic.Int64) {
	r, w := bufio.NewReaderSize(conn, 64<<10), bufio.NewWriter(conn)
	answer := func(text string) {
		w.WriteString(text + "\r\n")
		// Answers to commands that came together go together.
		if r.Buffered() == 0 {
			time.Sleep(delay)
			w.Flush()
		}
	}
	answer("220 sink ESMTP")
	for {
		line, err := r.ReadSlice('\n')
		if err != nil {
			return
		}
		switch command := string(bytes.ToUpper(line[:min(4, len(line))])); command {
		case "EHLO":
			answer("250-sink\r\n250-PIPELINING\r\n250-8BITMIME\r\n250 SIZE 100000000")
		case "DATA":
			answer("354 go ahead")
			var header []byte
			inHeader := true
			for {
				line, err := r.ReadSlice('\n')
				if err != nil && err != bufio.ErrBufferFull {
					return
				}
				if string(line) == ".\r\n" {
					break
				}
				if inHeader = inHeader && string(line) != "\r\n"; inHeader && len(header) < 64<<10 {
					header = append(header, line...)
				}
			}
			last.Store(&header)
			count.Add(1)
			answer("250 2.0.0 thrown away")
		case "QUIT":
			answer("221 2.0.0 bye")
			return
		default:
			answer("250 2.0.0 OK")
		}
	}
}
