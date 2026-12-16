// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

// Command spam measures how well the spam filter tells spam from other mail, after it learned
// from a few messages of a collection. It needs two directories with a message in every file,
// such as those of https://spamassassin.apache.org/old/publiccorpus/:
//
//	go run ./bench/spam -spam dir,dir -ham dir,dir
package main

import (
	"bytes"
	"flag"
	"fmt"
	"log"
	"math/rand/v2"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/gsid-nl/misiv-server/internal/bayes"
	"github.com/gsid-nl/misiv-server/internal/message"
)

func main() {
	spamDirs := flag.String("spam", "", "directories with spam, separated by commas")
	hamDirs := flag.String("ham", "", "directories with other mail, separated by commas")
	text := flag.Bool("text", false, "leave the header out, except for the subject and the type")
	show := flag.Int("show", 0, "how many wrong ones to show of the last round")
	flag.Parse()
	spam, ham := read(*spamDirs, *text), read(*hamDirs, *text)
	fmt.Printf("%d spam, %d other\n", len(spam), len(ham))
	for _, size := range [][2]int{{10, 100}, {25, 100}, {50, 100}, {100, 200}, {250, 500}, {700, 1400}} {
		const rounds = 5
		var missed, wrong, unsure, ofSpam, ofHam int
		for round := range rounds {
			random := rand.New(rand.NewPCG(1, uint64(round)))
			for _, list := range [][]mail{spam, ham} {
				random.Shuffle(len(list), func(i, j int) { list[i], list[j] = list[j], list[i] })
			}
			total := bayes.Counts{Spam: uint32(size[0]), Ham: uint32(size[1])}
			known := map[uint64]bayes.Counts{}
			for _, m := range spam[:size[0]] {
				for _, w := range m.words {
					c := known[w]
					c.Spam++
					known[w] = c
				}
			}
			for _, m := range ham[:size[1]] {
				for _, w := range m.words {
					c := known[w]
					c.Ham++
					known[w] = c
				}
			}
			score := func(m mail) float64 {
				counts := make([]bayes.Counts, len(m.words))
				for i, w := range m.words {
					counts[i] = known[w]
				}
				return bayes.Score(total, counts)
			}
			for _, m := range spam[size[0]:] {
				ofSpam++
				if s := score(m); s < bayes.Spam {
					missed++
					if s > 0.5 {
						unsure++
					}
				}
			}
			for _, m := range ham[size[1]:] {
				ofHam++
				if s := score(m); s >= bayes.Spam {
					wrong++
					if round == rounds-1 && size[0] == 700 && *show > 0 {
						*show--
						fmt.Printf("%.4f %s\n", s, m.name)
					}
				}
			}
		}
		fmt.Printf("learned from %3d spam and %4d other: %5.1f%% of the spam found, %.2f%% of the other mail taken for spam\n",
			size[0], size[1], 100-100*float64(missed)/float64(ofSpam), 100*float64(wrong)/float64(ofHam))
	}
}

type mail struct {
	name  string
	words []uint64
}

func read(dirs string, text bool) []mail {
	var list []mail
	var took time.Duration
	words := 0
	for _, dir := range strings.Split(dirs, ",") {
		files, err := os.ReadDir(dir)
		if err != nil {
			log.Fatal(err)
		}
		for _, f := range files {
			if f.Name() == "cmds" {
				continue
			}
			raw, err := os.ReadFile(filepath.Join(dir, f.Name()))
			if err != nil {
				log.Fatal(err)
			}
			if bytes.HasPrefix(raw, []byte("From ")) {
				_, raw, _ = bytes.Cut(raw, []byte("\n"))
			}
			var b bytes.Buffer
			if err := message.Normalize(&b, bytes.NewReader(raw)); err != nil {
				log.Fatal(err)
			}
			if text {
				b = withoutHeader(b.Bytes())
			}
			start := time.Now()
			content, err := message.Parse(bytes.NewReader(b.Bytes()))
			if err != nil {
				log.Fatal(err)
			}
			m := mail{name: filepath.Join(dir, f.Name())}
			if m.words, err = bayes.Words(content, bytes.NewReader(b.Bytes())); err != nil {
				log.Fatal(err)
			}
			took += time.Since(start)
			words += len(m.words)
			list = append(list, m)
		}
	}
	fmt.Printf("%d messages read, %v and %d words each\n", len(list), (took / time.Duration(len(list))).Round(time.Microsecond), words/len(list))
	return list
}

func withoutHeader(raw []byte) (b bytes.Buffer) {
	header, size, err := message.ReadHeader(bytes.NewReader(raw))
	if err != nil {
		b.Write(raw)
		return b
	}
	for _, f := range header {
		if name := strings.ToLower(f.Name); name == "subject" || strings.HasPrefix(name, "content-") {
			b.Write(f.Raw)
		}
	}
	b.WriteString("\r\n")
	b.Write(raw[size:])
	return b
}
