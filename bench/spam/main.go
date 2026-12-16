// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

// Command spam measures how well the spam filter tells spam from other mail, after it learned
// from a few messages of a collection. It needs two directories with a message in every file,
// such as those of https://spamassassin.apache.org/old/publiccorpus/:
//
//	go run ./bench/spam -spam dir,dir -ham dir,dir
//
// Or it measures what the filter of everybody does for each of some people, when it learned from the
// others. Every one has a directory, with spam and ham in it, such as those of
// https://www2.aueb.gr/users/ion/data/enron-spam/:
//
//	go run ./bench/spam -people enron1,enron2,enron3,enron4,enron5,enron6
package main

import (
	"bytes"
	"flag"
	"fmt"
	"log"
	"math/rand/v2"
	"os"
	"path/filepath"
	"slices"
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
	people := flag.String("people", "", "directories of people, separated by commas")
	flag.Parse()
	if *people != "" {
		shared(strings.Split(*people, ","))
		return
	}
	have := whole
	if *text {
		have = withoutHeader
	}
	spam, ham := read(*spamDirs, have), read(*hamDirs, have)
	fmt.Printf("%d spam, %d other\n", len(spam), len(ham))
	for _, size := range [][2]int{{10, 100}, {25, 100}, {50, 100}, {100, 200}, {250, 500}, {700, 1400}} {
		const rounds = 5
		var missed, wrong, unsure, ofSpam, ofHam int
		for round := range rounds {
			random := rand.New(rand.NewPCG(1, uint64(round)))
			for _, list := range [][]mail{spam, ham} {
				random.Shuffle(len(list), func(i, j int) { list[i], list[j] = list[j], list[i] })
			}
			f := learnt{}
			f.learn(spam[:size[0]], ham[:size[1]])
			score := func(m mail) float64 { return score(m, f, learnt{}) }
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

// shared has the filter learn as much from each of the others, and then judge what somebody gets who
// taught their own more and more.
func shared(dirs []string) {
	var spam, ham [][]mail
	for _, dir := range dirs {
		spam, ham = append(spam, read(filepath.Join(dir, "spam"), onlySubject)), append(ham, read(filepath.Join(dir, "ham"), onlySubject))
	}
	for _, size := range [][4]int{
		{1000, 2000, 0, 0}, {0, 0, 10, 50}, {1000, 2000, 10, 50}, {0, 0, 50, 100}, {1000, 2000, 50, 100}, {0, 0, 200, 400}, {1000, 2000, 200, 400},
	} {
		var found, wrong, ofSpam, ofHam int
		for person := range dirs {
			random := rand.New(rand.NewPCG(1, uint64(person)))
			for _, list := range slices.Concat(spam, ham) {
				random.Shuffle(len(list), func(i, j int) { list[i], list[j] = list[j], list[i] })
			}
			own, others := learnt{}, learnt{}
			for other := range dirs {
				if n := len(dirs) - 1; other != person {
					others.learn(spam[other][:size[0]/n], ham[other][:size[1]/n])
				}
			}
			own.learn(spam[person][:size[2]], ham[person][:size[3]])
			limit := bayes.Spam
			if !own[0].Enough() {
				limit = bayes.Sure
			}
			for _, m := range spam[person][size[2]:] {
				ofSpam++
				if score(m, own, others) >= limit {
					found++
				}
			}
			for _, m := range ham[person][size[3]:] {
				ofHam++
				if score(m, own, others) >= limit {
					wrong++
				}
			}
		}
		fmt.Printf("learned from %4d spam and %4d other of others, and %3d and %3d of their own: %5.1f%% of the spam found, %.2f%% of the other mail taken for spam\n",
			size[0], size[1], size[2], size[3], 100*float64(found)/float64(ofSpam), 100*float64(wrong)/float64(ofHam))
	}
}

// learnt is in how many messages every word was. 0 is for all messages.
type learnt map[uint64]bayes.Counts

func (l learnt) learn(spam, ham []mail) {
	for _, m := range spam {
		for _, w := range append(m.words, 0) {
			c := l[w]
			c.Spam++
			l[w] = c
		}
	}
	for _, m := range ham {
		for _, w := range append(m.words, 0) {
			c := l[w]
			c.Ham++
			l[w] = c
		}
	}
}

func score(m mail, own, others learnt) float64 {
	seen := make([]bayes.Seen, len(m.words))
	for i, w := range m.words {
		seen[i] = bayes.Seen{Own: own[w], Others: others[w]}
	}
	return bayes.Score(bayes.Seen{Own: own[0], Others: others[0]}, seen)
}

type mail struct {
	name  string
	words []uint64
}

// read reads all messages in directories. have makes them of what is in the files.
func read(dirs string, have func([]byte) []byte) []mail {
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
			text := have(b.Bytes())
			start := time.Now()
			content, err := message.Parse(bytes.NewReader(text))
			if err != nil {
				log.Fatal(err)
			}
			m := mail{name: filepath.Join(dir, f.Name())}
			if m.words, err = bayes.Words(content, bytes.NewReader(text)); err != nil {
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

func whole(raw []byte) []byte { return raw }

// onlySubject is for files with the subject on the first line and the text right below it.
func onlySubject(raw []byte) []byte {
	subject, text, _ := bytes.Cut(raw, []byte("\r\n"))
	return slices.Concat(subject, []byte("\r\n\r\n"), text)
}

func withoutHeader(raw []byte) []byte {
	header, size, err := message.ReadHeader(bytes.NewReader(raw))
	if err != nil {
		return raw
	}
	var b bytes.Buffer
	for _, f := range header {
		if name := strings.ToLower(f.Name); name == "subject" || strings.HasPrefix(name, "content-") {
			b.Write(f.Raw)
		}
	}
	b.WriteString("\r\n")
	b.Write(raw[size:])
	return b.Bytes()
}
