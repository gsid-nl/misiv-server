// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

// Package bayes tells spam from other mail by what is in it, after somebody said of other
// messages which is which. It counts in how many of each a word was, and combines what the
// words of a message say with the method of Robinson and Fisher.
package bayes

import (
	"math"
	"slices"
)

// Counts is in how many messages something was.
type Counts struct{ Spam, Ham uint32 }

// Enough tells whether a filter learned from enough messages to have an opinion.
func (c Counts) Enough() bool { return c.Spam >= FewestOwnSpam && c.Ham >= FewestOwnHam }

// What Enough asks for.
const FewestOwnSpam, FewestOwnHam = 10, 20

// EnoughOfOthers tells whether a filter learned enough from several people to be of use to others.
func (c Counts) EnoughOfOthers() bool { return c.Spam >= FewestSpam && c.Ham >= FewestHam }

// What EnoughOfOthers asks for.
const FewestSpam, FewestHam = 100, 200

// Seen is in how many messages something was: of those that somebody taught the filter, and of
// those that others did.
type Seen struct{ Own, Others Counts }

// Spam is the score from which a message is taken for spam, and Sure the same for somebody who did
// not teach the filter enough. The scores of most messages are close to 0 or 1.
const Spam, Sure = 0.95, 0.99

// Young is how much less sure a filter has to be of mail from a domain that was registered a
// short while ago: most of those that send mail are new for spam.
const Young = 0.15

const (
	// unknown is how much the first messages with a word weigh against not knowing it.
	unknown = 0.45
	// opinion is how many messages of somebody's own weigh as much as all of others do. What is spam
	// for one is not always spam for another.
	opinion = 5
	// least is how far from 0.5 a word has to be to say something.
	least = 0.1
	// most is how many words count: those that say the most.
	most = 150
	// fewest is how many words have to say something, so that a message with nothing known in
	// it is not judged by one or two.
	fewest = 10
)

// Score gives how sure it is that a message is spam, from 0 to 1. total are all messages that
// were learned, and words the counts of what is in this one; what was never seen before
// may be left out.
func Score(total Seen, words []Seen) float64 {
	var chances []float64
	for _, w := range words {
		others, n := chance(w.Others, total.Others)
		own, k := chance(w.Own, total.Own)
		if n+k == 0 {
			continue
		}
		// It starts with what others say, when they know the word, and then goes to what its owner says.
		start := (unknown*0.5 + n*others) / (unknown + n)
		weight := min(unknown+n, opinion)
		if c := (weight*start + k*own) / (weight + k); math.Abs(c-0.5) >= least {
			chances = append(chances, c)
		}
	}
	if len(chances) < fewest {
		return 0.5
	}
	slices.SortFunc(chances, func(a, b float64) int {
		switch a, b := math.Abs(a-0.5), math.Abs(b-0.5); {
		case a > b:
			return -1
		case a < b:
			return 1
		}
		return 0
	})
	chances = chances[:min(len(chances), most)]
	var spam, ham float64
	for _, chance := range chances {
		spam -= math.Log(1 - chance)
		ham -= math.Log(chance)
	}
	// Each is how likely it is that words without a meaning are as one-sided as these.
	return (1 + tail(ham, len(chances)) - tail(spam, len(chances))) / 2
}

// chance gives how likely it is that a message with a word is spam, and how many there were with it.
func chance(word, total Counts) (spam, messages float64) {
	if total.Spam == 0 || total.Ham == 0 || word.Spam+word.Ham == 0 {
		return 0, 0
	}
	spam = min(float64(word.Spam)/float64(total.Spam), 1)
	ham := min(float64(word.Ham)/float64(total.Ham), 1)
	return spam / (spam + ham), float64(word.Spam + word.Ham)
}

// tail gives the chance that a chi-square variable with 2n degrees of freedom is at least 2m.
func tail(m float64, n int) float64 {
	term := math.Exp(-m)
	sum := term
	for i := 1; i < n; i++ {
		term *= m / float64(i)
		sum += term
	}
	return min(sum, 1)
}
