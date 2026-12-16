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
func (c Counts) Enough() bool { return c.Spam >= 10 && c.Ham >= 20 }

// Spam is the score from which a message is taken for spam. The scores of most messages are
// close to 0 or 1.
const Spam = 0.95

const (
	// unknown is how much the first messages with a word weigh against not knowing it.
	unknown = 0.45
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
func Score(total Counts, words []Counts) float64 {
	if total.Spam == 0 || total.Ham == 0 {
		return 0.5
	}
	var chances []float64
	for _, w := range words {
		n := float64(w.Spam + w.Ham)
		if n == 0 {
			continue
		}
		spam := min(float64(w.Spam)/float64(total.Spam), 1)
		ham := min(float64(w.Ham)/float64(total.Ham), 1)
		chance := (unknown*0.5 + n*spam/(spam+ham)) / (unknown + n)
		if math.Abs(chance-0.5) >= least {
			chances = append(chances, chance)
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
