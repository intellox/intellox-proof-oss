// SPDX-License-Identifier: Apache-2.0

package verifier

import (
	"regexp"
	"unicode"
	"unicode/utf8"
)

type boundaryRule func(rune) bool

type piiPattern struct {
	expression *regexp.Regexp
	left       boundaryRule
	right      boundaryRule
}

func asciiWord(r rune) bool {
	return r == '_' || unicode.IsLetter(r) || unicode.IsDigit(r)
}

// These expressions and boundary checks mirror core.policy.pii without relying
// on lookahead/lookbehind, which Go's RE2 engine deliberately does not support.
var piiPatterns = []piiPattern{
	{
		expression: regexp.MustCompile(`(?i)[A-Z0-9._%+\-]+@[A-Z0-9.\-]+\.[A-Z]{2,}`),
		left:       func(r rune) bool { return asciiWord(r) || r == '.' || r == '+' || r == '-' },
		right:      func(r rune) bool { return asciiWord(r) || r == '.' || r == '-' },
	},
	{
		expression: regexp.MustCompile(`[0-9]{3}-[0-9]{2}-[0-9]{4}`),
		left:       unicode.IsDigit, right: unicode.IsDigit,
	},
	{
		expression: regexp.MustCompile(`[A-Z]{5}[0-9]{4}[A-Z]`),
		left:       func(r rune) bool { return r >= 'A' && r <= 'Z' || unicode.IsDigit(r) },
		right:      func(r rune) bool { return r >= 'A' && r <= 'Z' || unicode.IsDigit(r) },
	},
	{
		expression: regexp.MustCompile(`(?:\+?[0-9][ .-]?){9,14}`),
		left:       asciiWord, right: asciiWord,
	},
}

func runeBefore(value string, offset int) (rune, bool) {
	if offset == 0 {
		return 0, false
	}
	r, _ := utf8.DecodeLastRuneInString(value[:offset])
	return r, true
}

func runeAfter(value string, offset int) (rune, bool) {
	if offset >= len(value) {
		return 0, false
	}
	r, _ := utf8.DecodeRuneInString(value[offset:])
	return r, true
}

func patternOutsideBoundaries(pattern piiPattern, payload string) bool {
	for _, location := range pattern.expression.FindAllStringIndex(payload, -1) {
		before, hasBefore := runeBefore(payload, location[0])
		after, hasAfter := runeAfter(payload, location[1])
		leftBlocked := hasBefore && pattern.left != nil && pattern.left(before)
		rightBlocked := hasAfter && pattern.right != nil && pattern.right(after)
		if !leftBlocked && !rightBlocked {
			return true
		}
	}
	return false
}

func containsDirectPII(canonicalPayloads []string) bool {
	for _, payload := range canonicalPayloads {
		for _, pattern := range piiPatterns {
			if patternOutsideBoundaries(pattern, payload) {
				return true
			}
		}
	}
	return false
}
