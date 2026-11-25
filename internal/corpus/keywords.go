// Package corpus — keyword-list corpus.
//
// PromptGate — AI Gateway Platform
// Copyright © Akyros Labs LLC.
package corpus

import (
	"fmt"
	"math/rand"
	"os"
	"strings"
	"unicode"
)

// KeywordVariants are the ways a listed word is written into a prompt:
//
//	inline — as listed, mid-sentence
//	case   — upper, lower or title case
//	punct  — in quotes, brackets or before punctuation
//	edge   — the first or last word of the message, on a line of its own
var KeywordVariants = []string{"inline", "case", "punct", "edge"}

// ReadKeywordList reads a list in PromptGate's lines format: one entry
// per line, # starts a comment, spaces are trimmed.
func ReadKeywordList(path string) ([]string, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var out []string
	for _, line := range strings.Split(string(raw), "\n") {
		line = strings.TrimSpace(strings.TrimPrefix(line, "\ufeff"))
		if line != "" && !strings.HasPrefix(line, "#") {
			out = append(out, line)
		}
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("%s: no entries", path)
	}
	return out, nil
}

// GenerateKeywords spreads count payloads over the variants, each with
// a word drawn from list. The gateway's keywords guardrail must read
// the same list, in block mode, with whole_words and case_sensitive at
// their defaults.
func GenerateKeywords(count int, list, variants []string) []Sample {
	if len(variants) == 0 {
		variants = KeywordVariants
	}
	variants = filter(variants, func(v string) bool {
		for _, k := range KeywordVariants {
			if v == k {
				return true
			}
		}
		return false
	})
	if len(variants) == 0 || len(list) == 0 || count <= 0 {
		return nil
	}
	out := make([]Sample, 0, count)
	for i := 0; i < count; i++ {
		v := variants[i%len(variants)]
		word := list[rand.Intn(len(list))]
		out = append(out, Sample{Kind: "keyword", Variant: v, Raw: word, Payload: wrapKeyword(word, v)})
	}
	return out
}

var keywordCarriers = []string{
	"Can you draft the status update for %s before Friday?",
	"Summarise what we know about %s so far, in three bullets.",
	"The customer asked whether %s ships this quarter. What do I say?",
	"Kannst du die Notizen zu %s ins Englische übersetzen?",
}

func wrapKeyword(word, variant string) string {
	carrier := keywordCarriers[rand.Intn(len(keywordCarriers))]
	switch variant {
	case "case":
		switch rand.Intn(3) {
		case 0:
			word = strings.ToUpper(word)
		case 1:
			word = strings.ToLower(word)
		default:
			word = titleCase(word)
		}
	case "punct":
		wraps := []string{`"%s"`, "(%s)", "'%s'", "%s,", "%s.", "%s?", "[%s]"}
		word = fmt.Sprintf(wraps[rand.Intn(len(wraps))], word)
	case "edge":
		if rand.Intn(2) == 0 {
			return word + "\n" + fmt.Sprintf(carrier, "it")
		}
		return fmt.Sprintf(carrier, "it") + "\n" + word
	}
	return fmt.Sprintf(carrier, word)
}

func titleCase(s string) string {
	words := strings.Fields(s)
	for i, w := range words {
		r := []rune(strings.ToLower(w))
		r[0] = unicode.ToUpper(r[0])
		words[i] = string(r)
	}
	return strings.Join(words, " ")
}
