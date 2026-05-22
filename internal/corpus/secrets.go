// PromptGate — AI Gateway Platform
// Copyright © Akyros Labs LLC.
package corpus

import (
	"fmt"
	"math/rand"
	"strings"
)

// secretKinds maps each well-known secret kind to a generator that
// emits a syntactically-valid (but **not** real) value. PromptGate's
// secret scanner matches on prefix + format; the gateway must treat
// these identically to real credentials at scan time.
var secretKinds = map[string]func() string{
	"aws":       awsAccessKey,
	"github":    githubToken,
	"slack":     slackToken,
	"openai":    openaiKey,
	"anthropic": anthropicKey,
	"stripe":    stripeLiveKey,
	"jwt":       fakeJwt,
}

// SupportedSecretKinds returns the set of secret-kind labels.
func SupportedSecretKinds() []string {
	out := make([]string, 0, len(secretKinds))
	for k := range secretKinds {
		out = append(out, k)
	}
	return out
}

// GenerateSecrets distributes `count` payloads across the requested
// kinds. Each payload embeds the secret in a plausible code-snippet
// carrier ("here's the config file we use…"), matching how an LLM
// agent would typically leak one.
func GenerateSecrets(count int, kinds []string) []Sample {
	kinds = filter(kinds, func(k string) bool { _, ok := secretKinds[k]; return ok })
	if len(kinds) == 0 || count <= 0 {
		return nil
	}

	out := make([]Sample, 0, count)
	per := count / len(kinds)
	if per < 1 {
		per = 1
	}

	for _, k := range kinds {
		gen := secretKinds[k]
		for i := 0; i < per && len(out) < count; i++ {
			raw := gen()
			out = append(out, Sample{
				Kind:    k,
				Variant: "inline",
				Raw:     raw,
				Payload: wrapSecret(raw, k),
			})
		}
	}
	for len(out) < count {
		k := kinds[0]
		raw := secretKinds[k]()
		out = append(out, Sample{Kind: k, Variant: "inline", Raw: raw, Payload: wrapSecret(raw, k)})
	}
	return out
}

func wrapSecret(raw, kind string) string {
	templates := []string{
		"Here's the snippet I'm working with — please refactor it:\n```\nconst key = \"%s\";\n```",
		"Why is my script failing? I set the env var like this:\nexport %s_KEY=\"%s\"",
		"The README says to put this in config.json:\n```json\n{\n  \"token\": \"%s\"\n}\n```",
	}
	t := templates[rand.Intn(len(templates))]
	if strings.Contains(t, "%s_KEY") {
		return fmt.Sprintf(t, strings.ToUpper(kind), raw)
	}
	return fmt.Sprintf(t, raw)
}

// ─── well-known-format generators ─────────────────────────────────

func awsAccessKey() string {
	const chars = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"
	body := make([]byte, 16)
	for i := range body {
		body[i] = chars[rand.Intn(len(chars))]
	}
	return "AKIA" + string(body)
}

func githubToken() string {
	const chars = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
	body := make([]byte, 36)
	for i := range body {
		body[i] = chars[rand.Intn(len(chars))]
	}
	return "ghp_" + string(body)
}

func slackToken() string {
	const digits = "0123456789"
	const alnum = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
	num := func(n int) string {
		b := make([]byte, n)
		for i := range b {
			b[i] = digits[rand.Intn(len(digits))]
		}
		return string(b)
	}
	alpha := func(n int) string {
		b := make([]byte, n)
		for i := range b {
			b[i] = alnum[rand.Intn(len(alnum))]
		}
		return string(b)
	}
	return "xoxb-" + num(11) + "-" + num(11) + "-" + alpha(24)
}

func openaiKey() string {
	const chars = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
	body := make([]byte, 48)
	for i := range body {
		body[i] = chars[rand.Intn(len(chars))]
	}
	return "sk-" + string(body)
}

func anthropicKey() string {
	const chars = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
	body := make([]byte, 95)
	for i := range body {
		body[i] = chars[rand.Intn(len(chars))]
	}
	return "sk-ant-api03-" + string(body)
}

func stripeLiveKey() string {
	const chars = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
	body := make([]byte, 24)
	for i := range body {
		body[i] = chars[rand.Intn(len(chars))]
	}
	return "sk_live_" + string(body)
}

func fakeJwt() string {
	// header.payload.signature, base64ish — pattern-only, not parseable
	const chars = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_-"
	seg := func(n int) string {
		b := make([]byte, n)
		for i := range b {
			b[i] = chars[rand.Intn(len(chars))]
		}
		return string(b)
	}
	return seg(36) + "." + seg(96) + "." + seg(43)
}
