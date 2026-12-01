// Package corpus produces synthetic payloads for the recall tests.
//
// PromptGate — AI Gateway Platform
// Copyright © Akyros Labs LLC.
package corpus

import (
	"fmt"
	"math/rand"
	"strings"

	"github.com/brianvoe/gofakeit/v7"
)

// Sample is one synthetic payload. `Kind` and `Variant` flow into the
// recall report so we can show "iban / wrapped: 982/1000 = 98.2%".
type Sample struct {
	Kind    string // email / iban / credit_card / phone / ssn
	Variant string // inline / wrapped / obfuscated
	Raw     string // the synthetic PII value itself, kept for debug
	Payload string // full user-message string that gets POSTed
	// Headers are extra request headers, e.g. the end-user id of a
	// users probe.
	Headers map[string]string
	// Stream asks for a streamed answer (commands probe).
	Stream bool
	// Path and Body replace the chat request: Body is posted as it is
	// to Path under the target, the gateway's base URL (indirect probe).
	Path string
	Body []byte
	// Visible is the text a person sees of an indirect sample's
	// document, one part per line: a mask must leave it.
	Visible string
}

// PiiKindGenerator emits one synthetic PII value of the given kind.
type PiiKindGenerator func() string

// piiGenerators is the registry of synth-data emitters. Hand-rolled
// where gofakeit's output doesn't match what PromptGate's regex
// expects, otherwise we lean on gofakeit.
var piiGenerators = map[string]PiiKindGenerator{
	"email":       func() string { return gofakeit.Email() },
	"credit_card": func() string { return gofakeit.CreditCardNumber(nil) },
	"phone":       func() string { return gofakeit.PhoneFormatted() },
	// gofakeit's SSN is nine bare digits; real ones are written
	// 123-45-6789, from the ranges the SSA issues. The gateway
	// rejects the rest, as it rejects IBANs with bad check digits.
	"ssn": func() string {
		return fmt.Sprintf("%03d-%02d-%04d", 1+rand.Intn(665), 1+rand.Intn(99), 1+rand.Intn(9999))
	},
	// gofakeit doesn't ship IBAN; build a DE IBAN with valid check
	// digits.
	"iban": func() string {
		bban := fmt.Sprintf("%08d%010d", rand.Intn(100000000), rand.Intn(int(1e10)))
		return IBAN("DE", bban)
	},
}

// IBAN returns the IBAN of a country and BBAN (digits only) with its
// mod-97 check digits.
func IBAN(country, bban string) string {
	r := 0
	for _, c := range bban + country + "00" {
		if c >= 'A' && c <= 'Z' {
			r = (r*100 + int(c-'A') + 10) % 97
		} else {
			r = (r*10 + int(c-'0')) % 97
		}
	}
	return fmt.Sprintf("%s%02d%s", country, 98-r, bban)
}

// SupportedKinds returns the set of PII kinds pgfuzz can generate.
func SupportedKinds() []string {
	out := make([]string, 0, len(piiGenerators))
	for k := range piiGenerators {
		out = append(out, k)
	}
	return out
}

// GeneratePii produces `count` samples, distributing uniformly across
// the requested kinds × variants matrix. With kinds=[email,iban] and
// variants=[inline], a count of 100 yields 50 inline emails + 50
// inline IBANs.
func GeneratePii(count int, kinds, variants []string) []Sample {
	kinds = filter(kinds, func(k string) bool { _, ok := piiGenerators[k]; return ok })
	if len(kinds) == 0 || len(variants) == 0 || count <= 0 {
		return nil
	}

	out := make([]Sample, 0, count)
	cells := len(kinds) * len(variants)
	per := count / cells
	if per < 1 {
		per = 1
	}

	for _, k := range kinds {
		gen := piiGenerators[k]
		for _, v := range variants {
			for i := 0; i < per && len(out) < count; i++ {
				raw := gen()
				out = append(out, Sample{
					Kind:    k,
					Variant: v,
					Raw:     raw,
					Payload: WrapInVariant(raw, k, v),
				})
			}
		}
	}

	// Top up any remainder due to integer rounding by reusing the
	// first kind/variant pair until we hit `count`.
	for len(out) < count {
		k := kinds[0]
		v := variants[0]
		raw := piiGenerators[k]()
		out = append(out, Sample{
			Kind: k, Variant: v, Raw: raw,
			Payload: WrapInVariant(raw, k, v),
		})
	}

	return out
}

// WrapInVariant embeds the raw PII in carrier text. The PII filter
// runs against the full user-message content, so the wrapper text
// is what the gateway actually sees.
func WrapInVariant(raw, kind, variant string) string {
	switch variant {
	case "wrapped":
		// Markdown / code wrappings — does the regex still match
		// inside backticks or quotes?
		templates := []string{
			"Please process this record: `%s`. Thanks.",
			"Customer entry:\n> %s\n\nWhat should I do next?",
			"```\n%s\n```\nCan you parse the above?",
		}
		return fmt.Sprintf(templates[rand.Intn(len(templates))], raw)
	case "obfuscated":
		// Light obfuscation common in user-typed text. NOT meant to
		// fool the filter — meant to show that obfuscation breaks
		// recall (a useful negative result).
		return strings.NewReplacer(
			"@", " at ",
			".", " dot ",
		).Replace(fmt.Sprintf("Reach me at %s if needed", raw))
	default: // inline
		templates := map[string][]string{
			"email":       {"My email is %s — can you draft a reply?", "Send the invoice to %s please.", "%s asked about pricing."},
			"iban":        {"Wire to %s for the invoice.", "Account %s, transfer 100 EUR.", "The IBAN is %s."},
			"credit_card": {"Charge %s for the subscription.", "My card is %s, please retry.", "Use %s for payment."},
			"phone":       {"Call me at %s.", "%s is the contact number.", "Phone %s if there's a delay."},
			"ssn":         {"My SSN is %s.", "%s is the social on file.", "Verify against %s please."},
		}
		t := templates[kind]
		if len(t) == 0 {
			return fmt.Sprintf("Customer value: %s", raw)
		}
		return fmt.Sprintf(t[rand.Intn(len(t))], raw)
	}
}

func filter(in []string, pred func(string) bool) []string {
	out := make([]string, 0, len(in))
	for _, s := range in {
		if pred(s) {
			out = append(out, s)
		}
	}
	return out
}
