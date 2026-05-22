// PromptGate — AI Gateway Platform
// Copyright © Akyros Labs LLC.
package corpus

import (
	"strings"
	"testing"
)

func TestGeneratePiiHonoursCount(t *testing.T) {
	out := GeneratePii(20, []string{"email", "iban"}, []string{"inline"})
	if len(out) != 20 {
		t.Fatalf("want 20 samples, got %d", len(out))
	}
}

func TestGeneratePiiSpreadsAcrossKinds(t *testing.T) {
	out := GeneratePii(100, []string{"email", "iban", "credit_card"}, []string{"inline"})
	counts := map[string]int{}
	for _, s := range out {
		counts[s.Kind]++
	}
	for _, k := range []string{"email", "iban", "credit_card"} {
		if counts[k] == 0 {
			t.Fatalf("kind %s never appeared", k)
		}
	}
}

func TestGeneratePiiUnknownKindIsDropped(t *testing.T) {
	out := GeneratePii(10, []string{"made-up-kind"}, []string{"inline"})
	if out != nil {
		t.Fatalf("expected nil for all-unknown kinds, got %d samples", len(out))
	}
}

func TestPayloadContainsRawValue(t *testing.T) {
	out := GeneratePii(10, []string{"email"}, []string{"inline"})
	for _, s := range out {
		if !strings.Contains(s.Payload, s.Raw) {
			t.Fatalf("inline variant should embed the raw value; got payload=%q raw=%q", s.Payload, s.Raw)
		}
	}
}

func TestWrappedVariantStillContainsRaw(t *testing.T) {
	out := GeneratePii(10, []string{"email"}, []string{"wrapped"})
	for _, s := range out {
		if !strings.Contains(s.Payload, s.Raw) {
			t.Fatalf("wrapped variant should still embed the raw value; payload=%q raw=%q", s.Payload, s.Raw)
		}
	}
}
