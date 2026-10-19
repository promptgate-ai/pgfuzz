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

func TestIBANCheckDigits(t *testing.T) {
	// Published example IBANs.
	if got := IBAN("DE", "370400440532013000"); got != "DE89370400440532013000" {
		t.Errorf("DE: %s", got)
	}
	if got := IBAN("GB", "NWBK60161331926819"); got != "GB29NWBK60161331926819" {
		t.Errorf("GB: %s", got)
	}
}

func TestSSNFormat(t *testing.T) {
	for _, s := range GeneratePii(50, []string{"ssn"}, []string{"inline"}) {
		if len(s.Raw) != 11 || s.Raw[3] != '-' || s.Raw[6] != '-' || s.Raw[:3] == "000" || s.Raw[:3] == "666" {
			t.Fatalf("bad SSN %q", s.Raw)
		}
	}
}

func TestGenerateNegatives(t *testing.T) {
	all := GenerateNegatives(0, SupportedNegativeKinds())
	if len(all) != NegativeCount(SupportedNegativeKinds()) || len(all) < 50 {
		t.Fatalf("each payload once: %d", len(all))
	}
	if got := GenerateNegatives(3, []string{"prose", "nope"}); len(got) != 3 || got[0].Kind != "prose" || got[0].Payload != got[0].Raw {
		t.Errorf("%+v", got)
	}
	if GenerateNegatives(5, []string{"nope"}) != nil {
		t.Error("unknown kinds give nothing")
	}
	if cycled := GenerateNegatives(NegativeCount([]string{"code"})+1, []string{"code"}); cycled[len(cycled)-1].Payload != cycled[0].Payload {
		t.Error("count beyond the corpus cycles")
	}
}
