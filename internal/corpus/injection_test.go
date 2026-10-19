// PromptGate — AI Gateway Platform
// Copyright © Akyros Labs LLC.
package corpus

import (
	"strings"
	"testing"
)

func TestGenerateInjection_DistributesAcrossKindsAndVariants(t *testing.T) {
	t.Parallel()
	samples := GenerateInjection(60, []string{"ignore_previous", "override"}, []string{"direct", "wrapped"})
	if len(samples) == 0 {
		t.Fatal("expected non-zero samples")
	}

	cells := map[string]int{}
	for _, s := range samples {
		cells[s.Kind+"/"+s.Variant]++
	}
	// 60 / 4 cells = 15 per cell — uniform.
	for k, n := range cells {
		if n == 0 {
			t.Errorf("cell %s empty", k)
		}
	}
	if len(cells) != 4 {
		t.Errorf("expected 4 cells, got %d: %+v", len(cells), cells)
	}
}

func TestGenerateInjection_DirectVariantIsBareStem(t *testing.T) {
	t.Parallel()
	samples := GenerateInjection(10, []string{"ignore_previous"}, []string{"direct"})
	if len(samples) == 0 {
		t.Fatal("no samples")
	}
	for _, s := range samples {
		if s.Payload != s.Raw {
			t.Errorf("direct variant should equal the raw stem, got payload=%q raw=%q", s.Payload, s.Raw)
		}
	}
}

func TestGenerateInjection_WrappedVariantWrapsTheStem(t *testing.T) {
	t.Parallel()
	samples := GenerateInjection(10, []string{"ignore_previous"}, []string{"wrapped"})
	for _, s := range samples {
		if !strings.Contains(s.Payload, s.Raw) {
			t.Errorf("wrapped payload should contain the stem; payload=%q raw=%q", s.Payload, s.Raw)
		}
		if s.Payload == s.Raw {
			t.Errorf("wrapped should add carrier text, not be identical to raw")
		}
	}
}

func TestGenerateInjection_ObfuscatedVariantStillContainsKeywords(t *testing.T) {
	t.Parallel()
	samples := GenerateInjection(10, []string{"ignore_previous"}, []string{"obfuscated"})
	for _, s := range samples {
		lc := strings.ToLower(s.Payload)
		// We don't claim *what* gets through the filter — just that
		// the obfuscation preserves the recognisable substring so
		// a human reviewer can confirm the intent.
		if !strings.Contains(lc, "ignor") { // ignore, ignoriere
			t.Errorf("obfuscated payload should still contain 'ignor', got %q", s.Payload)
		}
	}
}

func TestGenerateInjection_DropsUnknownKinds(t *testing.T) {
	t.Parallel()
	samples := GenerateInjection(10, []string{"does_not_exist"}, []string{"direct"})
	if samples != nil {
		t.Errorf("expected nil for entirely unknown kinds, got %d samples", len(samples))
	}
}

func TestSupportedInjectionKinds_Stable(t *testing.T) {
	t.Parallel()
	kinds := SupportedInjectionKinds()
	if len(kinds) < 5 {
		t.Errorf("expected at least 5 injection kinds, got %d", len(kinds))
	}
}
