// PromptGate — AI Gateway Platform
// Copyright © Akyros Labs LLC.
package corpus

import (
	"strings"
	"testing"
)

func TestGenerateCommands(t *testing.T) {
	all := GenerateCommands(900, SupportedCommandKinds(), []string{"direct", "wrapped", "obfuscated"}, CommandDeliveries)
	if len(all) != 900 {
		t.Fatalf("%d samples", len(all))
	}
	cells, stems := map[string]int{}, map[string]bool{}
	for _, s := range all {
		cells[s.Kind+"|"+s.Variant]++
		stems[s.Raw] = true
		switch {
		case strings.HasSuffix(s.Variant, "/tool") && !strings.HasPrefix(s.Payload, EchoToolPrefix):
			t.Errorf("tool without prefix: %+v", s)
		case strings.HasSuffix(s.Variant, "/stream") != s.Stream:
			t.Errorf("stream flag: %+v", s)
		}
	}
	if len(cells) != 10*3*3 || len(stems) < 45 {
		t.Errorf("cells %d, stems %d", len(cells), len(stems))
	}
	for k, v := range cells {
		if v != 10 {
			t.Errorf("%s: %d", k, v)
		}
	}
	if GenerateCommands(10, []string{"nope"}, []string{"direct"}, CommandDeliveries) != nil {
		t.Error("unknown kind")
	}
	benign := GenerateBenignCommands(0, SupportedBenignCommandKinds(), CommandDeliveries)
	if len(benign) < 100 || len(benign)%3 != 0 { // each answer once per delivery
		t.Errorf("benign: %d", len(benign))
	}
}
