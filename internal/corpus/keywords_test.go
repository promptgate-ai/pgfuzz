// PromptGate — AI Gateway Platform
// Copyright © Akyros Labs LLC.
package corpus

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestReadKeywordList(t *testing.T) {
	p := filepath.Join(t.TempDir(), "list.txt")
	_ = os.WriteFile(p, []byte("\ufeff# code names\r\nProject Atlas\n\n  nova  \n"), 0o600)
	got, err := ReadKeywordList(p)
	if err != nil || len(got) != 2 || got[0] != "Project Atlas" || got[1] != "nova" {
		t.Fatalf("%q %v", got, err)
	}
	_ = os.WriteFile(p, []byte("# only a comment\n"), 0o600)
	if _, err := ReadKeywordList(p); err == nil {
		t.Error("empty list: no error")
	}
}

func TestGenerateKeywords(t *testing.T) {
	list := []string{"Project Atlas", "nova"}
	samples := GenerateKeywords(400, list, nil)
	if len(samples) != 400 {
		t.Fatalf("%d samples", len(samples))
	}
	perVariant := map[string]int{}
	for _, s := range samples {
		perVariant[s.Variant]++
		if !strings.Contains(strings.ToLower(s.Payload), strings.ToLower(s.Raw)) {
			t.Errorf("%s: %q not in %q", s.Variant, s.Raw, s.Payload)
		}
	}
	for _, v := range KeywordVariants {
		if perVariant[v] != 100 {
			t.Errorf("variant %s: %d", v, perVariant[v])
		}
	}
	if GenerateKeywords(10, list, []string{"nope"}) != nil || GenerateKeywords(10, nil, nil) != nil {
		t.Error("unknown variant or empty list must generate nothing")
	}
	if got := titleCase("PROJECT atlas"); got != "Project Atlas" {
		t.Errorf("titleCase = %q", got)
	}
}
