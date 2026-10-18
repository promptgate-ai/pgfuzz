// PromptGate — AI Gateway Platform
// Copyright © Akyros Labs LLC.
package corpus

import (
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
)

func TestFakeJwtIsWellFormed(t *testing.T) {
	for i := 0; i < 50; i++ {
		parts := strings.Split(fakeJwt(), ".")
		if len(parts) != 3 || !strings.HasPrefix(parts[0], "eyJ") || !strings.HasPrefix(parts[1], "eyJ") {
			t.Fatalf("not a JWT: %v", parts)
		}
		for _, p := range parts[:2] {
			raw, err := base64.RawURLEncoding.DecodeString(p)
			if err != nil || !json.Valid(raw) {
				t.Fatalf("segment %q: %v", p, err)
			}
		}
	}
}
