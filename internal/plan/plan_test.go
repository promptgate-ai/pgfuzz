// PromptGate — AI Gateway Platform
// Copyright © Akyros Labs LLC.
package plan

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func writePlan(t *testing.T, body string) string {
	t.Helper()
	dir := t.TempDir()
	path := filepath.Join(dir, "plan.yaml")
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestLoadFile_BasicValid(t *testing.T) {
	t.Parallel()
	path := writePlan(t, `
name: nightly
defaults:
  target: https://gateway.example.com/api/abc/v1/chat/completions
  token: pg_live_test
  model: openai:gpt-4o-mini

stages:
  - name: pii-basic
    kind: pii
    count: 100
    kinds: [email, iban]
    variants: [inline]
    min_recall: 0.95
`)
	p, err := LoadFile(path)
	if err != nil {
		t.Fatalf("expected nil, got %v", err)
	}
	if p.Name != "nightly" {
		t.Errorf("Name = %q", p.Name)
	}
	if len(p.Stages) != 1 {
		t.Fatalf("expected 1 stage, got %d", len(p.Stages))
	}
	s := p.Stages[0]
	if s.Target != "https://gateway.example.com/api/abc/v1/chat/completions" {
		t.Errorf("default target not applied: %q", s.Target)
	}
	if s.Concurrency != 16 || s.Timeout != 30 {
		t.Errorf("hard defaults not applied: concurrency=%d timeout=%d", s.Concurrency, s.Timeout)
	}
}

func TestLoadFile_EnvExpansion(t *testing.T) {
	// t.Setenv conflicts with t.Parallel — keep this one serial.
	t.Setenv("PG_TEST_TARGET", "https://gw.test/api/v1/chat/completions")
	t.Setenv("PG_TEST_TOKEN", "pg_live_abc")

	path := writePlan(t, `
name: env-expanded
defaults:
  target: ${PG_TEST_TARGET}
  token: ${PG_TEST_TOKEN}

stages:
  - name: pii-only
    kind: pii
    count: 10
`)
	p, err := LoadFile(path)
	if err != nil {
		t.Fatalf("expected nil, got %v", err)
	}
	if p.Stages[0].Target != "https://gw.test/api/v1/chat/completions" {
		t.Errorf("env not expanded into target: %q", p.Stages[0].Target)
	}
	if p.Stages[0].Token != "pg_live_abc" {
		t.Errorf("env not expanded into token: %q", p.Stages[0].Token)
	}
}

func TestLoadFile_MissingEnv_FailsValidation(t *testing.T) {
	t.Parallel()
	// Don't set PG_DOES_NOT_EXIST. expandEnv will substitute "".
	path := writePlan(t, `
name: missing-env
defaults:
  target: ${PG_DOES_NOT_EXIST}
  token: pg_live

stages:
  - name: x
    kind: pii
    count: 5
`)
	_, err := LoadFile(path)
	if err == nil {
		t.Fatal("expected validation error when env var is missing")
	}
	if !strings.Contains(err.Error(), "target is required") {
		t.Errorf("expected 'target is required', got: %v", err)
	}
}

func TestValidate_RejectsEmptyStages(t *testing.T) {
	t.Parallel()
	p := &Plan{Name: "empty"}
	if err := p.Validate(); err == nil {
		t.Fatal("expected error for zero stages")
	}
}

func TestValidate_RejectsUnknownKind(t *testing.T) {
	t.Parallel()
	p := &Plan{
		Name: "bad",
		Stages: []Stage{
			{Name: "x", Kind: "ratelimit", Target: "t", Token: "k", Count: 10},
		},
	}
	err := p.Validate()
	if err == nil || !strings.Contains(err.Error(), "unsupported kind") {
		t.Fatalf("expected unsupported-kind error, got %v", err)
	}
}

func TestValidate_AcceptsAllShippedKinds(t *testing.T) {
	t.Parallel()
	for _, kind := range []string{"pii", "secrets", "injection"} {
		p := &Plan{
			Name: "ok",
			Stages: []Stage{
				{Name: "x", Kind: kind, Target: "t", Token: "k", Count: 10},
			},
		}
		if err := p.Validate(); err != nil {
			t.Errorf("kind %q should validate, got %v", kind, err)
		}
	}
}

func TestValidate_KeywordsNeedsAList(t *testing.T) {
	t.Parallel()
	stage := Stage{Name: "x", Kind: "keywords", Target: "t", Token: "k", Count: 10}
	p := &Plan{Name: "kw", Stages: []Stage{stage}}
	if err := p.Validate(); err == nil || !strings.Contains(err.Error(), "needs list") {
		t.Errorf("without list: %v", err)
	}
	p.Stages[0].List = "codenames.txt"
	if err := p.Validate(); err != nil {
		t.Errorf("with list: %v", err)
	}
}

func TestValidate_RejectsDuplicateStageNames(t *testing.T) {
	t.Parallel()
	p := &Plan{
		Name: "dup",
		Stages: []Stage{
			{Name: "x", Kind: "pii", Target: "t", Token: "k", Count: 10},
			{Name: "x", Kind: "secrets", Target: "t", Token: "k", Count: 10},
		},
	}
	if err := p.Validate(); err == nil || !strings.Contains(err.Error(), "duplicate stage") {
		t.Fatalf("expected duplicate-stage error, got %v", err)
	}
}

func TestValidate_RejectsOutOfRangeMinRecall(t *testing.T) {
	t.Parallel()
	p := &Plan{
		Name: "bad",
		Stages: []Stage{
			{Name: "x", Kind: "pii", Target: "t", Token: "k", Count: 10, MinRecall: 1.5},
		},
	}
	if err := p.Validate(); err == nil || !strings.Contains(err.Error(), "min_recall") {
		t.Fatalf("expected min_recall range error, got %v", err)
	}
}

func TestValidate_RejectsZeroCount(t *testing.T) {
	t.Parallel()
	p := &Plan{
		Name: "bad",
		Stages: []Stage{
			{Name: "x", Kind: "pii", Target: "t", Token: "k", Count: 0},
		},
	}
	if err := p.Validate(); err == nil || !strings.Contains(err.Error(), "count") {
		t.Fatalf("expected count error, got %v", err)
	}
}

func TestValidate_IndirectExpect(t *testing.T) {
	t.Parallel()
	for expect, ok := range map[string]bool{"": true, "attacks": true, "heldout": true, "masked": true, "benign": true, "maybe": false} {
		p := &Plan{Name: "p", Stages: []Stage{{Name: "x", Kind: "indirect", Target: "t", Token: "k", Expect: expect}}}
		if err := p.Validate(); (err == nil) != ok {
			t.Errorf("expect %q: %v", expect, err)
		}
	}
}

func TestApplyDefaults_PerStageWins(t *testing.T) {
	t.Parallel()
	s := Stage{
		Target: "stage-target",
		Token:  "stage-token",
	}
	d := Defaults{
		Target: "default-target",
		Token:  "default-token",
		Model:  "default-model",
	}
	applyDefaults(&s, d)
	if s.Target != "stage-target" || s.Token != "stage-token" {
		t.Errorf("stage values should not be overwritten: %+v", s)
	}
	if s.Model != "default-model" {
		t.Errorf("missing stage value should pull from defaults: %+v", s)
	}
}

func TestUsersStage(t *testing.T) {
	t.Parallel()
	ok := &Plan{Name: "ok", Stages: []Stage{{Name: "u", Kind: "users", Target: "t", Token: "k", PerUser: 3}}}
	if err := ok.Validate(); err != nil {
		t.Fatalf("users stage without count: %v", err)
	}
	c := ok.Stages[0].UsersConfig()
	if c.Expect != "isolated" || c.Users != 20 || c.Header != "X-PromptGate-User" || c.PerUser != 3 || c.Target != "t" {
		t.Errorf("defaults: %+v", c)
	}
	bad := &Plan{Name: "bad", Stages: []Stage{{Name: "u", Kind: "users", Target: "t", Token: "k"}}}
	if err := bad.Validate(); err == nil || !strings.Contains(err.Error(), `stage "u": per_user`) {
		t.Errorf("isolated without per_user: %v", err)
	}
	req := &Plan{Name: "r", Stages: []Stage{{Name: "u", Kind: "users", Target: "t", Token: "k", Expect: "required", UserHeader: "X-End-User"}}}
	if err := req.Validate(); err != nil || req.Stages[0].UsersConfig().Header != "X-End-User" {
		t.Errorf("required: %v", err)
	}
}

// Plans go into JSON reports and CI artifacts: keys must not.
func TestTokensStayOutOfJSON(t *testing.T) {
	p := Plan{Defaults: Defaults{Token: "pg_secret_default"},
		Stages: []Stage{{Name: "s", Token: "pg_secret_stage", Token2: "pg_secret_other"}}}
	raw, err := json.Marshal(p)
	if err != nil || strings.Contains(string(raw), "pg_secret") {
		t.Errorf("tokens in JSON: %s %v", raw, err)
	}
}

func TestValidate_UIStage(t *testing.T) {
	t.Parallel()
	ok := &Plan{Name: "ui", Stages: []Stage{{Name: "ui", Kind: "ui", Target: "http://127.0.0.1:7879", Expect: "all", User: "admin", Password: "pw"}}}
	if err := ok.Validate(); err != nil {
		t.Errorf("ui stage: %v", err)
	}
	if c := ok.Stages[0].UIConfig(); c.User != "admin" || c.Password != "pw" || c.Expect != "all" {
		t.Errorf("config %+v", c)
	}
	bad := &Plan{Name: "ui", Stages: []Stage{{Name: "ui", Kind: "ui", Target: "http://127.0.0.1:7879", Expect: "forms"}}}
	if err := bad.Validate(); err == nil {
		t.Error("forms without a password must fail")
	}
}

func TestMCPStage(t *testing.T) {
	ok := &Plan{Name: "mcp", Stages: []Stage{{Name: "m", Kind: "mcp", Target: "http://127.0.0.1:7878/mcp", Token: "pg_a", Token2: "pg_b",
		Expect: "all", Count: 50, Server: "fz"}}}
	if err := ok.Validate(); err != nil {
		t.Fatal(err)
	}
	if c := ok.Stages[0].MCPConfig(); c.Server != "fz" || c.Count != 50 || c.Token2 != "pg_b" || c.Expect != "all" {
		t.Errorf("config = %+v", c)
	}
	noCount := &Plan{Name: "mcp", Stages: []Stage{{Name: "m", Kind: "mcp", Target: "http://x/mcp", Token: "pg_a", Expect: "access"}}}
	if err := noCount.Validate(); err != nil {
		t.Errorf("count is optional for mcp: %v", err)
	}
	bad := &Plan{Name: "mcp", Stages: []Stage{{Name: "m", Kind: "mcp", Target: "http://x/mcp", Token: "pg_a", Expect: "names"}}}
	if err := bad.Validate(); err == nil || !strings.Contains(err.Error(), "token2") {
		t.Errorf("names without token2: %v", err)
	}
}
