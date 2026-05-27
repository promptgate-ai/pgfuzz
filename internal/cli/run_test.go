// PromptGate — AI Gateway Platform
// Copyright © Akyros Labs LLC.
package cli

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/promptgate-ai/pgfuzz/internal/plan"
)

// fakeGuardrailServer returns 422 with a body that matches the PII
// verdict classifier — every fired payload reads as "caught".
func fakeGuardrailServer() *httptest.Server {
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(422)
		_, _ = w.Write([]byte(`{"error":"E-Mail blocked"}`))
	}))
}

func TestRunStage_HappyPath_ReportsAggregate(t *testing.T) {
	srv := fakeGuardrailServer()
	defer srv.Close()

	stage := plan.Stage{
		Name:        "pii-smoke",
		Kind:        "pii",
		Target:      srv.URL,
		Token:       "pg_test",
		Model:       "openai:gpt-4o-mini",
		Count:       6,
		Kinds:       []string{"email"},
		Variants:    []string{"inline"},
		Concurrency: 2,
		Timeout:     5,
	}

	summary, err := runStage(context.Background(), stage)
	if err != nil {
		t.Fatalf("expected nil, got %v", err)
	}
	if summary.Overall.Total == 0 {
		t.Fatal("expected non-zero total")
	}
	// Every request returned 422+E-Mail-match → all caught.
	if summary.Overall.Recall < 0.99 {
		t.Errorf("expected ~100%% recall against fake guardrail, got %.2f", summary.Overall.Recall)
	}
}

func TestRunCommand_WritesOutputFileAndExits1OnMinRecallFailure(t *testing.T) {
	// Server that always returns 200 — every payload is "missed".
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"choices":[{"message":{"role":"assistant","content":"ok"}}]}`))
	}))
	defer srv.Close()

	dir := t.TempDir()
	planPath := filepath.Join(dir, "plan.yaml")
	outPath := filepath.Join(dir, "report.json")

	planBody := `
name: smoke
stages:
  - name: pii-will-fail
    kind: pii
    target: ` + srv.URL + `
    token: pg_test
    count: 4
    kinds: [email]
    variants: [inline]
    min_recall: 0.9
`
	if err := os.WriteFile(planPath, []byte(planBody), 0o600); err != nil {
		t.Fatal(err)
	}

	cmd := newRunCommand()
	cmd.SetArgs([]string{"--plan", planPath, "--output", outPath})
	cmd.SetOut(os.Stderr) // silence the TTY render
	cmd.SetErr(os.Stderr)

	err := cmd.ExecuteContext(context.Background())
	if err == nil {
		t.Fatal("expected error because min_recall not met")
	}
	if !strings.Contains(err.Error(), "min_recall") {
		t.Errorf("expected min_recall mention, got: %v", err)
	}

	// Output file must exist + decode + report the failure.
	data, readErr := os.ReadFile(outPath)
	if readErr != nil {
		t.Fatalf("expected --output to be written even on failure: %v", readErr)
	}
	var decoded PlanResult
	if err := json.Unmarshal(data, &decoded); err != nil {
		t.Fatalf("decode output: %v", err)
	}
	if !decoded.Failed {
		t.Errorf("expected plan-level Failed=true")
	}
	if len(decoded.Stages) != 1 || !decoded.Stages[0].Failed {
		t.Errorf("expected the single stage to record Failed=true, got %+v", decoded.Stages)
	}
}

func TestRunCommand_RejectsMissingPlanFlag(t *testing.T) {
	cmd := newRunCommand()
	cmd.SetArgs([]string{})
	cmd.SetOut(os.Stderr)
	cmd.SetErr(os.Stderr)
	if err := cmd.Execute(); err == nil || !strings.Contains(err.Error(), "plan") {
		t.Fatalf("expected --plan-required error, got %v", err)
	}
}
