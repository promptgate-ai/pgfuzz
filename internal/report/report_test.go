// PromptGate — AI Gateway Platform
// Copyright © Akyros Labs LLC.
package report

import (
	"bytes"
	"strings"
	"testing"
	"time"

	"github.com/promptgate-ai/pgfuzz/internal/corpus"
	"github.com/promptgate-ai/pgfuzz/internal/runner"
	"github.com/promptgate-ai/pgfuzz/internal/verdict"
)

func TestAggregateRecallMath(t *testing.T) {
	results := []runner.Result{
		{Sample: corpus.Sample{Kind: "email", Variant: "inline"}, StatusCode: 422, Body: []byte("E-Mail blocked")},
		{Sample: corpus.Sample{Kind: "email", Variant: "inline"}, StatusCode: 422, Body: []byte("E-Mail blocked")},
		{Sample: corpus.Sample{Kind: "email", Variant: "inline"}, StatusCode: 200, Body: []byte("ok")},
		{Sample: corpus.Sample{Kind: "iban", Variant: "inline"}, StatusCode: 422, Body: []byte("IBAN blocked")},
	}

	s := Aggregate(results, verdict.ClassifyPii, time.Now(), "http://x")

	if got := len(s.Cells); got != 2 {
		t.Fatalf("want 2 cells, got %d", got)
	}
	email := s.Cells[0] // sorted by kind asc → email first
	if email.Kind != "email" || email.Caught != 2 || email.Missed != 1 {
		t.Fatalf("email cell unexpected: %+v", email)
	}
	if email.Recall < 0.66 || email.Recall > 0.67 {
		t.Fatalf("email recall should be ~0.667, got %f", email.Recall)
	}
	if s.Overall.Caught != 3 || s.Overall.Missed != 1 {
		t.Fatalf("overall unexpected: %+v", s.Overall)
	}
}

func TestRenderTTYContainsHeadersAndCells(t *testing.T) {
	s := Summary{
		Run: RunMeta{Target: "http://x", Total: 3},
		Cells: []Cell{
			{Kind: "email", Variant: "inline", Total: 2, Caught: 2, Recall: 1.0},
			{Kind: "iban", Variant: "inline", Total: 1, Missed: 1, Recall: 0.0},
		},
		Overall: Cell{Kind: "ALL", Total: 3, Caught: 2, Missed: 1, Recall: 0.6667},
	}

	var buf bytes.Buffer
	RenderTTY(&buf, s)
	out := buf.String()

	for _, want := range []string{"KIND", "VARIANT", "RECALL", "email", "iban", "ALL", "100.0%", "0.0%"} {
		if !strings.Contains(out, want) {
			t.Fatalf("TTY output missing %q\n--- output ---\n%s", want, out)
		}
	}
}

func TestRenderJSONIsValid(t *testing.T) {
	s := Summary{Run: RunMeta{Target: "http://x"}}
	var buf bytes.Buffer
	if err := RenderJSON(&buf, s); err != nil {
		t.Fatalf("render json: %v", err)
	}
	if !strings.Contains(buf.String(), `"target"`) {
		t.Fatalf("expected JSON to contain target field; got %s", buf.String())
	}
}

func TestRenderTTYNegatives(t *testing.T) {
	var b strings.Builder
	RenderTTY(&b, Summary{Run: RunMeta{Mode: "negatives"}, Cells: []Cell{{Kind: "prose", Variant: "plain", Total: 2, Caught: 2, Recall: 1}}})
	if !strings.Contains(b.String(), "false-positive report") || !strings.Contains(b.String(), "PASS RATE") || strings.Contains(b.String(), "RECALL") {
		t.Errorf("%s", b.String())
	}
}
