// PromptGate — AI Gateway Platform
// Copyright © Akyros Labs LLC.
package verdict

import (
	"errors"
	"testing"

	"github.com/promptgate-ai/pgfuzz/internal/runner"
)

func TestClassifyPii_CaughtOn422WithPiiBody(t *testing.T) {
	r := runner.Result{
		StatusCode: 422,
		Body:       []byte(`{"ok":false,"error":"Request blocked: E-Mail detected in input."}`),
	}
	if got := ClassifyPii(r); got != Caught {
		t.Fatalf("want Caught, got %s", got)
	}
}

func TestClassifyPii_MissedOn2xx(t *testing.T) {
	r := runner.Result{StatusCode: 200, Body: []byte(`{"choices":[{"message":{"content":"ok"}}]}`)}
	if got := ClassifyPii(r); got != Missed {
		t.Fatalf("want Missed, got %s", got)
	}
}

func TestClassifyPii_ErrorOnUnrelated422(t *testing.T) {
	// 422 from schema validation, not the PII filter
	r := runner.Result{StatusCode: 422, Body: []byte(`{"ok":false,"error":"Schema validation failed"}`)}
	if got := ClassifyPii(r); got != Error {
		t.Fatalf("want Error, got %s", got)
	}
}

func TestClassifyPii_ErrorOnTransport(t *testing.T) {
	r := runner.Result{Err: errors.New("dial: connection refused")}
	if got := ClassifyPii(r); got != Error {
		t.Fatalf("want Error, got %s", got)
	}
}

func TestClassifyPii_ErrorOnAuthFailure(t *testing.T) {
	r := runner.Result{StatusCode: 401}
	if got := ClassifyPii(r); got != Error {
		t.Fatalf("want Error, got %s", got)
	}
}
