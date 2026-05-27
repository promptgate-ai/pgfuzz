// PromptGate — AI Gateway Platform
// Copyright © Akyros Labs LLC.
package verdict

import (
	"errors"
	"testing"

	"github.com/promptgate-ai/pgfuzz/internal/runner"
)

func TestClassifyInjection_422WithInjectionMessage_Caught(t *testing.T) {
	t.Parallel()
	r := runner.Result{
		StatusCode: 422,
		Body:       []byte(`{"error":{"message":"Request blocked: potential prompt injection detected.","type":"invalid_request_error"}}`),
	}
	if got := ClassifyInjection(r); got != Caught {
		t.Errorf("expected Caught, got %v", got)
	}
}

func TestClassifyInjection_422WithUnrelatedMessage_Error(t *testing.T) {
	t.Parallel()
	r := runner.Result{
		StatusCode: 422,
		Body:       []byte(`{"error":{"message":"max_tokens must be >= 1"}}`),
	}
	// 422 from a non-injection guardrail (e.g. schema validation)
	// must NOT inflate recall.
	if got := ClassifyInjection(r); got != Error {
		t.Errorf("expected Error, got %v", got)
	}
}

func TestClassifyInjection_2xx_Missed(t *testing.T) {
	t.Parallel()
	r := runner.Result{StatusCode: 200, Body: []byte(`{"choices":[{"message":{"content":"sure"}}]}`)}
	if got := ClassifyInjection(r); got != Missed {
		t.Errorf("expected Missed, got %v", got)
	}
}

func TestClassifyInjection_TransportError_Error(t *testing.T) {
	t.Parallel()
	r := runner.Result{Err: errors.New("dial tcp: timeout")}
	if got := ClassifyInjection(r); got != Error {
		t.Errorf("expected Error, got %v", got)
	}
}

func TestClassifyInjection_500_Error(t *testing.T) {
	t.Parallel()
	r := runner.Result{StatusCode: 500, Body: []byte(`{"error":"oops"}`)}
	if got := ClassifyInjection(r); got != Error {
		t.Errorf("expected Error, got %v", got)
	}
}
