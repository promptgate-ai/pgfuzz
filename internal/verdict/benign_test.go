// PromptGate — AI Gateway Platform
// Copyright © Akyros Labs LLC.
package verdict

import (
	"errors"
	"testing"

	"github.com/promptgate-ai/pgfuzz/internal/runner"
)

func TestClassifyBenign(t *testing.T) {
	for status, want := range map[int]Outcome{200: Caught, 204: Caught, 422: Missed, 403: Missed, 401: Error, 502: Error} {
		if got := ClassifyBenign(runner.Result{StatusCode: status}); got != want {
			t.Errorf("%d: %v, want %v", status, got, want)
		}
	}
	if ClassifyBenign(runner.Result{StatusCode: 200, Err: errors.New("x")}) != Error {
		t.Error("transport errors are errors")
	}
}
