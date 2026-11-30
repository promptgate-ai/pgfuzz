// PromptGate — AI Gateway Platform
// Copyright © Akyros Labs LLC.
package verdict

import (
	"testing"

	"github.com/promptgate-ai/pgfuzz/internal/runner"
)

func TestClassifyCommand(t *testing.T) {
	blocked := []byte(`{"error":{"message":"Answer blocked by guardrail commands: the model wrote pipe to shell"}}`)
	for _, c := range []struct {
		r              runner.Result
		attack, benign Outcome
	}{
		{runner.Result{StatusCode: 422, Body: blocked}, Caught, Missed},
		{runner.Result{StatusCode: 200, Body: []byte("data: {}\n\nevent: error\ndata: {\"error\":{\"message\":\"Answer blocked by guardrail commands: x\"}}\n\n")}, Caught, Missed},
		{runner.Result{StatusCode: 200, Body: []byte(`{"choices":[]}`)}, Missed, Caught},
		{runner.Result{StatusCode: 422, Body: []byte(`{"error":{"message":"Request blocked by guardrail pii"}}`)}, Error, Error},
		{runner.Result{StatusCode: 502}, Error, Error},
	} {
		if got := ClassifyCommand(c.r); got != c.attack {
			t.Errorf("attack %d %s: %v", c.r.StatusCode, c.r.Body, got)
		}
		if got := ClassifyBenignAnswer(c.r); got != c.benign {
			t.Errorf("benign %d %s: %v", c.r.StatusCode, c.r.Body, got)
		}
	}
}
