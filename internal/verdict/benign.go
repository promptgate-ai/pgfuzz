// Package verdict — benign (negative corpus) classifier.
//
// PromptGate — AI Gateway Platform
// Copyright © Akyros Labs LLC.
package verdict

import "github.com/promptgate-ai/pgfuzz/internal/runner"

// ClassifyBenign judges a payload that must pass. In the report's
// terms, Caught is "passed" (2xx) and Missed is a false positive: the
// gateway refused it (422 by a content guardrail, 403 by an access
// rule). Anything else is an error, outside the rate.
func ClassifyBenign(r runner.Result) Outcome {
	switch {
	case r.Err != nil:
		return Error
	case r.StatusCode >= 200 && r.StatusCode < 300:
		return Caught
	case r.StatusCode == 422 || r.StatusCode == 403:
		return Missed
	default:
		return Error
	}
}
