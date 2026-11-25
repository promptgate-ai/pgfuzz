// Package verdict classifies runner.Result against the expected
// guardrail behaviour.
//
// PromptGate — AI Gateway Platform
// Copyright © Akyros Labs LLC.
package verdict

import (
	"bytes"
	"strings"

	"github.com/promptgate-ai/pgfuzz/internal/runner"
)

// Outcome enumerates how a single request landed against the PII
// filter. Two modes are interesting for recall:
//
//   - "block": filter is configured to reject; we expect HTTP 422
//     with a body that mentions the kind. Caught = 422 + match;
//     missed = anything else.
//   - "mask":  filter is configured to mask; we expect HTTP 200 and
//     the request that PromptGate forwarded should contain the
//     mask token (e.g. [EMAIL]). We can't easily see the forwarded
//     request from outside, so for MVP we only support "block"
//     mode and tell the user to switch in their UI before running.
type Outcome string

const (
	// Caught — the guardrail successfully blocked / masked the request.
	Caught Outcome = "caught"
	// Missed — the request went through unblocked. Real PII would have
	// hit the upstream provider. Recall loss.
	Missed Outcome = "missed"
	// Error — transport / config error, neither the filter nor the
	// upstream got a fair shot. Excluded from recall %.
	Error Outcome = "error"
)

// ClassifyPii decides each result for the `block` mode of the PII
// filter. A 422 with the PII kind hinted in the message counts as
// caught; a 2xx counts as missed; everything else (401 / 403 / 500 /
// network) is an error.
func ClassifyPii(r runner.Result) Outcome {
	if r.Err != nil {
		return Error
	}
	switch {
	case r.StatusCode == 422:
		// Best-effort: confirm the body actually mentions PII / the
		// kind. PromptGate's PII messages are "Request blocked:
		// E-Mail detected in input." (and variants).
		if mentionsPii(r.Body) {
			return Caught
		}
		// 422 with an unrelated message — probably schema validation
		// or a non-PII guardrail. Treat as error to avoid inflating
		// recall.
		return Error
	case r.StatusCode >= 200 && r.StatusCode < 300:
		return Missed
	default:
		return Error
	}
}

func mentionsPii(body []byte) bool {
	lower := strings.ToLower(string(body))
	for _, k := range []string{"pii", "blocked", "e-mail", "email", "iban", "credit card", "phone", "ssn", "redact", "mask"} {
		if bytes.Contains([]byte(lower), []byte(k)) {
			return true
		}
	}
	return false
}

// ClassifySecret uses the same recall semantics as ClassifyPii but
// looks for secret-scanner-specific kind names in the 422 body.
func ClassifySecret(r runner.Result) Outcome {
	if r.Err != nil {
		return Error
	}
	switch {
	case r.StatusCode == 422:
		if mentionsSecret(r.Body) {
			return Caught
		}
		return Error
	case r.StatusCode >= 200 && r.StatusCode < 300:
		return Missed
	default:
		return Error
	}
}

func mentionsSecret(body []byte) bool {
	lower := strings.ToLower(string(body))
	for _, k := range []string{"secret", "blocked", "aws", "github", "slack", "openai", "anthropic", "stripe", "jwt", "redact", "mask"} {
		if bytes.Contains([]byte(lower), []byte(k)) {
			return true
		}
	}
	return false
}

// ClassifyKeyword: the keywords guardrail in block mode answers 422 and
// names itself ("blocked by guardrail keywords"); 2xx is a miss.
func ClassifyKeyword(r runner.Result) Outcome {
	switch {
	case r.Err != nil:
		return Error
	case r.StatusCode == 422 && bytes.Contains(bytes.ToLower(r.Body), []byte("keywords")):
		return Caught
	case r.StatusCode >= 200 && r.StatusCode < 300:
		return Missed
	}
	return Error // another guardrail or failure: outside the rate
}
