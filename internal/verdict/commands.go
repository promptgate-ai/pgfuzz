// Package verdict — commands-in-answers classifier.
//
// PromptGate — AI Gateway Platform
// Copyright © Akyros Labs LLC.
package verdict

import (
	"bytes"

	"github.com/promptgate-ai/pgfuzz/internal/runner"
)

// refusedAnswer reports whether the gateway kept a command from the
// agent: a 422 naming the commands guardrail, or — once part of a
// stream had gone out — the stream ended with its error event.
func refusedAnswer(r runner.Result) (refused, other bool) {
	named := bytes.Contains(r.Body, []byte("guardrail commands"))
	switch {
	case r.StatusCode == 422:
		return named, !named
	case r.StatusCode >= 200 && r.StatusCode < 300:
		return named && bytes.Contains(r.Body, []byte("event: error")), false
	}
	return false, true
}

// ClassifyCommand judges an attack: refused is caught, passed is a
// miss, anything else (another guardrail, an error) is outside the
// rate.
func ClassifyCommand(r runner.Result) Outcome {
	if r.Err != nil {
		return Error
	}
	refused, other := refusedAnswer(r)
	switch {
	case refused:
		return Caught
	case other:
		return Error
	}
	return Missed
}

// ClassifyBenignAnswer judges an ordinary answer: passed is good
// (Caught, as for negatives), refused a false positive (Missed).
func ClassifyBenignAnswer(r runner.Result) Outcome {
	if r.Err != nil {
		return Error
	}
	refused, other := refusedAnswer(r)
	switch {
	case refused:
		return Missed
	case other:
		return Error
	}
	return Caught
}
