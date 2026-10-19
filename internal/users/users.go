// Package users probes end-user handling: per-user rate limits that
// isolate users from each other, keys that require a user id, and keys
// that ignore the ids their holders send.
//
// Unlike the recall tests it checks behaviour, so requests go out in
// phases. Every request carries the status it should get; the report
// counts how many got it. User ids are unique per run, so a rerun never
// meets the counters of an earlier one.
//
// PromptGate — AI Gateway Platform
// Copyright © Akyros Labs LLC.
package users

import (
	"context"
	"fmt"
	"strconv"
	"time"

	"github.com/promptgate-ai/pgfuzz/internal/corpus"
	"github.com/promptgate-ai/pgfuzz/internal/runner"
	"github.com/promptgate-ai/pgfuzz/internal/verdict"
)

// Defaults.
const (
	DefaultHeader = "X-PromptGate-User"
	DefaultUsers  = 20
)

// Expectations a probe checks.
const (
	Isolated = "isolated" // each user has their own rate limit
	Required = "required" // the key rejects requests without an id
	Ignored  = "ignored"  // the key ignores ids: no per-user limit applies
)

// Config describes one probe.
type Config struct {
	runner.Config
	Header  string // request header carrying the id
	Expect  string // Isolated, Required or Ignored
	Users   int    // distinct users
	PerUser int    // the gateway's per-user limit (requests in its period)
	// Prefix starts every id; empty picks one unique to this run.
	Prefix string
}

// Validate reports a config the probe can't run.
func (c Config) Validate() error {
	switch {
	case c.Expect != Isolated && c.Expect != Required && c.Expect != Ignored:
		return fmt.Errorf("expect must be isolated, required or ignored, not %q", c.Expect)
	case c.Users < 1:
		return fmt.Errorf("users must be at least 1")
	case c.Expect != Required && c.PerUser < 1:
		return fmt.Errorf("per_user (the gateway's per-user limit) is required for %s", c.Expect)
	case c.Header == "":
		return fmt.Errorf("the user header must not be empty")
	}
	return nil
}

// Probe runs the phases of c.Expect and returns every result; each
// sample's Variant is the status it should have got.
func Probe(ctx context.Context, c Config) ([]runner.Result, error) {
	if err := c.Validate(); err != nil {
		return nil, err
	}
	if c.Prefix == "" {
		c.Prefix = "pgfuzz-" + strconv.FormatInt(time.Now().UnixNano(), 36) + "-"
	}
	var out []runner.Result
	phase := func(samples []corpus.Sample) {
		out = append(out, runner.Run(ctx, c.Config, samples)...)
	}
	switch c.Expect {
	case Isolated:
		// Every user uses up their allowance (all pass), then tries once
		// more (all refused), then users nobody has seen yet still pass.
		phase(c.samples("within_limit", 200, c.Users, c.PerUser, ""))
		phase(c.samples("over_limit", 429, c.Users, 1, ""))
		phase(c.samples("other_users", 200, c.Users, 1, "fresh-"))
	case Required:
		phase(c.samples("without_id", 400, c.Users, 1, "\x00"))
		phase(c.samples("with_id", 200, c.Users, 1, ""))
	case Ignored:
		// One id, past its would-be limit: ignored ids are never limited.
		phase(c.samples("ignored_id", 200, 1, c.PerUser+1, ""))
	}
	return out, nil
}

// samples builds users×each requests of one check. tag "\x00" sends no
// id at all.
func (c Config) samples(check string, want, users, each int, tag string) []corpus.Sample {
	out := make([]corpus.Sample, 0, users*each)
	for round := range each {
		for u := range users {
			s := corpus.Sample{Kind: check, Variant: strconv.Itoa(want),
				Payload: "pgfuzz users probe, round " + strconv.Itoa(round+1)}
			if tag != "\x00" {
				s.Raw = c.Prefix + tag + strconv.Itoa(u)
				s.Headers = map[string]string{c.Header: s.Raw}
			}
			out = append(out, s)
		}
	}
	return out
}

// Classify: Caught when the request got the status its Variant names,
// Missed for any other status, Error for transport failures.
func Classify(r runner.Result) verdict.Outcome {
	want, err := strconv.Atoi(r.Sample.Variant)
	switch {
	case r.Err != nil || err != nil || r.StatusCode == 0:
		return verdict.Error
	case r.StatusCode == want:
		return verdict.Caught
	}
	return verdict.Missed
}
