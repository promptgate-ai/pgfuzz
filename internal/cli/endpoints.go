// Package cli — endpoints subcommand (AI Gateway endpoints).
//
// PromptGate — AI Gateway Platform
// Copyright © Akyros Labs LLC.
package cli

import (
	"context"
	"fmt"
	"os"
	"time"

	"github.com/promptgate-ai/pgfuzz/internal/endpoints"
	"github.com/promptgate-ai/pgfuzz/internal/report"
	"github.com/spf13/cobra"
)

// runEndpoints runs one probe and summarises it; shared by the
// subcommand and plan stages.
func runEndpoints(ctx context.Context, c endpoints.Config) (report.Summary, error) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Minute)
	defer cancel()
	started := time.Now()
	results, err := endpoints.Probe(ctx, c)
	if err != nil {
		return report.Summary{}, err
	}
	summary := report.Aggregate(results, endpoints.Classify, started, c.Target)
	summary.Run.Mode = "endpoints"
	return summary, nil
}

func newEndpointsCommand() *cobra.Command {
	var (
		c                      endpoints.Config
		reportKind, outputPath string
		timeoutSec             int
		minRate                float64
		printConfig            bool
	)
	cmd := &cobra.Command{
		Use:   "endpoints",
		Short: "AI Gateway endpoint test: variables, output schemas, sessions, cache",
		Long: `Calls AI Gateway endpoints with known definitions — print them with
--print-config and add them to the gateway — and checks how they behave.
Every request expects a status; the report shows how many got it.

  --expect variables  invalid variables (wrong types, ranges, lengths,
                      patterns, unknown names, lookalike characters) are
                      refused with 400; valid ones and boundaries pass.
  --expect schema     answers that break the output schema never reach
                      the client: 502. Run it against a provider whose
                      answers aren't the schema's JSON (a mock).
  --expect sessions   only the session's key and user continue it; other
                      users, another key (--token2), forged and broken
                      ids get 404.
  --expect cache      a repeated question is a cache hit for the same key
                      and never for another key (--token2).

Ids and questions are unique per run.`,
		Example: `  pgfuzz endpoints --print-config --model mock:mock-1 > endpoints.yaml
  pgfuzz endpoints --target http://127.0.0.1:7878/v1/chat/completions \
    --token pg_… --token2 pg_… --expect sessions --min-rate 1`,
		RunE: func(cmd *cobra.Command, args []string) error {
			if printConfig {
				_, err := fmt.Fprint(os.Stdout, endpoints.Definitions(c.Model))
				return err
			}
			if c.Target == "" || c.Token == "" {
				return fmt.Errorf("--target and --token are required")
			}
			c.Timeout = time.Duration(timeoutSec) * time.Second
			fmt.Fprintf(os.Stderr, "pgfuzz endpoints: %s against %s …\n", c.Expect, c.Target)
			summary, err := runEndpoints(cmd.Context(), c)
			if err != nil {
				return err
			}
			return finalize(os.Stdout, summary, finalizeOptions{ReportKind: reportKind, OutputPath: outputPath, MinRecall: minRate})
		},
	}
	f := cmd.Flags()
	f.BoolVar(&printConfig, "print-config", false, "Print the endpoint definitions the probes call (YAML) and exit")
	f.StringVar(&c.Target, "target", "", "Gateway chat-completions URL (endpoints are served next to it)")
	f.StringVar(&c.Token, "token", "", "Bearer token (pg_…)")
	f.StringVar(&c.Token2, "token2", "", "A second pg_ key (sessions, cache)")
	f.StringVar(&c.Model, "model", "openai:gpt-4o-mini", "Model the printed endpoints answer with")
	f.StringVar(&c.Expect, "expect", endpoints.Variables, "What to check: variables, schema, sessions or cache")
	f.StringVar(&c.Mount, "mount", endpoints.DefaultMount, "Path the gateway serves endpoints on")
	f.StringVar(&c.UserHeader, "user-header", endpoints.DefaultHeader, "End-user header (sessions)")
	f.IntVar(&c.Rounds, "rounds", 5, "Repetitions, each with fresh ids and questions")
	f.StringVar(&reportKind, "report", "tty", "Stdout format: tty / json")
	f.StringVar(&outputPath, "output", "", "Optional path — also write the JSON summary to this file (CI artifact)")
	f.Float64Var(&minRate, "min-rate", 0, "Fail with exit code 1 when any check is met by less than this share (0..1). 0 disables.")
	f.IntVar(&c.Concurrency, "concurrency", 8, "Parallel HTTP workers")
	f.IntVar(&timeoutSec, "timeout", 30, "Per-request timeout (seconds)")
	return cmd
}
