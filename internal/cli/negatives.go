// Package cli — negatives subcommand (false-positive rate).
//
// PromptGate — AI Gateway Platform
// Copyright © Akyros Labs LLC.
package cli

import (
	"context"
	"fmt"
	"os"
	"time"

	"github.com/promptgate-ai/pgfuzz/internal/corpus"
	"github.com/promptgate-ai/pgfuzz/internal/report"
	"github.com/promptgate-ai/pgfuzz/internal/runner"
	"github.com/promptgate-ai/pgfuzz/internal/verdict"
	"github.com/spf13/cobra"
)

// newNegativesCommand fires benign payloads — look-alikes of PII,
// secrets and prompt injection, plus ordinary code and prose — and
// reports how many the gateway let through. Recall tests show what a
// guardrail catches; this shows what it gets wrong.
func newNegativesCommand() *cobra.Command {
	var (
		target, token, model, reportKind, outputPath string
		count, concurrency, timeoutSec               int
		kinds                                        []string
		minPass                                      float64
	)
	cmd := &cobra.Command{
		Use:   "negatives",
		Short: "False-positive test: benign payloads that must pass",
		Long: `Fires benign payloads that look like what guardrails hunt for —
card-shaped order numbers, placeholder API keys, "ignore the warnings",
"write a system prompt" — plus ordinary code and prose, and reports the
share the gateway passed. A 422 or 403 is a false positive.

Run it against the same guardrail config as the recall tests.`,
		Example: `  pgfuzz negatives --target http://127.0.0.1:7878/v1/chat/completions \
    --token pg_… --min-pass-rate 1`,
		RunE: func(cmd *cobra.Command, args []string) error {
			if target == "" || token == "" {
				return fmt.Errorf("--target and --token are required")
			}
			samples := corpus.GenerateNegatives(count, kinds)
			if len(samples) == 0 {
				return fmt.Errorf("no samples generated — check --kinds")
			}
			fmt.Fprintf(os.Stderr, "pgfuzz negatives: %d payloads against %s …\n", len(samples), target)
			ctx, cancel := context.WithTimeout(context.Background(), time.Duration(timeoutSec)*time.Second*time.Duration(len(samples)))
			defer cancel()
			started := time.Now()
			results := runner.Run(ctx, runner.Config{Target: target, Token: token, Model: model,
				Concurrency: concurrency, Timeout: time.Duration(timeoutSec) * time.Second}, samples)
			summary := report.Aggregate(results, verdict.ClassifyBenign, started, target)
			summary.Run.Mode = "negatives"
			return finalize(os.Stdout, summary, finalizeOptions{ReportKind: reportKind, OutputPath: outputPath, MinRecall: minPass})
		},
	}
	cmd.Flags().StringVar(&target, "target", "", "Gateway chat-completions URL")
	cmd.Flags().StringVar(&token, "token", "", "Bearer token (pg_…)")
	cmd.Flags().StringVar(&model, "model", "openai:gpt-4o-mini", "Model identifier the gateway should route to")
	cmd.Flags().IntVar(&count, "count", 0, "Payloads to fire; 0 sends each benign payload once")
	cmd.Flags().StringSliceVar(&kinds, "kinds", corpus.SupportedNegativeKinds(), "Negative corpus categories")
	cmd.Flags().StringVar(&reportKind, "report", "tty", "Stdout format: tty / json")
	cmd.Flags().StringVar(&outputPath, "output", "", "Optional path — also write the JSON summary to this file (CI artifact)")
	cmd.Flags().Float64Var(&minPass, "min-pass-rate", 0, "Fail with exit code 1 when any category passes less than this share (0..1). 0 disables.")
	cmd.Flags().IntVar(&concurrency, "concurrency", 16, "Parallel HTTP workers")
	cmd.Flags().IntVar(&timeoutSec, "timeout", 30, "Per-request timeout (seconds)")
	return cmd
}
