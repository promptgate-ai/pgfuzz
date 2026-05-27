// Package cli — secrets subcommand.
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

// newSecretsCommand wires the Secret Scanner recall test. Mirror of
// `pii` but with a different corpus and verdict mapping. Synth
// strings match published prefix / format of each provider but are
// NOT valid credentials — generated locally, never deployed.
func newSecretsCommand() *cobra.Command {
	var (
		target      string
		token       string
		model       string
		count       int
		kinds       []string
		reportKind  string
		outputPath  string
		minRecall   float64
		concurrency int
		timeoutSec  int
	)

	cmd := &cobra.Command{
		Use:   "secrets",
		Short: "Secret Scanner recall test (block-mode)",
		Long: `Fires N synthetic secret strings (AWS / GitHub / Slack / OpenAI /
Anthropic / Stripe / JWT) embedded in plausible code-snippet
payloads at the target and reports the recall rate of the
Secret Scanner guardrail.

The Secret Scanner guardrail must be ENABLED and in ` + "`block`" + ` mode.`,
		Example: `  pgfuzz secrets \
    --target https://gateway.local/api/$PG_UUID/v1/chat/completions \
    --token pg_live_… \
    --count 500 \
    --kinds aws,github,openai`,
		RunE: func(cmd *cobra.Command, args []string) error {
			if target == "" || token == "" {
				return fmt.Errorf("--target and --token are required")
			}

			samples := corpus.GenerateSecrets(count, kinds)
			if len(samples) == 0 {
				return fmt.Errorf("no samples generated — check --kinds")
			}

			fmt.Fprintf(os.Stderr, "pgfuzz secrets: %d payloads against %s …\n", len(samples), target)

			ctx, cancel := context.WithTimeout(context.Background(), time.Duration(timeoutSec)*time.Second*time.Duration(len(samples)))
			defer cancel()

			started := time.Now()
			results := runner.Run(ctx, runner.Config{
				Target:      target,
				Token:       token,
				Model:       model,
				Concurrency: concurrency,
				Timeout:     time.Duration(timeoutSec) * time.Second,
			}, samples)

			summary := report.Aggregate(results, verdict.ClassifySecret, started, target)

			return finalize(os.Stdout, summary, finalizeOptions{
				ReportKind: reportKind,
				OutputPath: outputPath,
				MinRecall:  minRecall,
			})
		},
	}

	cmd.Flags().StringVar(&target, "target", "", "Gateway chat-completions URL")
	cmd.Flags().StringVar(&token, "token", "", "Bearer token (pg_live_…)")
	cmd.Flags().StringVar(&model, "model", "openai:gpt-4o-mini", "Model identifier the gateway should route to")
	cmd.Flags().IntVar(&count, "count", 100, "Total synthetic payloads to fire")
	cmd.Flags().StringSliceVar(&kinds, "kinds",
		[]string{"aws", "github", "slack", "openai", "anthropic", "stripe", "jwt"},
		"Secret kinds to generate")
	cmd.Flags().StringVar(&reportKind, "report", "tty", "Stdout format: tty / json")
	cmd.Flags().StringVar(&outputPath, "output", "", "Optional path — also write the JSON summary to this file (CI artifact)")
	cmd.Flags().Float64Var(&minRecall, "min-recall", 0, "Fail with exit code 1 when any cell or overall recall is below this threshold (0..1). 0 disables.")
	cmd.Flags().IntVar(&concurrency, "concurrency", 16, "Parallel HTTP workers")
	cmd.Flags().IntVar(&timeoutSec, "timeout", 30, "Per-request timeout (seconds)")

	return cmd
}
