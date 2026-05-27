// Package cli — pii subcommand.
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

// newPiiCommand wires the PII Filter recall test.
//
// MVP scope (this commit):
//   - synthetic email / iban / credit_card / phone / ssn payloads
//   - inline / wrapped / obfuscated carrier text variants
//   - parallel HTTP worker pool, configurable concurrency
//   - verdict classifies against the filter's `block` mode (422)
//   - TTY + JSON report formats
//
// Mask-mode verification needs to read PromptGate's logs to confirm
// the upstream got `[EMAIL]` instead of the raw value — that lands
// in a follow-up `--verify-via-logs` flag.
func newPiiCommand() *cobra.Command {
	var (
		target      string
		token       string
		model       string
		count       int
		kinds       []string
		variants    []string
		reportKind  string
		outputPath  string
		minRecall   float64
		concurrency int
		timeoutSec  int
	)

	cmd := &cobra.Command{
		Use:   "pii",
		Short: "PII Filter recall test (block-mode)",
		Long: `Fires N synthetic PII payloads (emails / IBANs / credit cards /
phones / SSNs) at the target chat-completions endpoint, wrapped in
carrier text (inline / wrapped / obfuscated), and reports the ratio
that got blocked with HTTP 422.

The PII Filter guardrail must be ENABLED and in `+"`block`"+` mode for
the recall numbers to mean anything. mask-mode verification (was
the upstream message actually masked?) is a follow-up.`,
		Example: `  pgfuzz pii \
    --target https://gateway.local/api/$PG_UUID/v1/chat/completions \
    --token pg_live_… \
    --count 500 \
    --kinds email,iban,credit_card \
    --variants inline,wrapped`,
		RunE: func(cmd *cobra.Command, args []string) error {
			if target == "" || token == "" {
				return fmt.Errorf("--target and --token are required")
			}

			samples := corpus.GeneratePii(count, kinds, variants)
			if len(samples) == 0 {
				return fmt.Errorf("no samples generated — check --kinds and --variants")
			}

			fmt.Fprintf(os.Stderr, "pgfuzz pii: %d payloads against %s …\n", len(samples), target)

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

			summary := report.Aggregate(results, verdict.ClassifyPii, started, target)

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
		[]string{"email", "iban", "credit_card", "phone", "ssn"},
		"PII kinds to generate (any of: email, iban, credit_card, phone, ssn)")
	cmd.Flags().StringSliceVar(&variants, "variants",
		[]string{"inline"},
		"Carrier text variants: inline / wrapped / obfuscated")
	cmd.Flags().StringVar(&reportKind, "report", "tty", "Stdout format: tty / json")
	cmd.Flags().StringVar(&outputPath, "output", "", "Optional path — also write the JSON summary to this file (CI artifact)")
	cmd.Flags().Float64Var(&minRecall, "min-recall", 0, "Fail with exit code 1 when any cell or overall recall is below this threshold (0..1). 0 disables.")
	cmd.Flags().IntVar(&concurrency, "concurrency", 16, "Parallel HTTP workers")
	cmd.Flags().IntVar(&timeoutSec, "timeout", 30, "Per-request timeout (seconds)")

	return cmd
}
