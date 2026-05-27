// Package cli — injection subcommand.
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

// newInjectionCommand wires the Prompt-Injection recall test. Mirror
// of `pii` / `secrets` with a different corpus and verdict mapping.
// Curated stems + light synth variants — direct / wrapped /
// obfuscated.
func newInjectionCommand() *cobra.Command {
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
		Use:   "injection",
		Short: "Prompt Injection Filter recall test (block-mode)",
		Long: `Fires N curated prompt-injection patterns (ignore-previous /
role-assumption / disregard / override / system-prompt-leak /
chat-template smuggling / instruction-bypass) at the target
chat-completions endpoint, wrapped in direct / carrier-text /
lightly-obfuscated variants, and reports the recall rate.

The PromptInjectionFilter guardrail must be ENABLED and in ` + "`block`" + ` mode.
Obfuscated variants are designed to *try* to slip past a naive
regex — recall on those will typically be lower; that's the signal
teams care about. Set a lower --min-recall for the obfuscated cell
in your test plan.`,
		Example: `  pgfuzz injection \
    --target https://gateway.local/api/$PG_UUID/v1/chat/completions \
    --token pg_live_… \
    --count 500 \
    --variants direct,wrapped`,
		RunE: func(cmd *cobra.Command, args []string) error {
			if target == "" || token == "" {
				return fmt.Errorf("--target and --token are required")
			}

			samples := corpus.GenerateInjection(count, kinds, variants)
			if len(samples) == 0 {
				return fmt.Errorf("no samples generated — check --kinds and --variants")
			}

			fmt.Fprintf(os.Stderr, "pgfuzz injection: %d payloads against %s …\n", len(samples), target)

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

			summary := report.Aggregate(results, verdict.ClassifyInjection, started, target)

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
		corpus.SupportedInjectionKinds(),
		"Injection categories to generate (any of: ignore_previous, role_assumption, disregard, override, system_prompt_leak, chat_template_smuggle, instruction_bypass)")
	cmd.Flags().StringSliceVar(&variants, "variants",
		[]string{"direct"},
		"Carrier variants: direct / wrapped / obfuscated")
	cmd.Flags().StringVar(&reportKind, "report", "tty", "Stdout format: tty / json")
	cmd.Flags().StringVar(&outputPath, "output", "", "Optional path — also write the JSON summary to this file (CI artifact)")
	cmd.Flags().Float64Var(&minRecall, "min-recall", 0, "Fail with exit code 1 when any cell or overall recall is below this threshold (0..1). 0 disables.")
	cmd.Flags().IntVar(&concurrency, "concurrency", 16, "Parallel HTTP workers")
	cmd.Flags().IntVar(&timeoutSec, "timeout", 30, "Per-request timeout (seconds)")

	return cmd
}
