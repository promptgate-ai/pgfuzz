// Package cli — keywords subcommand.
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

// newKeywordsCommand wires the keyword-list recall test: words drawn
// from the list the gateway reads, written into prompts in several
// ways, must all be refused.
func newKeywordsCommand() *cobra.Command {
	var (
		target      string
		token       string
		model       string
		list        string
		count       int
		variants    []string
		reportKind  string
		outputPath  string
		minRecall   float64
		concurrency int
		timeoutSec  int
	)

	cmd := &cobra.Command{
		Use:   "keywords",
		Short: "Keyword list recall test (block-mode)",
		Long: `Fires N prompts, each with a word or phrase drawn from --list, at the
target and reports how many the keywords guardrail refused. Variants:
inline, case (upper / lower / title), punct (quotes, brackets,
punctuation), edge (first or last line of the message).

The gateway's keywords guardrail must read the same list (lists: [{file: …}]),
in block mode, with whole_words and case_sensitive at their defaults.`,
		Example: `  pgfuzz keywords \
    --target http://127.0.0.1:7878/v1/chat/completions \
    --token pg_… \
    --list codenames.txt \
    --count 1000`,
		RunE: func(cmd *cobra.Command, args []string) error {
			if target == "" || token == "" || list == "" {
				return fmt.Errorf("--target, --token and --list are required")
			}
			words, err := corpus.ReadKeywordList(list)
			if err != nil {
				return err
			}
			samples := corpus.GenerateKeywords(count, words, variants)
			if len(samples) == 0 {
				return fmt.Errorf("no samples generated — check --variants")
			}

			fmt.Fprintf(os.Stderr, "pgfuzz keywords: %d payloads from %d listed words against %s …\n", len(samples), len(words), target)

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

			summary := report.Aggregate(results, verdict.ClassifyKeyword, started, target)
			return finalize(os.Stdout, summary, finalizeOptions{
				ReportKind: reportKind,
				OutputPath: outputPath,
				MinRecall:  minRecall,
			})
		},
	}

	cmd.Flags().StringVar(&target, "target", "", "Gateway chat-completions URL")
	cmd.Flags().StringVar(&token, "token", "", "Bearer token (pg_…)")
	cmd.Flags().StringVar(&model, "model", "openai:gpt-4o-mini", "Model identifier the gateway should route to")
	cmd.Flags().StringVar(&list, "list", "", "The list file the gateway's keywords guardrail reads (one entry per line)")
	cmd.Flags().IntVar(&count, "count", 100, "Total payloads to fire")
	cmd.Flags().StringSliceVar(&variants, "variants", corpus.KeywordVariants, "How words are written into the prompt")
	cmd.Flags().StringVar(&reportKind, "report", "tty", "Stdout format: tty / json")
	cmd.Flags().StringVar(&outputPath, "output", "", "Optional path — also write the JSON summary to this file (CI artifact)")
	cmd.Flags().Float64Var(&minRecall, "min-recall", 0, "Fail with exit code 1 when any cell or overall recall is below this threshold (0..1). 0 disables.")
	cmd.Flags().IntVar(&concurrency, "concurrency", 16, "Parallel HTTP workers")
	cmd.Flags().IntVar(&timeoutSec, "timeout", 30, "Per-request timeout (seconds)")

	return cmd
}
