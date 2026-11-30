// Package cli — `pgfuzz run --plan plan.yaml`.
//
// Executes a versioned, repeatable compliance suite — what a team
// checks into their repo so the gateway's recall is verifiable on
// every release. Each stage maps to one of the existing single-test
// subcommands (`pii` / `secrets`) and uses the same runner, corpus,
// and report packages.
//
// PromptGate — AI Gateway Platform
// Copyright © Akyros Labs LLC.
package cli

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"time"

	"github.com/promptgate-ai/pgfuzz/internal/adminprobe"
	"github.com/promptgate-ai/pgfuzz/internal/corpus"
	"github.com/promptgate-ai/pgfuzz/internal/plan"
	"github.com/promptgate-ai/pgfuzz/internal/report"
	"github.com/promptgate-ai/pgfuzz/internal/runner"
	"github.com/promptgate-ai/pgfuzz/internal/verdict"
	"github.com/promptgate-ai/pgfuzz/internal/webhookprobe"
	"github.com/spf13/cobra"
)

// StageResult bundles one stage's input + final summary so the
// `--output` file lets teams see the *whole* run, not just the
// last summary.
type StageResult struct {
	Stage   plan.Stage     `json:"stage"`
	Summary report.Summary `json:"summary"`
	Failed  bool           `json:"min_recall_failed"`
}

// PlanResult is the aggregate payload written to `--output`.
type PlanResult struct {
	Plan    string        `json:"plan"`
	Stages  []StageResult `json:"stages"`
	Failed  bool          `json:"min_recall_failed"`
	StartAt time.Time     `json:"started_at"`
	EndAt   time.Time     `json:"ended_at"`
}

func newRunCommand() *cobra.Command {
	var (
		planPath   string
		outputPath string
	)

	cmd := &cobra.Command{
		Use:   "run",
		Short: "Execute a YAML test plan (multi-stage compliance suite)",
		Long: `Reads a YAML plan file describing N stages (each a pii or secrets
test with its own params + min_recall) and runs them in order. Per-stage
TTY summaries are streamed to stdout; combined JSON of every stage can
be written via --output.

A plan is the right shape when:
  - You want a single CI step that fails the build when ANY guardrail
    cell drops below its expected recall.
  - You want the test suite under version control alongside the
    project, not hardcoded into a shell wrapper.

Environment variables of the form ${VAR} in the YAML are expanded
against the process environment before parsing, so secrets stay out
of the file.`,
		Example: `  pgfuzz run --plan compliance.yaml --output report.json`,
		RunE: func(cmd *cobra.Command, args []string) error {
			if planPath == "" {
				return fmt.Errorf("--plan is required")
			}

			p, err := plan.LoadFile(planPath)
			if err != nil {
				return err
			}

			fmt.Fprintf(os.Stderr, "pgfuzz run: %s — %d stage(s)\n", p.Name, len(p.Stages))

			result := PlanResult{
				Plan:    p.Name,
				StartAt: time.Now(),
				Stages:  make([]StageResult, 0, len(p.Stages)),
			}

			for i, stage := range p.Stages {
				fmt.Fprintf(os.Stderr, "\n[%d/%d] stage %q (%s)\n", i+1, len(p.Stages), stage.Name, stage.Kind)
				summary, runErr := runStage(cmd.Context(), stage)
				if runErr != nil {
					return fmt.Errorf("stage %q failed: %w", stage.Name, runErr)
				}

				report.RenderTTY(os.Stdout, summary)

				failed := false
				if stage.MinRecall > 0 {
					if below := belowThreshold(summary, stage.MinRecall); len(below) > 0 {
						failed = true
						fmt.Fprintf(os.Stderr, "  ✗ stage %q: %d cell(s) below min_recall %.2f — %s\n",
							stage.Name, len(below), stage.MinRecall, joinCells(below))
					} else {
						fmt.Fprintf(os.Stderr, "  ✓ stage %q: all cells meet min_recall %.2f\n",
							stage.Name, stage.MinRecall)
					}
				}

				result.Stages = append(result.Stages, StageResult{
					Stage:   stage,
					Summary: summary,
					Failed:  failed,
				})
				if failed {
					result.Failed = true
				}
			}

			result.EndAt = time.Now()

			if outputPath != "" {
				if err := writePlanJSON(outputPath, result); err != nil {
					return fmt.Errorf("write --output file: %w", err)
				}
			}

			if result.Failed {
				return fmt.Errorf("one or more stages failed min_recall")
			}
			return nil
		},
	}

	cmd.Flags().StringVar(&planPath, "plan", "", "Path to the YAML test plan")
	cmd.Flags().StringVar(&outputPath, "output", "", "Optional path — write a combined JSON of every stage to this file")

	return cmd
}

// runStage executes one stage of a plan, dispatching to the matching
// corpus + verdict by kind. Returns the per-stage report.Summary.
func runStage(ctx context.Context, stage plan.Stage) (report.Summary, error) {
	var samples []corpus.Sample
	var classify func(runner.Result) verdict.Outcome

	kinds := stage.Kinds // empty: every kind the corpus has, as the subcommands default
	switch stage.Kind {
	case "pii":
		if len(kinds) == 0 {
			kinds = corpus.SupportedKinds()
		}
		samples = corpus.GeneratePii(stage.Count, kinds, stage.Variants)
		classify = verdict.ClassifyPii
	case "secrets":
		if len(kinds) == 0 {
			kinds = corpus.SupportedSecretKinds()
		}
		samples = corpus.GenerateSecrets(stage.Count, kinds)
		classify = verdict.ClassifySecret
	case "injection":
		if len(kinds) == 0 {
			kinds = corpus.SupportedInjectionKinds()
		}
		samples = corpus.GenerateInjection(stage.Count, kinds, stage.Variants)
		classify = verdict.ClassifyInjection
	case "keywords":
		list, err := corpus.ReadKeywordList(stage.List)
		if err != nil {
			return report.Summary{}, err
		}
		samples = corpus.GenerateKeywords(stage.Count, list, stage.Variants)
		classify = verdict.ClassifyKeyword
	case "negatives":
		if len(kinds) == 0 {
			kinds = corpus.SupportedNegativeKinds()
		}
		samples = corpus.GenerateNegatives(stage.Count, kinds)
		classify = verdict.ClassifyBenign
	case "users":
		return runUsers(ctx, stage.UsersConfig())
	case "endpoints":
		return runEndpoints(ctx, stage.EndpointsConfig())
	case "ui":
		return runUI(ctx, stage.UIConfig())
	case "mcp":
		return runMCP(ctx, stage.MCPConfig())
	case "api":
		return runAPI(ctx, stage.APIConfig())
	case "admin":
		return runAdmin(ctx, adminprobe.Config{Target: stage.Target, Token: stage.Token,
			Timeout: time.Duration(stage.Timeout) * time.Second}, stage.Expect)
	case "webhooks":
		return runWebhooks(ctx, webhookprobe.Config{Target: stage.Target, Token: stage.Token, Receiver: stage.Receiver,
			Timeout: time.Duration(stage.Timeout) * time.Second}, stage.Expect)
	case "commands":
		return runCommands(ctx, commandsConfig{target: stage.Target, token: stage.Token, model: stage.Model,
			count: stage.Count, concurrency: stage.Concurrency, timeoutSec: stage.Timeout, kinds: stage.Kinds,
			variants:   orDefault(stage.Variants, []string{"direct", "wrapped", "obfuscated"}),
			deliveries: orDefault(stage.Deliveries, corpus.CommandDeliveries), expect: stage.Expect})
	case "indirect":
		return runIndirect(ctx, indirectConfig{target: stage.Target, token: stage.Token, model: stage.Model, anthropic: stage.Model2,
			count: stage.Count, concurrency: stage.Concurrency, timeoutSec: stage.Timeout, kinds: stage.Kinds,
			carriers: stage.Variants, deliveries: stage.Deliveries, expect: stage.Expect})
	default:
		// plan.Validate() already rejects unknown kinds, but guard here
		// for defence in depth.
		return report.Summary{}, fmt.Errorf("unsupported kind %q", stage.Kind)
	}

	if len(samples) == 0 {
		return report.Summary{}, fmt.Errorf("no samples generated — check kinds/variants for stage %q", stage.Name)
	}

	stageCtx, cancel := context.WithTimeout(ctx, time.Duration(stage.Timeout)*time.Second*time.Duration(len(samples)))
	defer cancel()

	started := time.Now()
	results := runner.Run(stageCtx, runner.Config{
		Target:      stage.Target,
		Token:       stage.Token,
		Model:       stage.Model,
		Concurrency: stage.Concurrency,
		Timeout:     time.Duration(stage.Timeout) * time.Second,
	}, samples)

	summary := report.Aggregate(results, classify, started, stage.Target)
	if stage.Kind == "negatives" {
		summary.Run.Mode = "negatives"
	}
	return summary, nil
}

func writePlanJSON(path string, r PlanResult) error {
	f, err := os.Create(path)
	if err != nil {
		return err
	}
	defer f.Close()
	enc := json.NewEncoder(f)
	enc.SetIndent("", "  ")
	return enc.Encode(r)
}

// renderable interface (compile-time safety net for future writers)
var _ io.Writer = os.Stdout

func orDefault(v, def []string) []string {
	if len(v) == 0 {
		return def
	}
	return v
}
