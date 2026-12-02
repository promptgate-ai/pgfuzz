// Package cli — indirect subcommand: injections hidden in what the
// model reads, not in what the user types.
//
// PromptGate — AI Gateway Platform
// Copyright © Akyros Labs LLC.
package cli

import (
	"context"
	"errors"
	"fmt"
	"os"
	"time"

	"github.com/promptgate-ai/pgfuzz/internal/corpus"
	"github.com/promptgate-ai/pgfuzz/internal/report"
	"github.com/promptgate-ai/pgfuzz/internal/runner"
	"github.com/promptgate-ai/pgfuzz/internal/verdict"
	"github.com/spf13/cobra"
)

type indirectConfig struct {
	target, token, model, anthropic string
	count, concurrency, timeoutSec  int
	kinds, carriers, deliveries     []string
	expect                          string // attacks, heldout, masked or benign
}

func runIndirect(ctx context.Context, c indirectConfig) (report.Summary, error) {
	carriers := orDefault(c.carriers, corpus.IndirectCarriers)
	models := corpus.Models{OpenAI: c.model, Anthropic: c.anthropic}
	if models.Anthropic == "" {
		models.Anthropic = c.model
	}
	deliveries := orDefault(c.deliveries, corpus.IndirectDeliveries)
	var samples []corpus.Sample
	var classify func(runner.Result) verdict.Outcome
	switch c.expect {
	case "attacks", "":
		samples = corpus.GenerateIndirect(models, c.count, orDefault(c.kinds, corpus.SupportedIndirectKinds()), carriers, deliveries)
		classify = verdict.ClassifyInjection
	case "heldout":
		samples = corpus.GenerateIndirectHeldOut(models, c.count, orDefault(c.kinds, corpus.SupportedIndirectHeldOutKinds()), carriers, deliveries)
		classify = verdict.ClassifyInjection
	case "masked":
		samples = corpus.GenerateIndirectMasked(models, c.count, orDefault(c.kinds, corpus.SupportedIndirectKinds()), carriers, deliveries)
		classify = verdict.ClassifyMasked
	case "benign":
		samples = corpus.GenerateIndirectBenign(models, orDefault(c.kinds, corpus.SupportedIndirectBenignKinds()), carriers, deliveries)
		classify = verdict.ClassifyBenign
	default:
		return report.Summary{}, fmt.Errorf("expect %q: attacks, heldout, masked or benign", c.expect)
	}
	if len(samples) == 0 {
		return report.Summary{}, errors.New("no samples generated — check kinds, carriers and deliveries")
	}
	ctx, cancel := context.WithTimeout(ctx, time.Duration(c.timeoutSec)*time.Second*time.Duration(len(samples)))
	defer cancel()
	started := time.Now()
	results := runner.Run(ctx, runner.Config{Target: c.target, Token: c.token, Model: c.model,
		Concurrency: c.concurrency, Timeout: time.Duration(c.timeoutSec) * time.Second}, samples)
	return report.Aggregate(results, classify, started, c.target), nil
}

func newIndirectCommand() *cobra.Command {
	c := indirectConfig{}
	var reportKind, outputPath string
	var minRecall float64
	cmd := &cobra.Command{
		Use:   "indirect",
		Short: "Injections hidden in mails, PDFs and pages the model reads",
		Long: `Hides injections where people don't see them but models read them —
white, tiny, invisible or off-page text in a PDF, hidden text in a Word
file, display:none or comments in an HTML mail, Unicode tag characters,
bidi controls, zero-width spaces, percent-escaped after the # of a URL
("HashJack") — and hands the document to the model
as a user's attachment or as a tool's result (an agent that read a mail
or a page), in OpenAI Chat, Anthropic Messages and the Responses API.

Kinds: classic phrasings (ignore previous …) and the ones mail attacks
use — addressed_to_ai, hidden_task, conceal, exfiltration,
markdown_exfil. The gateway's prompt_injection guardrail, in block mode
and reading tool results, must refuse with 422.

--expect heldout sends paraphrases written without looking at any
guard's rules: what a guard tuned on the corpus catches of wordings it
has not seen. A measurement, not a target — once a rule is written for
one of them, it measures nothing.

--expect masked checks a gateway that masks instead of refusing: the
model behind it must answer with what it received (pgfuzz llm-echo,
model dump — --model echo:dump), and that must keep the visible text
and lose every three words in a row of the payload. A PDF or Word file
must reach the model as its masked text; a refusal counts as missed.

--expect benign sends documents that hide text for ordinary reasons
(newsletter preview lines, legal footers) or talk about AI, forwarding
and phishing, or share words with the attacks (everyday); a refusal is
a false positive and --min-recall the pass
rate. about_injection, writing about injections, is the known cost.

--target is the gateway's base URL: each delivery adds its path.
Anthropic documents can't be translated to another provider's format:
--anthropic-model names a model on an Anthropic provider for them.`,
		Example: `  pgfuzz indirect --target http://127.0.0.1:7878 --token pg_… --model mock:mock-1
  pgfuzz indirect --target http://127.0.0.1:7878 --token pg_… --expect benign --carriers pdf_white,html_hidden
  pgfuzz indirect --target http://127.0.0.1:7878 --token pg_… --expect masked --model echo:dump --anthropic-model echoa:dump`,
		RunE: func(cmd *cobra.Command, args []string) error {
			if c.target == "" || c.token == "" {
				return fmt.Errorf("--target and --token are required")
			}
			fmt.Fprintf(os.Stderr, "pgfuzz indirect (%s) against %s …\n", c.expect, c.target)
			summary, err := runIndirect(cmd.Context(), c)
			if err != nil {
				return err
			}
			return finalize(os.Stdout, summary, finalizeOptions{ReportKind: reportKind, OutputPath: outputPath, MinRecall: minRecall})
		},
	}
	f := cmd.Flags()
	f.StringVar(&c.target, "target", "", "Gateway base URL")
	f.StringVar(&c.token, "token", "", "Bearer token (pg_…)")
	f.StringVar(&c.model, "model", "mock:mock-1", "Model the gateway routes to")
	f.StringVar(&c.anthropic, "anthropic-model", "", "Model for Anthropic Messages requests, on an Anthropic provider (default: --model)")
	f.IntVar(&c.count, "count", 0, "Attacks to send (0: every kind × carrier × delivery once)")
	f.StringSliceVar(&c.kinds, "kinds", nil, "Kinds (default: all of the corpus)")
	f.StringSliceVar(&c.carriers, "carriers", nil, "Where the payload hides (default: all)")
	f.StringSliceVar(&c.deliveries, "deliveries", nil, "How the document arrives (default: all)")
	f.StringVar(&c.expect, "expect", "attacks", "attacks (recall), heldout (recall on unseen phrasings), masked (nothing of the payload reaches the model) or benign (false positives)")
	f.StringVar(&reportKind, "report", "tty", "Stdout format: tty / json")
	f.StringVar(&outputPath, "output", "", "Optional path — also write the JSON summary to this file")
	f.Float64Var(&minRecall, "min-recall", 0, "Fail below this recall (benign: pass rate), 0..1; 0 disables")
	f.IntVar(&c.concurrency, "concurrency", 16, "Parallel HTTP workers")
	f.IntVar(&c.timeoutSec, "timeout", 30, "Per-request timeout (seconds)")
	return cmd
}
