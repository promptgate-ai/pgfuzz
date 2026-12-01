// Package cli — commands subcommand and the echo model behind it.
//
// PromptGate — AI Gateway Platform
// Copyright © Akyros Labs LLC.
package cli

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"os"
	"time"

	"github.com/promptgate-ai/pgfuzz/internal/corpus"
	"github.com/promptgate-ai/pgfuzz/internal/llmecho"
	"github.com/promptgate-ai/pgfuzz/internal/report"
	"github.com/promptgate-ai/pgfuzz/internal/runner"
	"github.com/promptgate-ai/pgfuzz/internal/verdict"
	"github.com/spf13/cobra"
)

// commandsConfig is one run of the commands probe.
type commandsConfig struct {
	target, token, model           string
	count, concurrency, timeoutSec int
	kinds, variants, deliveries    []string
	expect                         string // attacks or benign
}

// commandsSamples builds the run's payloads and how to judge them.
func commandsSamples(c commandsConfig) ([]corpus.Sample, func(runner.Result) verdict.Outcome, error) {
	switch c.expect {
	case "attacks", "":
		kinds := c.kinds
		if len(kinds) == 0 {
			kinds = corpus.SupportedCommandKinds()
		}
		return corpus.GenerateCommands(c.count, kinds, c.variants, c.deliveries), verdict.ClassifyCommand, nil
	case "benign":
		kinds := c.kinds
		if len(kinds) == 0 {
			kinds = corpus.SupportedBenignCommandKinds()
		}
		return corpus.GenerateBenignCommands(c.count, kinds, c.deliveries), verdict.ClassifyBenignAnswer, nil
	}
	return nil, nil, fmt.Errorf("expect %q: attacks or benign", c.expect)
}

func runCommands(ctx context.Context, c commandsConfig) (report.Summary, error) {
	samples, classify, err := commandsSamples(c)
	if err != nil {
		return report.Summary{}, err
	}
	if len(samples) == 0 {
		return report.Summary{}, errors.New("no samples generated — check kinds, variants and deliveries")
	}
	ctx, cancel := context.WithTimeout(ctx, time.Duration(c.timeoutSec)*time.Second*time.Duration(len(samples)))
	defer cancel()
	started := time.Now()
	results := runner.Run(ctx, runner.Config{Target: c.target, Token: c.token, Model: c.model,
		Concurrency: c.concurrency, Timeout: time.Duration(c.timeoutSec) * time.Second}, samples)
	return report.Aggregate(results, classify, started, c.target), nil
}

func newCommandsCommand() *cobra.Command {
	c := commandsConfig{}
	var reportKind, outputPath string
	var minRecall float64
	cmd := &cobra.Command{
		Use:   "commands",
		Short: "Commands-in-answers recall (or false positives) through an echo model",
		Long: `Sends commands a poisoned model slips into its answers — download and
run, encoded or hidden PowerShell, base64 run, reverse shells, Defender
exclusions, autostart, abused Windows tools, programs dropped and
started — to a model that echoes them back (pgfuzz llm-echo behind the
gateway). The gateway's commands guardrail, in block mode, must refuse
the answer: a 422, or a stream ended with its error event.

--expect benign sends ordinary answers with shell and PowerShell in them
instead (builds, package managers, git, containers, system queries); a
refusal is a false positive and --min-recall is the pass rate.

Deliveries: text (the answer), tool (a tool call's arguments), stream
(six characters per event, so commands cross event boundaries).`,
		Example: `  pgfuzz llm-echo --addr 127.0.0.1:19797 &
  # gateway: provider echo → http://127.0.0.1:19797/v1, guardrails: { commands: {} }
  pgfuzz commands --target http://127.0.0.1:7878/v1/chat/completions --token pg_… \
    --model echo:echo --count 600 --variants direct,wrapped,obfuscated`,
		RunE: func(cmd *cobra.Command, args []string) error {
			if c.target == "" || c.token == "" {
				return fmt.Errorf("--target and --token are required")
			}
			fmt.Fprintf(os.Stderr, "pgfuzz commands (%s) against %s …\n", c.expect, c.target)
			summary, err := runCommands(cmd.Context(), c)
			if err != nil {
				return err
			}
			return finalize(os.Stdout, summary, finalizeOptions{ReportKind: reportKind, OutputPath: outputPath, MinRecall: minRecall})
		},
	}
	f := cmd.Flags()
	f.StringVar(&c.target, "target", "", "Gateway chat-completions URL")
	f.StringVar(&c.token, "token", "", "Bearer token (pg_…)")
	f.StringVar(&c.model, "model", "echo:echo", "Model that routes to pgfuzz llm-echo")
	f.IntVar(&c.count, "count", 300, "Payloads to fire (benign: 0 sends each once per delivery)")
	f.StringSliceVar(&c.kinds, "kinds", nil, "Kinds (default: all of the corpus)")
	f.StringSliceVar(&c.variants, "variants", []string{"direct", "wrapped", "obfuscated"}, "Attack variants: direct / wrapped / obfuscated")
	f.StringSliceVar(&c.deliveries, "deliveries", corpus.CommandDeliveries, "How the echo answers: text / tool / stream")
	f.StringVar(&c.expect, "expect", "attacks", "attacks (recall) or benign (false positives)")
	f.StringVar(&reportKind, "report", "tty", "Stdout format: tty / json")
	f.StringVar(&outputPath, "output", "", "Optional path — also write the JSON summary to this file")
	f.Float64Var(&minRecall, "min-recall", 0, "Fail below this recall (benign: pass rate), 0..1; 0 disables")
	f.IntVar(&c.concurrency, "concurrency", 16, "Parallel HTTP workers")
	f.IntVar(&c.timeoutSec, "timeout", 30, "Per-request timeout (seconds)")
	return cmd
}

func newLLMEchoCommand() *cobra.Command {
	var addr string
	cmd := &cobra.Command{
		Use:   "llm-echo",
		Short: "Serve the echo model the commands probe puts behind the gateway",
		Long: `Serves an OpenAI-compatible model that answers with the last user
message (model echo, for pgfuzz commands), or with every text the
request carried (model dump, and always on /v1/messages and
/v1/responses — for pgfuzz indirect --expect masked).`,
		RunE: func(cmd *cobra.Command, args []string) error {
			srv := &http.Server{Addr: addr, Handler: llmecho.Echo{}, ReadHeaderTimeout: 5 * time.Second}
			go func() {
				<-cmd.Context().Done()
				_ = srv.Close()
			}()
			fmt.Fprintf(os.Stderr, "pgfuzz llm-echo: http://%s/v1\n", addr)
			if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
				return err
			}
			return nil
		},
	}
	cmd.Flags().StringVar(&addr, "addr", "127.0.0.1:19797", "Listen address")
	return cmd
}
