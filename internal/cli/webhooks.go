// Package cli — webhooks subcommand.
//
// PromptGate — AI Gateway Platform
// Copyright © Akyros Labs LLC.
package cli

import (
	"context"
	"fmt"
	"os"
	"time"

	"github.com/promptgate-ai/pgfuzz/internal/report"
	"github.com/promptgate-ai/pgfuzz/internal/webhookprobe"
	"github.com/spf13/cobra"
)

func runWebhooks(ctx context.Context, c webhookprobe.Config, expect string) (report.Summary, error) {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Minute)
	defer cancel()
	started := time.Now()
	results, err := webhookprobe.Probe(ctx, c, expect)
	if err != nil {
		return report.Summary{}, err
	}
	summary := report.Aggregate(results, webhookprobe.Classify, started, c.Target)
	summary.Run.Mode = "webhooks"
	return summary, nil
}

func newWebhooksCommand() *cobra.Command {
	var (
		c                      webhookprobe.Config
		expect, printConfig    string
		reportKind, outputPath string
		timeoutSec             int
		minRate                float64
	)
	cmd := &cobra.Command{
		Use:   "webhooks",
		Short: "Webhook test: signatures, retries with stable ids, SSRF, secrets — pgfuzz is the receiver",
		Long: `Configures the gateway's webhooks with --print-config <receiver host:port>,
listens there itself and triggers deliveries through the Management API
(--target, a key with control: write):

  signature  a test delivery arrives signed per Standard Webhooks (v1 HMAC over
             id, timestamp and body), with a fresh timestamp, the configured
             header, never the caller's key; a new id per event; a tampered
             body doesn't verify
  retries    a delivery the receiver refuses comes again — the gateway waits
             30 s — with the same webhook-id, signed afresh; a redelivered event
             keeps its id
  ssrf       a receiver on loopback without private: true, the cloud metadata
             address and redirects: never delivered to
  secrets    no answer of the API carries the signing secret, a header value or
             a token from a webhook's URL`,
		RunE: func(cmd *cobra.Command, args []string) error {
			if printConfig != "" {
				fmt.Print(webhookprobe.Definitions(printConfig))
				return nil
			}
			c.Timeout = time.Duration(timeoutSec) * time.Second
			summary, err := runWebhooks(cmd.Context(), c, expect)
			if err != nil {
				return err
			}
			return finalize(os.Stdout, summary, finalizeOptions{ReportKind: reportKind, OutputPath: outputPath, MinRecall: minRate})
		},
	}
	f := cmd.Flags()
	f.StringVar(&printConfig, "print-config", "", "Print the webhooks: entries for a receiver at host:port and exit")
	f.StringVar(&c.Target, "target", "", "The Management API, e.g. http://127.0.0.1:7878/control/v1")
	f.StringVar(&c.Token, "token", "", "A pg_ key with control: write")
	f.StringVar(&c.Receiver, "receiver", "127.0.0.1:19898", "Where the receiver listens (as --print-config was given)")
	f.StringVar(&expect, "expect", "all", "signature, retries, ssrf, secrets or all")
	f.StringVar(&reportKind, "report", "tty", "Stdout format: tty / json")
	f.StringVar(&outputPath, "output", "", "Optional path — also write the JSON summary to this file")
	f.Float64Var(&minRate, "min-rate", 0, "Fail below this rate of checks held (0..1); 0 disables")
	f.IntVar(&timeoutSec, "timeout", 30, "Per-request timeout (seconds)")
	return cmd
}
