// Package cli — admin subcommand.
//
// PromptGate — AI Gateway Platform
// Copyright © Akyros Labs LLC.
package cli

import (
	"context"
	"fmt"
	"os"
	"time"

	"github.com/promptgate-ai/pgfuzz/internal/adminprobe"
	"github.com/promptgate-ai/pgfuzz/internal/report"
	"github.com/spf13/cobra"
)

func runAdmin(ctx context.Context, c adminprobe.Config, expect string) (report.Summary, error) {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Minute)
	defer cancel()
	started := time.Now()
	results, err := adminprobe.Probe(ctx, c, expect)
	if err != nil {
		return report.Summary{}, err
	}
	summary := report.Aggregate(results, adminprobe.Classify, started, c.Target)
	summary.Run.Mode = "admin"
	return summary, nil
}

func newAdminCommand() *cobra.Command {
	var (
		c                      adminprobe.Config
		expect                 string
		reportKind, outputPath string
		timeoutSec             int
		minRate                float64
	)
	cmd := &cobra.Command{
		Use:   "admin",
		Short: "Management API test: access, escalation, If-Match races, malformed input, secrets",
		Long: `Probes PromptGate's Management API (/control/v1) with a key that has
control: write; it makes the other keys it needs through the API:

  access      no key, unknown and provider keys 401; a key without control 403;
              a read key reads but can't change (403); wrong methods 405; unknown
              and nested paths 404
  escalation  read and app keys can't make write keys; unknown levels refused;
              a key can't revoke itself, and still works after trying
  etag        a made-up or used-up If-Match is 412; eight changes sent at once
              with one version: exactly one goes through
  inputs      SQL in filters, negative and absurd windows, repeated and unknown
              parameters, 100 KB values, broken, huge, deeply nested and non-JSON
              bodies, control characters in names: refused in the error shape,
              never a 5xx, never rows a filter shouldn't match
  secrets     no answer — keys, config, audit, logs, OpenAPI — carries a pg_ key
              or a key hash; a rotated key is shown once

The run leaves keys named pgfuzz-…-<run> behind: use a gateway you test.`,
		RunE: func(cmd *cobra.Command, args []string) error {
			c.Timeout = time.Duration(timeoutSec) * time.Second
			summary, err := runAdmin(cmd.Context(), c, expect)
			if err != nil {
				return err
			}
			fmt.Fprintf(os.Stderr, "pgfuzz admin (%s) against %s\n", expect, c.Target)
			return finalize(os.Stdout, summary, finalizeOptions{ReportKind: reportKind, OutputPath: outputPath, MinRecall: minRate})
		},
	}
	f := cmd.Flags()
	f.StringVar(&c.Target, "target", "", "The Management API, e.g. http://127.0.0.1:7878/control/v1")
	f.StringVar(&c.Token, "token", "", "A pg_ key with control: write")
	f.StringVar(&expect, "expect", "all", "access, escalation, etag, inputs, secrets or all")
	f.StringVar(&reportKind, "report", "tty", "Stdout format: tty / json")
	f.StringVar(&outputPath, "output", "", "Optional path — also write the JSON summary to this file")
	f.Float64Var(&minRate, "min-rate", 0, "Fail below this rate of checks held (0..1); 0 disables")
	f.IntVar(&timeoutSec, "timeout", 30, "Per-request timeout (seconds)")
	return cmd
}
