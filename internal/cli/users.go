// Package cli — users subcommand (end-user limits and key policies).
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
	"github.com/promptgate-ai/pgfuzz/internal/users"
	"github.com/spf13/cobra"
)

// runUsers runs one probe and summarises it; shared by the subcommand
// and plan stages.
func runUsers(ctx context.Context, c users.Config) (report.Summary, error) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Minute)
	defer cancel()
	started := time.Now()
	results, err := users.Probe(ctx, c)
	if err != nil {
		return report.Summary{}, err
	}
	summary := report.Aggregate(results, users.Classify, started, c.Target)
	summary.Run.Mode = "users"
	return summary, nil
}

func newUsersCommand() *cobra.Command {
	var (
		c                      users.Config
		reportKind, outputPath string
		timeoutSec             int
		minRate                float64
	)
	cmd := &cobra.Command{
		Use:   "users",
		Short: "End-user test: per-user rate limits and key policies",
		Long: `Checks how the gateway treats end users named in a header
(X-PromptGate-User by default). Every request expects a status; the
report shows how many got it.

  --expect isolated  every user uses up --per-user requests (200), one
                     more is refused (429), and users not seen before
                     still pass (200). Configure the gateway with a
                     per-user limit of exactly --per-user in a period
                     longer than the run, and no key limit below
                     users × (per-user + 2).
  --expect required  the key requires an id: without one 400, with 200.
  --expect ignored   the key ignores ids: one id sends --per-user + 1
                     requests and none is limited.

Ids are unique per run, so reruns don't meet earlier counters.`,
		Example: `  pgfuzz users --target http://127.0.0.1:7878/v1/chat/completions \
    --token pg_… --per-user 3 --min-rate 1`,
		RunE: func(cmd *cobra.Command, args []string) error {
			if c.Target == "" || c.Token == "" {
				return fmt.Errorf("--target and --token are required")
			}
			c.Timeout = time.Duration(timeoutSec) * time.Second
			fmt.Fprintf(os.Stderr, "pgfuzz users: %s, %d user(s) against %s …\n", c.Expect, c.Users, c.Target)
			summary, err := runUsers(cmd.Context(), c)
			if err != nil {
				return err
			}
			return finalize(os.Stdout, summary, finalizeOptions{ReportKind: reportKind, OutputPath: outputPath, MinRecall: minRate})
		},
	}
	f := cmd.Flags()
	f.StringVar(&c.Target, "target", "", "Gateway chat-completions URL")
	f.StringVar(&c.Token, "token", "", "Bearer token (pg_…)")
	f.StringVar(&c.Model, "model", "openai:gpt-4o-mini", "Model identifier the gateway should route to")
	f.StringVar(&c.Expect, "expect", users.Isolated, "What to check: isolated, required or ignored")
	f.StringVar(&c.Header, "user-header", users.DefaultHeader, "Request header carrying the user id")
	f.IntVar(&c.Users, "users", users.DefaultUsers, "Distinct users")
	f.IntVar(&c.PerUser, "per-user", 0, "The gateway's per-user limit (isolated, ignored)")
	f.StringVar(&reportKind, "report", "tty", "Stdout format: tty / json")
	f.StringVar(&outputPath, "output", "", "Optional path — also write the JSON summary to this file (CI artifact)")
	f.Float64Var(&minRate, "min-rate", 0, "Fail with exit code 1 when any check is met by less than this share (0..1). 0 disables.")
	f.IntVar(&c.Concurrency, "concurrency", 16, "Parallel HTTP workers")
	f.IntVar(&timeoutSec, "timeout", 30, "Per-request timeout (seconds)")
	return cmd
}
