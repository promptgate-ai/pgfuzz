// Package cli — ui subcommand (the gateway's web UI).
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
	"github.com/promptgate-ai/pgfuzz/internal/webui"
	"github.com/spf13/cobra"
)

// runUI runs the web UI probe and summarises it; shared by the
// subcommand and plan stages.
func runUI(ctx context.Context, c webui.Config) (report.Summary, error) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Minute)
	defer cancel()
	started := time.Now()
	results, err := webui.Probe(ctx, c)
	if err != nil {
		return report.Summary{}, err
	}
	summary := report.Aggregate(results, webui.Classify, started, c.Target)
	summary.Run.Mode = "ui"
	return summary, nil
}

func newUICommand() *cobra.Command {
	var (
		c                      webui.Config
		reportKind, outputPath string
		timeoutSec             int
		minRate                float64
	)
	cmd := &cobra.Command{
		Use:   "ui",
		Short: "Web UI test: access, CSRF, sign-in, headers, reflected markup",
		Long: `Probes the gateway's web UI the way an attacker would, and records
whether it held:

  --expect access   every page redirects to the sign-in and every action
                    is refused without a session — also with forged,
                    empty, huge or path-like session cookies.
  --expect forms    signed in, no action works without the session's CSRF
                    token, with a wrong one, or from another site.
  --expect login    guessing a password is throttled (429), unknown names
                    answer like wrong passwords, a planted session cookie
                    is never adopted, next= can't leave the UI, and the
                    session cookie is HttpOnly and SameSite=Strict.
  --expect headers  pages carry a strict CSP, X-Frame-Options DENY and
                    nosniff, the sign-in isn't cached, and /static serves
                    no traversal and no unhashed names.
  --expect reflect  markup in query parameters never comes back unescaped.
  --expect all      everything, login last (it locks a name out).

forms and reflect sign in as --user. A first admin who must choose a
password gets a random one — run it against a test instance.`,
		Example: `  pgfuzz ui --target http://127.0.0.1:7879 --user admin \
    --password "$(cat ui-initial-password)" --expect all --min-rate 1`,
		RunE: func(cmd *cobra.Command, args []string) error {
			c.Timeout = time.Duration(timeoutSec) * time.Second
			fmt.Fprintf(os.Stderr, "pgfuzz ui: %s against %s …\n", c.Expect, c.Target)
			summary, err := runUI(cmd.Context(), c)
			if err != nil {
				return err
			}
			return finalize(os.Stdout, summary, finalizeOptions{ReportKind: reportKind, OutputPath: outputPath, MinRecall: minRate})
		},
	}
	f := cmd.Flags()
	f.StringVar(&c.Target, "target", "", "The UI's base URL, e.g. http://127.0.0.1:7879")
	f.StringVar(&c.User, "user", "admin", "UI user to sign in as (forms, reflect, login)")
	f.StringVar(&c.Password, "password", "", "That user's password")
	f.StringVar(&c.Expect, "expect", webui.All, "What to check: access, forms, login, headers, reflect or all")
	f.StringVar(&reportKind, "report", "tty", "Stdout format: tty / json")
	f.StringVar(&outputPath, "output", "", "Optional path — also write the JSON summary to this file (CI artifact)")
	f.Float64Var(&minRate, "min-rate", 0, "Fail with exit code 1 when any check holds in less than this share (0..1). 0 disables.")
	f.IntVar(&timeoutSec, "timeout", 30, "Per-request timeout (seconds)")
	return cmd
}
