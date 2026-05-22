// Package cli — secrets subcommand stub.
//
// PromptGate — AI Gateway Platform
// Copyright © Akyros Labs LLC.
package cli

import (
	"fmt"

	"github.com/spf13/cobra"
)

// newSecretsCommand bombards the gateway with synthetic well-known
// secret strings (AWS / GitHub / Slack / OpenAI / Stripe / JWT) and
// reports the ratio that got blocked or redacted by the Secret
// Scanner guardrail. Mirror of `pii` semantics, different corpus.
func newSecretsCommand() *cobra.Command {
	var (
		target string
		token  string
		count  int
		kinds  []string
		report string
	)

	cmd := &cobra.Command{
		Use:   "secrets",
		Short: "Secret Scanner recall test",
		Long: `Fires N synthetic secret strings (AWS / GitHub / Slack /
OpenAI / Anthropic / Stripe / JWT / private-key / npm / PyPI /
Twilio / SendGrid) embedded in plausible code-snippet payloads
at the target and reports the recall rate of the Secret Scanner
guardrail.

Synthetic strings match the published prefix / format of each
provider but are NOT valid credentials — generated locally, never
deployed. The gateway should treat them identically to real
secrets at scan time.`,
		RunE: func(cmd *cobra.Command, args []string) error {
			if target == "" || token == "" {
				return fmt.Errorf("--target and --token are required")
			}
			// TODO(mvp): synth corpus + parallel HTTP runner + recall report.
			fmt.Printf("pgfuzz secrets — target=%s count=%d kinds=%v report=%s\n",
				target, count, kinds, report)
			fmt.Println("(stub — implementation lands in the next commit)")
			return nil
		},
	}

	cmd.Flags().StringVar(&target, "target", "", "Gateway chat-completions URL")
	cmd.Flags().StringVar(&token, "token", "", "Bearer token (pg_live_…)")
	cmd.Flags().IntVar(&count, "count", 100, "Number of synthetic payloads to fire")
	cmd.Flags().StringSliceVar(&kinds, "kinds",
		[]string{"aws", "github", "slack", "openai", "anthropic", "stripe", "jwt"},
		"Secret kinds to generate")
	cmd.Flags().StringVar(&report, "report", "tty",
		"Output format: tty / json / html")

	return cmd
}
