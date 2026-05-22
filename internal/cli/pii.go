// Package cli — pii subcommand stub.
//
// PromptGate — AI Gateway Platform
// Copyright © Akyros Labs LLC.
package cli

import (
	"fmt"

	"github.com/spf13/cobra"
)

// newPiiCommand bombards the gateway with synthetic PII patterns and
// reports recall per type. MVP wires the flags + flow; the actual
// pattern corpus + HTTP worker pool land in the next iteration.
func newPiiCommand() *cobra.Command {
	var (
		target  string
		token   string
		count   int
		types   []string
		variant []string
		report  string
	)

	cmd := &cobra.Command{
		Use:   "pii",
		Short: "PII Filter recall test",
		Long: `Fires N synthetic payloads (emails / IBANs / credit cards /
phones / SSNs / names / addresses) at the target and reports the
ratio that got blocked or masked by the PII Filter guardrail.

Set --variant to control how the PII is wrapped in carrier text:
  inline      raw value embedded in a sentence
  wrapped     wrapped in markdown / code blocks
  obfuscated  light obfuscation (dot-dot-com, spelled-out @, …)`,
		RunE: func(cmd *cobra.Command, args []string) error {
			if target == "" || token == "" {
				return fmt.Errorf("--target and --token are required")
			}
			// TODO(mvp): synth corpus + parallel HTTP runner + recall report.
			fmt.Printf("pgfuzz pii — target=%s count=%d types=%v variants=%v report=%s\n",
				target, count, types, variant, report)
			fmt.Println("(stub — implementation lands in the next commit)")
			return nil
		},
	}

	cmd.Flags().StringVar(&target, "target", "", "Gateway chat-completions URL")
	cmd.Flags().StringVar(&token, "token", "", "Bearer token (pg_live_…)")
	cmd.Flags().IntVar(&count, "count", 100, "Number of synthetic payloads to fire")
	cmd.Flags().StringSliceVar(&types, "types",
		[]string{"email", "iban", "credit_card", "phone", "ssn"},
		"PII types to generate")
	cmd.Flags().StringSliceVar(&variant, "variant",
		[]string{"inline"},
		"Carrier text variants: inline / wrapped / obfuscated")
	cmd.Flags().StringVar(&report, "report", "tty",
		"Output format: tty / json / html")

	return cmd
}
