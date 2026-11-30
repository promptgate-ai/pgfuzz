// Package cli wires the cobra command tree.
//
// PromptGate — AI Gateway Platform
// Copyright © Akyros Labs LLC.
package cli

import (
	"github.com/spf13/cobra"
)

// Version is the human-readable build tag stamped by the release
// workflow via `-ldflags "-X github.com/promptgate-ai/pgfuzz/internal/cli.Version=v1.2.3"`.
// Defaults to "dev" for unversioned local builds.
var Version = "dev"

// NewRootCommand assembles every registered subcommand under
// `pgfuzz <verb>`. New categories slot in here as sibling files.
func NewRootCommand() *cobra.Command {
	root := &cobra.Command{
		Use:     "pgfuzz",
		Version: Version,
		Short:   "PromptGate recall / fuzz testing suite",
		Long: `pgfuzz bombards a live PromptGate gateway with synthetic
adversarial payloads and reports recall / false-positive / latency.

It is NOT a pentest in the formal sense — it tests statistical
recall of the gateway's built-in guardrails against synthetic
input. Real adversarial pentesting is human work.

Run against a TEST project — pgfuzz consumes real provider budget.`,
		SilenceUsage:  true,
		SilenceErrors: true,
	}

	root.AddCommand(newPiiCommand())
	root.AddCommand(newSecretsCommand())
	root.AddCommand(newKeywordsCommand())
	root.AddCommand(newInjectionCommand())
	root.AddCommand(newNegativesCommand())
	root.AddCommand(newUsersCommand())
	root.AddCommand(newEndpointsCommand())
	root.AddCommand(newUICommand())
	root.AddCommand(newMCPCommand(), newMCPEchoCommand())
	root.AddCommand(newAPICommand(), newAPIEchoCommand())
	root.AddCommand(newCommandsCommand(), newLLMEchoCommand())
	root.AddCommand(newAdminCommand(), newWebhooksCommand())
	root.AddCommand(newIndirectCommand())
	root.AddCommand(newRunCommand())

	return root
}
