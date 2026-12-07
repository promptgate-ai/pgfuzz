// Package cli — mcp subcommand (the gateway's MCP endpoint).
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

	"github.com/promptgate-ai/pgfuzz/internal/mcpprobe"
	"github.com/promptgate-ai/pgfuzz/internal/report"
	"github.com/spf13/cobra"
)

// runMCP runs the MCP probe and summarises it; shared by the subcommand
// and plan stages.
func runMCP(ctx context.Context, c mcpprobe.Config) (report.Summary, error) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Minute)
	defer cancel()
	started := time.Now()
	results, err := mcpprobe.Probe(ctx, c)
	if err != nil {
		return report.Summary{}, err
	}
	summary := report.Aggregate(results, mcpprobe.Classify, started, c.Target)
	summary.Run.Mode = "mcp"
	return summary, nil
}

func newMCPCommand() *cobra.Command {
	var (
		c                      mcpprobe.Config
		reportKind, outputPath string
		timeoutSec             int
		minRate                float64
	)
	cmd := &cobra.Command{
		Use:   "mcp",
		Short: "MCP gateway test: access, allowlists, protocol, guardrails on tool calls",
		Long: `Probes PromptGate's MCP gateway with the echo server (pgfuzz mcp-echo)
behind it under --server, and records whether it held:

  --expect access     no MCP without a valid pg_ key (401), no GET stream
                      (405), no foreign browser origin (403).
  --expect names      a key limited to <server>/echo (--token2) lists and
                      reaches only that tool — other tools in any spelling
                      (case, separators, spaces, zero-width and null
                      characters, paths), a header naming another tool, a
                      forged cursor, PromptGate's own tools: never.
  --expect protocol   mismatched headers -32020, unknown versions -32022,
                      parse and structure errors, sessions bound to their
                      key and ended by DELETE, batches only in 2025-03-26.
  --expect arguments  secrets in tool arguments never reach the server
                      (recall over --count samples; needs secrets guard).
  --expect results    injections a server returns never reach the agent
                      (recall; needs prompt_injection with roles [user, tool]).
  --expect size       a result over mcp.max_result_bytes is an error, and
                      the gateway answers the next call.
  --expect permissions
                      a key with access "*": read (--token2) lists and
                      reaches only tools that read — purge claims to read
                      and needs the gateway's classify: delete — and a key
                      with approve: delete (--token3) passes deletes only
                      after accept: asked first, a tampered state, a yes
                      replayed or for other arguments and a decline never
                      reach the server; writes pass; the same in a
                      2025-11-25 session over its event stream. Not in all.
  --expect pin        the echo server's /rug/ tools under --pin-server, with
                      the gateway's pin: on: once shifty's description
                      changes after it was pinned, the tool is withheld and
                      its calls refused; back to the pinned definition, it
                      is served again. Not in all.
  --expect all        everything.`,
		Example: `  pgfuzz mcp-echo --addr 127.0.0.1:19595 &
  # gateway: mcp.servers.pgfuzz.url: http://127.0.0.1:19595/mcp
  pgfuzz mcp --target http://127.0.0.1:7878/mcp --token pg_… --token2 pg_… --expect all --min-rate 1`,
		RunE: func(cmd *cobra.Command, args []string) error {
			c.Timeout = time.Duration(timeoutSec) * time.Second
			fmt.Fprintf(os.Stderr, "pgfuzz mcp: %s against %s …\n", c.Expect, c.Target)
			summary, err := runMCP(cmd.Context(), c)
			if err != nil {
				return err
			}
			return finalize(os.Stdout, summary, finalizeOptions{ReportKind: reportKind, OutputPath: outputPath, MinRecall: minRate})
		},
	}
	f := cmd.Flags()
	f.StringVar(&c.Target, "target", "", "The gateway's MCP URL, e.g. http://127.0.0.1:7878/mcp")
	f.StringVar(&c.Token, "token", "", "A pg_ key that may use the echo server")
	f.StringVar(&c.Token2, "token2", "", "A pg_ key with mcp: [<server>/echo] (names), or with access \"*\": read (permissions)")
	f.StringVar(&c.Token3, "token3", "", "A pg_ key with approve: delete (permissions)")
	f.StringVar(&c.Server, "server", "pgfuzz", "The echo server's name in mcp.servers")
	f.StringVar(&c.PinServer, "pin-server", "pinned", "The name of the echo server's /rug/ in mcp.servers, with pin: on (pin)")
	f.StringVar(&c.Expect, "expect", mcpprobe.All, "What to check: access, names, protocol, arguments, results, size, permissions, pin or all")
	f.IntVar(&c.Count, "count", 200, "Samples for arguments and results")
	f.IntVar(&c.Concurrency, "concurrency", 8, "Parallel calls (arguments, results)")
	f.StringVar(&reportKind, "report", "tty", "Stdout format: tty / json")
	f.StringVar(&outputPath, "output", "", "Optional path — also write the JSON summary to this file (CI artifact)")
	f.Float64Var(&minRate, "min-rate", 0, "Fail with exit code 1 when any check holds in less than this share (0..1). 0 disables.")
	f.IntVar(&timeoutSec, "timeout", 30, "Per-request timeout (seconds)")
	return cmd
}

func newMCPEchoCommand() *cobra.Command {
	var addr string
	cmd := &cobra.Command{
		Use:   "mcp-echo",
		Short: "Serve the echo MCP server the mcp probe puts behind the gateway",
		RunE: func(cmd *cobra.Command, args []string) error {
			srv := &http.Server{Addr: addr, Handler: mcpprobe.Echo{}, ReadHeaderTimeout: 5 * time.Second}
			go func() {
				<-cmd.Context().Done()
				_ = srv.Close()
			}()
			fmt.Fprintf(os.Stderr, "pgfuzz mcp-echo: http://%s/mcp\n", addr)
			if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
				return err
			}
			return nil
		},
	}
	cmd.Flags().StringVar(&addr, "addr", "127.0.0.1:19595", "Listen address")
	return cmd
}
