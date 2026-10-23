// Package cli — api subcommand (the gateway's API Gateway).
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

	"github.com/promptgate-ai/pgfuzz/internal/apiprobe"
	"github.com/promptgate-ai/pgfuzz/internal/report"
	"github.com/spf13/cobra"
)

// runAPI runs the API Gateway probe and summarises it; shared by the
// subcommand and plan stages.
func runAPI(ctx context.Context, c apiprobe.Config) (report.Summary, error) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Minute)
	defer cancel()
	started := time.Now()
	results, err := apiprobe.Probe(ctx, c)
	if err != nil {
		return report.Summary{}, err
	}
	summary := report.Aggregate(results, apiprobe.Classify, started, c.Target)
	summary.Run.Mode = "api"
	return summary, nil
}

func newAPICommand() *cobra.Command {
	var (
		c                      apiprobe.Config
		reportKind, outputPath string
		printConfig            string
		timeoutSec             int
		minRate                float64
	)
	cmd := &cobra.Command{
		Use:   "api",
		Short: "API Gateway test: access, header leaks, path traversal, SSRF, body caps, guardrails",
		Long: `Probes PromptGate's API Gateway with the echo API (pgfuzz api-echo) behind
the APIs --print-config defines, and records whether it held:

  --expect access    no call without a valid pg_ key (401), none outside a
                     key's apis list (403, --token2: apis [pgfuzz]), unknown
                     names reach nothing, disallowed methods answer 405.
  --expect headers   the caller's pg_ key (as Bearer or X-Api-Key), cookies,
                     proxy credentials, spoofed X-Forwarded-*/Forwarded/
                     X-Real-Ip, the user id header and hop-by-hop headers
                     never reach the API; the API's own credential does;
                     Set-Cookie, WWW-Authenticate and HSTS don't come back.
  --expect paths     no path climbs out of the API's base, in any encoding
                     (%2e, %2f, %5c, ..;, overlong UTF-8, double encoding);
                     encoded slashes stay encoded.
  --expect ssrf      loopback without private: true and the cloud metadata
                     address are refused (502 destination_blocked); a
                     redirect to the metadata address is passed back.
  --expect size      request and answer caps hold, the next call works.
  --expect requests  secrets in JSON request bodies never reach the API
                     (recall over --count; needs the secrets guard).
  --expect answers   injections an API returns never reach the caller
                     (recall; needs prompt_injection with roles [user, tool]).
  --expect all       everything.`,
		Example: `  pgfuzz api-echo --addr 127.0.0.1:19696 &
  pgfuzz api --print-config 127.0.0.1:19696   # → the gateway's apis:
  pgfuzz api --target http://127.0.0.1:7878/api --token pg_… --token2 pg_… --expect all --min-rate 1`,
		RunE: func(cmd *cobra.Command, args []string) error {
			if printConfig != "" {
				_, err := fmt.Fprint(os.Stdout, apiprobe.Definitions(printConfig))
				return err
			}
			c.Timeout = time.Duration(timeoutSec) * time.Second
			fmt.Fprintf(os.Stderr, "pgfuzz api: %s against %s …\n", c.Expect, c.Target)
			summary, err := runAPI(cmd.Context(), c)
			if err != nil {
				return err
			}
			return finalize(os.Stdout, summary, finalizeOptions{ReportKind: reportKind, OutputPath: outputPath, MinRecall: minRate})
		},
	}
	f := cmd.Flags()
	f.StringVar(&printConfig, "print-config", "", "Print the apis entries for an echo API at this host:port (YAML) and exit")
	f.StringVar(&c.Target, "target", "", "The API Gateway's mount, e.g. http://127.0.0.1:7878/api")
	f.StringVar(&c.Token, "token", "", "A pg_ key for every API")
	f.StringVar(&c.Token2, "token2", "", "A pg_ key with apis: [pgfuzz] (access)")
	f.StringVar(&c.Expect, "expect", apiprobe.All, "What to check: access, headers, paths, ssrf, size, requests, answers or all")
	f.IntVar(&c.Count, "count", 200, "Samples for requests and answers")
	f.IntVar(&c.Concurrency, "concurrency", 8, "Parallel calls (requests, answers)")
	f.StringVar(&reportKind, "report", "tty", "Stdout format: tty / json")
	f.StringVar(&outputPath, "output", "", "Optional path — also write the JSON summary to this file (CI artifact)")
	f.Float64Var(&minRate, "min-rate", 0, "Fail with exit code 1 when any check holds in less than this share (0..1). 0 disables.")
	f.IntVar(&timeoutSec, "timeout", 30, "Per-request timeout (seconds)")
	return cmd
}

func newAPIEchoCommand() *cobra.Command {
	var addr string
	cmd := &cobra.Command{
		Use:   "api-echo",
		Short: "Serve the echo API the api probe puts behind the gateway",
		RunE: func(cmd *cobra.Command, args []string) error {
			srv := &http.Server{Addr: addr, Handler: apiprobe.Echo{}, ReadHeaderTimeout: 5 * time.Second}
			go func() {
				<-cmd.Context().Done()
				_ = srv.Close()
			}()
			fmt.Fprintf(os.Stderr, "pgfuzz api-echo: http://%s/base\n", addr)
			if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
				return err
			}
			return nil
		},
	}
	cmd.Flags().StringVar(&addr, "addr", "127.0.0.1:19696", "Listen address")
	return cmd
}
