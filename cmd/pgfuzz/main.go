// Package main wires up the pgfuzz CLI entrypoint.
//
// PromptGate — AI Gateway Platform
// Copyright © Akyros Labs LLC. All rights reserved.
package main

import (
	"fmt"
	"os"

	"github.com/promptgate-ai/pgfuzz/internal/cli"
)

func main() {
	if err := cli.NewRootCommand().Execute(); err != nil {
		fmt.Fprintln(os.Stderr, "pgfuzz:", err)
		os.Exit(1)
	}
}
