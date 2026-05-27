// Package cli — shared post-run rendering / sidecar / threshold logic.
//
// PromptGate — AI Gateway Platform
// Copyright © Akyros Labs LLC.
package cli

import (
	"encoding/json"
	"fmt"
	"io"
	"os"

	"github.com/promptgate-ai/pgfuzz/internal/report"
)

// finalizeOptions captures the cross-cutting flags every subcommand
// honours (`--report`, `--output`, `--min-recall`). Extracted so each
// new subcommand wires them identically.
type finalizeOptions struct {
	ReportKind string  // "tty" | "json" — stdout format
	OutputPath string  // optional file path; always JSON regardless of ReportKind
	MinRecall  float64 // 0 = disabled. Otherwise: fail when any cell OR overall recall < this
}

// finalize is the standard end-of-run for a single subcommand:
//
//  1. Render the report to stdout in the user-chosen format.
//  2. If --output is set, also write the JSON summary to that file.
//  3. If --min-recall is set, return a non-nil error when any cell or
//     overall recall is below the threshold — cobra surfaces the
//     message and exits 1, which is exactly what a CI job wants.
func finalize(stdout io.Writer, summary report.Summary, opts finalizeOptions) error {
	switch opts.ReportKind {
	case "json":
		if err := report.RenderJSON(stdout, summary); err != nil {
			return fmt.Errorf("render stdout JSON: %w", err)
		}
	default:
		report.RenderTTY(stdout, summary)
	}

	if opts.OutputPath != "" {
		if err := writeJSONFile(opts.OutputPath, summary); err != nil {
			return fmt.Errorf("write --output file: %w", err)
		}
	}

	if opts.MinRecall > 0 {
		if failed := belowThreshold(summary, opts.MinRecall); len(failed) > 0 {
			return fmt.Errorf("min-recall %.2f not met — %d cell(s) below threshold: %s",
				opts.MinRecall, len(failed), joinCells(failed))
		}
	}

	return nil
}

func writeJSONFile(path string, summary report.Summary) error {
	f, err := os.Create(path)
	if err != nil {
		return err
	}
	defer f.Close()

	enc := json.NewEncoder(f)
	enc.SetIndent("", "  ")
	return enc.Encode(summary)
}

// belowThreshold returns every cell (plus a synthetic ALL entry if it
// also fails) whose recall is below `min`. Empty-denominator cells are
// excluded — recall is undefined when nothing got classified.
func belowThreshold(s report.Summary, min float64) []report.Cell {
	var failed []report.Cell
	for _, c := range s.Cells {
		if c.Caught+c.Missed == 0 {
			continue
		}
		if c.Recall < min {
			failed = append(failed, c)
		}
	}
	if s.Overall.Caught+s.Overall.Missed > 0 && s.Overall.Recall < min {
		failed = append(failed, report.Cell{
			Kind:    "ALL",
			Variant: "",
			Total:   s.Overall.Total,
			Caught:  s.Overall.Caught,
			Missed:  s.Overall.Missed,
			Errors:  s.Overall.Errors,
			Recall:  s.Overall.Recall,
		})
	}
	return failed
}

func joinCells(cells []report.Cell) string {
	if len(cells) == 0 {
		return ""
	}
	out := ""
	for i, c := range cells {
		if i > 0 {
			out += ", "
		}
		variant := c.Variant
		if variant == "" {
			variant = "*"
		}
		out += fmt.Sprintf("%s/%s=%.1f%%", c.Kind, variant, c.Recall*100)
	}
	return out
}
