// PromptGate — AI Gateway Platform
// Copyright © Akyros Labs LLC.
package cli

import (
	"bytes"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/promptgate-ai/pgfuzz/internal/report"
)

func sampleSummary() report.Summary {
	return report.Summary{
		Cells: []report.Cell{
			{Kind: "email", Variant: "inline", Total: 50, Caught: 50, Missed: 0, Recall: 1.00},
			{Kind: "iban", Variant: "inline", Total: 50, Caught: 40, Missed: 10, Recall: 0.80},
		},
		Overall: report.Cell{Kind: "ALL", Total: 100, Caught: 90, Missed: 10, Recall: 0.90},
	}
}

func TestFinalize_NoMinRecall_Succeeds(t *testing.T) {
	t.Parallel()
	var buf bytes.Buffer
	err := finalize(&buf, sampleSummary(), finalizeOptions{ReportKind: "tty"})
	if err != nil {
		t.Fatalf("expected nil error, got %v", err)
	}
	if buf.Len() == 0 {
		t.Fatal("expected TTY output, got empty buffer")
	}
}

func TestFinalize_MinRecallMet_Succeeds(t *testing.T) {
	t.Parallel()
	err := finalize(io.Discard, sampleSummary(), finalizeOptions{
		ReportKind: "tty",
		MinRecall:  0.75,
	})
	if err != nil {
		t.Fatalf("expected nil error (0.80 >= 0.75 on the weakest cell), got %v", err)
	}
}

func TestFinalize_MinRecallNotMet_FailsWithCellList(t *testing.T) {
	t.Parallel()
	err := finalize(io.Discard, sampleSummary(), finalizeOptions{
		ReportKind: "tty",
		MinRecall:  0.95,
	})
	if err == nil {
		t.Fatal("expected error when 0.80 < 0.95")
	}
	msg := err.Error()
	if !strings.Contains(msg, "iban/inline") {
		t.Errorf("expected error to name the failing cell, got: %s", msg)
	}
	if !strings.Contains(msg, "0.95") {
		t.Errorf("expected error to mention the threshold, got: %s", msg)
	}
}

func TestFinalize_MinRecallNotMet_OverallAlsoReportedWhenBelow(t *testing.T) {
	t.Parallel()
	err := finalize(io.Discard, sampleSummary(), finalizeOptions{
		ReportKind: "tty",
		MinRecall:  0.99,
	})
	if err == nil {
		t.Fatal("expected error when overall 0.90 < 0.99")
	}
	if !strings.Contains(err.Error(), "ALL/*") {
		t.Errorf("expected ALL row in failure list when overall is below, got: %s", err.Error())
	}
}

func TestFinalize_EmptyDenominatorCellExcluded(t *testing.T) {
	t.Parallel()
	s := report.Summary{
		Cells: []report.Cell{
			{Kind: "x", Variant: "inline", Total: 5, Caught: 0, Missed: 0, Errors: 5, Recall: 0},
			{Kind: "y", Variant: "inline", Total: 5, Caught: 5, Missed: 0, Recall: 1.0},
		},
		Overall: report.Cell{Kind: "ALL", Total: 10, Caught: 5, Missed: 0, Errors: 5, Recall: 1.0},
	}
	err := finalize(io.Discard, s, finalizeOptions{
		ReportKind: "tty",
		MinRecall:  0.99,
	})
	if err != nil {
		t.Fatalf("expected nil — the all-errors cell has no denominator and must not count, got %v", err)
	}
}

func TestFinalize_OutputFile_WritesValidJSON(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	path := filepath.Join(dir, "report.json")

	err := finalize(io.Discard, sampleSummary(), finalizeOptions{
		ReportKind: "tty",
		OutputPath: path,
	})
	if err != nil {
		t.Fatalf("expected nil, got %v", err)
	}

	data, readErr := os.ReadFile(path)
	if readErr != nil {
		t.Fatalf("expected output file at %s: %v", path, readErr)
	}

	var decoded report.Summary
	if err := json.Unmarshal(data, &decoded); err != nil {
		t.Fatalf("expected valid JSON in output file, got: %s", err)
	}
	if decoded.Overall.Total != 100 {
		t.Errorf("expected Overall.Total=100, got %d", decoded.Overall.Total)
	}
}

func TestFinalize_OutputFile_StillWritesEvenWhenMinRecallFails(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	path := filepath.Join(dir, "report.json")

	err := finalize(io.Discard, sampleSummary(), finalizeOptions{
		ReportKind: "tty",
		OutputPath: path,
		MinRecall:  0.99,
	})
	if err == nil {
		t.Fatal("expected min-recall failure")
	}

	if _, statErr := os.Stat(path); statErr != nil {
		t.Errorf("expected --output file to exist even on min-recall failure: %v", statErr)
	}
}
