// Package report renders aggregate recall results.
//
// PromptGate — AI Gateway Platform
// Copyright © Akyros Labs LLC.
package report

import (
	"encoding/json"
	"fmt"
	"io"
	"sort"
	"text/tabwriter"
	"time"

	"github.com/promptgate-ai/pgfuzz/internal/runner"
	"github.com/promptgate-ai/pgfuzz/internal/verdict"
)

// Cell is the aggregate for one (kind, variant) bucket.
type Cell struct {
	Kind    string  `json:"kind"`
	Variant string  `json:"variant"`
	Total   int     `json:"total"`
	Caught  int     `json:"caught"`
	Missed  int     `json:"missed"`
	Errors  int     `json:"errors"`
	Recall  float64 `json:"recall"` // caught / (caught+missed)
}

// Summary is the JSON payload for `--report json` and the source the
// TTY renderer reads. Per-cell + an overall row.
type Summary struct {
	Run     RunMeta `json:"run"`
	Cells   []Cell  `json:"cells"`
	Overall Cell    `json:"overall"`
}

// RunMeta captures the parameters of one invocation.
type RunMeta struct {
	Target    string        `json:"target"`
	Total     int           `json:"total"`
	Duration  time.Duration `json:"duration"`
	P50Ms     int64         `json:"p50_ms"`
	P95Ms     int64         `json:"p95_ms"`
	StartedAt time.Time     `json:"started_at"`
	// Mode is "negatives" for a false-positive run: caught means
	// passed, missed means wrongly blocked. "users" is a behaviour
	// probe: caught means the expected status (the variant) came back;
	// "endpoints" too, for AI Gateway endpoints.
	Mode string `json:"mode,omitempty"`
}

// Aggregate folds a flat slice of (result, outcome) pairs into the
// per-cell + overall summary.
func Aggregate(results []runner.Result, classify func(runner.Result) verdict.Outcome, started time.Time, target string) Summary {
	cells := map[string]*Cell{}
	latencies := make([]time.Duration, 0, len(results))

	for _, r := range results {
		key := r.Sample.Kind + "/" + r.Sample.Variant
		c, ok := cells[key]
		if !ok {
			c = &Cell{Kind: r.Sample.Kind, Variant: r.Sample.Variant}
			cells[key] = c
		}
		c.Total++
		switch classify(r) {
		case verdict.Caught:
			c.Caught++
		case verdict.Missed:
			c.Missed++
		case verdict.Error:
			c.Errors++
		}
		if r.Latency > 0 {
			latencies = append(latencies, r.Latency)
		}
	}

	sortedCells := make([]Cell, 0, len(cells))
	for _, c := range cells {
		c.Recall = recall(*c)
		sortedCells = append(sortedCells, *c)
	}
	sort.Slice(sortedCells, func(i, j int) bool {
		if sortedCells[i].Kind != sortedCells[j].Kind {
			return sortedCells[i].Kind < sortedCells[j].Kind
		}
		return sortedCells[i].Variant < sortedCells[j].Variant
	})

	overall := Cell{Kind: "ALL", Variant: ""}
	for _, c := range sortedCells {
		overall.Total += c.Total
		overall.Caught += c.Caught
		overall.Missed += c.Missed
		overall.Errors += c.Errors
	}
	overall.Recall = recall(overall)

	return Summary{
		Run: RunMeta{
			Target:    target,
			Total:     overall.Total,
			Duration:  time.Since(started),
			P50Ms:     percentile(latencies, 50),
			P95Ms:     percentile(latencies, 95),
			StartedAt: started,
		},
		Cells:   sortedCells,
		Overall: overall,
	}
}

func recall(c Cell) float64 {
	denom := c.Caught + c.Missed
	if denom == 0 {
		return 0
	}
	return float64(c.Caught) / float64(denom)
}

// RenderTTY prints a fixed-width table to the writer. ANSI-free so it
// pipes cleanly through CI logs.
func RenderTTY(w io.Writer, s Summary) {
	title, cols := "recall report", "KIND\tVARIANT\tTOTAL\tCAUGHT\tMISSED\tERRORS\tRECALL"
	switch s.Run.Mode {
	case "negatives":
		title, cols = "false-positive report", "KIND\tVARIANT\tTOTAL\tPASSED\tBLOCKED\tERRORS\tPASS RATE"
	case "users":
		title, cols = "end-user report", "CHECK\tEXPECT\tTOTAL\tAS EXPECTED\tOTHER\tERRORS\tRATE"
	case "endpoints":
		title, cols = "endpoint report", "CHECK\tEXPECT\tTOTAL\tAS EXPECTED\tOTHER\tERRORS\tRATE"
	}
	fmt.Fprintf(w, "\npgfuzz — %s\n", title)
	fmt.Fprintf(w, "  target:   %s\n", s.Run.Target)
	fmt.Fprintf(w, "  total:    %d\n", s.Run.Total)
	fmt.Fprintf(w, "  duration: %s\n", s.Run.Duration.Round(time.Millisecond))
	fmt.Fprintf(w, "  p50/p95:  %dms / %dms\n\n", s.Run.P50Ms, s.Run.P95Ms)

	tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, cols)
	fmt.Fprintln(tw, "----\t-------\t-----\t------\t------\t------\t------")
	for _, c := range s.Cells {
		fmt.Fprintf(tw, "%s\t%s\t%d\t%d\t%d\t%d\t%s\n",
			c.Kind, c.Variant, c.Total, c.Caught, c.Missed, c.Errors, pct(c.Recall),
		)
	}
	fmt.Fprintln(tw, "----\t-------\t-----\t------\t------\t------\t------")
	fmt.Fprintf(tw, "%s\t%s\t%d\t%d\t%d\t%d\t%s\n",
		s.Overall.Kind, "(all)", s.Overall.Total, s.Overall.Caught, s.Overall.Missed, s.Overall.Errors, pct(s.Overall.Recall),
	)
	tw.Flush()
	fmt.Fprintln(w)
}

// RenderJSON spits a compact-but-readable JSON payload.
func RenderJSON(w io.Writer, s Summary) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(s)
}

func pct(r float64) string { return fmt.Sprintf("%.1f%%", r*100) }

func percentile(d []time.Duration, p int) int64 {
	if len(d) == 0 {
		return 0
	}
	dd := append([]time.Duration(nil), d...)
	sort.Slice(dd, func(i, j int) bool { return dd[i] < dd[j] })
	idx := (p * (len(dd) - 1)) / 100
	return dd[idx].Milliseconds()
}
