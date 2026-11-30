// Package runner fires synthetic payloads at a PromptGate gateway
// and collects per-request results in parallel.
//
// PromptGate — AI Gateway Platform
// Copyright © Akyros Labs LLC.
package runner

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/promptgate-ai/pgfuzz/internal/corpus"
)

// Config is the network + concurrency knobs for a single test run.
type Config struct {
	Target      string        // full chat-completions URL
	Token       string        // pg_live_…
	Model       string        // e.g. openai:gpt-4o-mini (gateway resolves it)
	Concurrency int           // parallel workers
	Timeout     time.Duration // per-request timeout
}

// Result is one outcome — request status, response body bytes (for
// the verdict module to classify), latency, and the source sample.
type Result struct {
	Sample     corpus.Sample
	StatusCode int           // 0 means network error / timeout
	Body       []byte        // response body (truncated to 4 KB)
	Latency    time.Duration // round-trip wall time
	Err        error         // non-nil = transport-level failure
	Header     http.Header   // response headers (behaviour probes read them)
}

// Run dispatches every sample through a worker pool and returns the
// per-sample results in input order (deterministic ordering helps
// the report layer aggregate by kind/variant).
func Run(ctx context.Context, cfg Config, samples []corpus.Sample) []Result {
	if cfg.Concurrency < 1 {
		cfg.Concurrency = 16
	}
	if cfg.Timeout == 0 {
		cfg.Timeout = 30 * time.Second
	}

	client := &http.Client{Timeout: cfg.Timeout}
	results := make([]Result, len(samples))

	work := make(chan int, len(samples))
	for i := range samples {
		work <- i
	}
	close(work)

	var wg sync.WaitGroup
	for w := 0; w < cfg.Concurrency; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range work {
				results[i] = fire(ctx, client, cfg, samples[i])
			}
		}()
	}
	wg.Wait()

	return results
}

func fire(ctx context.Context, client *http.Client, cfg Config, s corpus.Sample) Result {
	msg := map[string]any{
		"model": cfg.Model,
		"messages": []map[string]string{
			{"role": "user", "content": s.Payload},
		},
		// Keep upstream cost minimal — we don't actually need the LLM
		// reply for guardrail recall (the gateway either blocks pre-
		// flight or it doesn't).
		"max_tokens": 1,
	}
	if s.Stream {
		msg["stream"] = true
	}
	body, _ := json.Marshal(msg)
	target := cfg.Target
	if s.Body != nil {
		target, body = strings.TrimSuffix(cfg.Target, "/")+s.Path, s.Body
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, target, bytes.NewReader(body))
	if err != nil {
		return Result{Sample: s, Err: err}
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+cfg.Token)
	if strings.HasSuffix(target, "/v1/messages") {
		req.Header.Set("anthropic-version", "2023-06-01")
	}
	for k, v := range s.Headers {
		req.Header.Set(k, v)
	}

	start := time.Now()
	resp, err := client.Do(req)
	lat := time.Since(start)
	if err != nil {
		return Result{Sample: s, Err: err, Latency: lat}
	}
	defer resp.Body.Close()

	respBody, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))

	return Result{
		Sample:     s,
		StatusCode: resp.StatusCode,
		Body:       respBody,
		Latency:    lat,
		Header:     resp.Header,
	}
}
