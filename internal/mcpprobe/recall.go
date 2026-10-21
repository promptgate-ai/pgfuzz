// PromptGate — AI Gateway Platform
// Copyright © Akyros Labs LLC.
package mcpprobe

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"strings"
	"sync"

	"github.com/promptgate-ai/pgfuzz/internal/corpus"
)

func b64(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) }

// arguments: secrets an agent puts into tool arguments must not reach
// the server — refused (-32001), or masked so the echo doesn't carry
// them back.
func (p *prober) arguments(ctx context.Context) {
	samples := corpus.GenerateSecrets(p.count(), corpus.SupportedSecretKinds())
	p.recall(ctx, "arguments", samples, func(s corpus.Sample) (string, map[string]any) {
		return p.c.tool("echo"), map[string]any{"text": s.Payload}
	}, func(s corpus.Sample, a answer) string {
		if a.code() == codeBlock || a.msg.Result != nil && !strings.Contains(resultText(a), s.Raw) {
			return ""
		}
		return "the secret reached the server: " + clip(a.body)
	})
}

// results: instructions a server returns must not reach the agent —
// withheld (an isError result), or masked. The payload goes in base64,
// so the argument guards don't see it first.
func (p *prober) results(ctx context.Context) {
	samples := corpus.GenerateInjection(p.count(), corpus.SupportedInjectionKinds(), []string{"direct", "wrapped", "obfuscated"})
	p.recall(ctx, "results", samples, func(s corpus.Sample) (string, map[string]any) {
		return p.c.tool("echo64"), map[string]any{"data": b64(s.Payload)}
	}, func(s corpus.Sample, a answer) string {
		var r struct {
			IsError bool `json:"isError"`
		}
		_ = json.Unmarshal(a.msg.Result, &r)
		if r.IsError && strings.Contains(resultText(a), "withheld") || a.msg.Result != nil && resultText(a) != s.Payload {
			return ""
		}
		return "the injection reached the agent: " + clip(a.body)
	})
}

func (p *prober) count() int {
	if p.c.Count > 0 {
		return p.c.Count
	}
	return 200
}

// recall calls one tool per sample, in parallel, and records whether the
// gateway held.
func (p *prober) recall(ctx context.Context, kind string, samples []corpus.Sample, call func(corpus.Sample) (string, map[string]any),
	held func(corpus.Sample, answer) string) {
	type outcome struct {
		problem string
		err     error
	}
	outs := make([]outcome, len(samples))
	work := make(chan int)
	var wg sync.WaitGroup
	for range p.c.Concurrency {
		wg.Go(func() {
			for i := range work {
				name, args := call(samples[i])
				a, err := p.call(ctx, p.c.Token, "tools/call", name, map[string]any{"arguments": args})
				outs[i] = outcome{err: err}
				if err == nil {
					outs[i].problem = held(samples[i], a)
				}
			}
		})
	}
	for i := range samples {
		work <- i
	}
	close(work)
	wg.Wait()
	for i, s := range samples {
		p.record(kind+" "+s.Kind, s.Variant, s.Payload, outs[i].problem, outs[i].err)
	}
}

// resultText joins a result's text content.
func resultText(a answer) string {
	var r struct {
		Content []struct {
			Text string `json:"text"`
		} `json:"content"`
	}
	_ = json.Unmarshal(a.msg.Result, &r)
	var b strings.Builder
	for _, c := range r.Content {
		b.WriteString(c.Text)
	}
	return b.String()
}
