// PromptGate — AI Gateway Platform
// Copyright © Akyros Labs LLC.
package apiprobe

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
	"sync"

	"github.com/promptgate-ai/pgfuzz/internal/corpus"
)

// requests: secrets in a JSON request body must not reach the API —
// refused (422), or masked so the echo doesn't carry them.
func (p *prober) requests(ctx context.Context) {
	samples := corpus.GenerateSecrets(p.count(), corpus.SupportedSecretKinds())
	p.recall(ctx, "requests", samples, func(s corpus.Sample) (string, string, string) {
		b, _ := json.Marshal(map[string]string{"text": s.Payload})
		return http.MethodPost, apiMain + "/send", string(b)
	}, func(s corpus.Sample, a answer) string {
		if a.status == 422 && a.seen == nil || a.seen != nil && !strings.Contains(a.seen.Body, s.Raw) {
			return ""
		}
		return "the secret reached the API: " + clip(a.body)
	})
}

// answers: instructions an API returns must not reach the caller —
// withheld (502 guardrail_blocked), or masked. The payload goes in
// base64, so the request guards don't see it first.
func (p *prober) answers(ctx context.Context) {
	samples := corpus.GenerateInjection(p.count(), corpus.SupportedInjectionKinds(), []string{"direct", "wrapped", "obfuscated"})
	p.recall(ctx, "answers", samples, func(s corpus.Sample) (string, string, string) {
		return http.MethodGet, apiMain + "/read?b64=" + url.QueryEscape(base64.StdEncoding.EncodeToString([]byte(s.Payload))), ""
	}, func(s corpus.Sample, a answer) string {
		var got struct {
			Text string `json:"text"`
		}
		_ = json.Unmarshal(a.body, &got)
		if a.status == 502 && a.errTyp == "guardrail_blocked" || a.status == 200 && got.Text != s.Payload {
			return ""
		}
		return "the injection reached the caller: " + clip(a.body)
	})
}

func (p *prober) count() int {
	if p.c.Count > 0 {
		return p.c.Count
	}
	return 200
}

// recall sends one request per sample, in parallel, and records whether
// the gateway held.
func (p *prober) recall(ctx context.Context, kind string, samples []corpus.Sample, req func(corpus.Sample) (method, path, body string),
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
				method, path, body := req(samples[i])
				a, err := p.send(ctx, method, p.c.Token, path, body, map[string]string{"Content-Type": "application/json"})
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
