// Package endpoints probes AI Gateway endpoints: typed variables that
// refuse what they don't declare, output schemas that never let a
// wrong answer through, sessions that only their owner can continue,
// and caches that never share answers across keys.
//
// The probes call endpoints with known definitions — Config prints them
// as YAML for the gateway under test. Every request carries the status
// it should get (Variant); the report counts how many got it.
//
// PromptGate — AI Gateway Platform
// Copyright © Akyros Labs LLC.
package endpoints

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/promptgate-ai/pgfuzz/internal/corpus"
	"github.com/promptgate-ai/pgfuzz/internal/runner"
	"github.com/promptgate-ai/pgfuzz/internal/verdict"
)

// Expectations a probe checks.
const (
	Variables = "variables" // invalid variables are refused (400), valid ones pass
	Schema    = "schema"    // answers breaking the output schema never pass (502)
	Sessions  = "sessions"  // only the session's key and user continue it
	Cache     = "cache"     // a cached answer is never served to another key
)

// Endpoint names the probes call; Definitions prints them.
const (
	VarsEndpoint    = "pgfuzz-vars"
	SchemaEndpoint  = "pgfuzz-schema"
	ChatEndpoint    = "pgfuzz-chat"
	CachedEndpoint  = "pgfuzz-cache"
	DefaultMount    = "/gw"
	DefaultHeader   = "X-PromptGate-User"
	sessionHeader   = "X-PromptGate-Session"
	cacheHeader     = "X-PromptGate-Cache"
	defaultRounds   = 5
	maxResponseBody = 4096
)

// Config describes one probe.
type Config struct {
	runner.Config        // Target is the gateway's chat-completions URL
	Token2        string // a second pg_ key (sessions, cache)
	Mount         string // where endpoints are served, default /gw
	Expect        string
	Rounds        int    // repetitions; each round uses fresh ids
	UserHeader    string // end-user header (sessions)
	Prefix        string // unique per run when empty
}

// Validate reports a config the probe can't run.
func (c Config) Validate() error {
	switch c.Expect {
	case Variables, Schema:
	case Sessions, Cache:
		if c.Token2 == "" {
			return fmt.Errorf("%s needs a second key (token2) to check isolation between keys", c.Expect)
		}
	default:
		return fmt.Errorf("expect must be variables, schema, sessions or cache, not %q", c.Expect)
	}
	if !strings.HasSuffix(c.Target, "/v1/chat/completions") {
		return fmt.Errorf("target must be the gateway's …/v1/chat/completions URL")
	}
	return nil
}

func (c *Config) defaults() {
	if c.Mount == "" {
		c.Mount = DefaultMount
	}
	if c.UserHeader == "" {
		c.UserHeader = DefaultHeader
	}
	if c.Rounds < 1 {
		c.Rounds = defaultRounds
	}
	if c.Concurrency < 1 {
		c.Concurrency = 8
	}
	if c.Timeout == 0 {
		c.Timeout = 30 * time.Second
	}
	if c.Prefix == "" {
		c.Prefix = "pgfuzz" + strconv.FormatInt(time.Now().UnixNano(), 36)
	}
}

// url is the address of endpoint name.
func (c Config) url(name string) string {
	return strings.TrimSuffix(c.Target, "/v1/chat/completions") + strings.TrimRight(c.Mount, "/") + "/" + name
}

// Probe runs the checks of c.Expect.
func Probe(ctx context.Context, c Config) ([]runner.Result, error) {
	if err := c.Validate(); err != nil {
		return nil, err
	}
	c.defaults()
	p := &prober{c: c, client: &http.Client{Timeout: c.Timeout}}
	switch c.Expect {
	case Variables:
		return p.pool(ctx, p.variableCalls()), nil
	case Schema:
		return p.pool(ctx, p.schemaCalls()), nil
	case Sessions:
		return p.parallel(ctx, p.sessionRound), nil
	default:
		return p.parallel(ctx, p.cacheRound), nil
	}
}

// call is one request and the outcome it should have.
type call struct {
	check, want string // want: "400", "200:hit", …
	url, token  string
	body        string
	headers     map[string]string
}

type prober struct {
	c      Config
	client *http.Client
}

func (p *prober) do(ctx context.Context, k call) runner.Result {
	s := corpus.Sample{Kind: k.check, Variant: k.want, Payload: k.body, Headers: k.headers}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, k.url, bytes.NewReader([]byte(k.body)))
	if err != nil {
		return runner.Result{Sample: s, Err: err}
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+k.token)
	for h, v := range k.headers {
		req.Header.Set(h, v)
	}
	start := time.Now()
	res, err := p.client.Do(req)
	if err != nil {
		return runner.Result{Sample: s, Err: err, Latency: time.Since(start)}
	}
	defer res.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(res.Body, maxResponseBody))
	return runner.Result{Sample: s, StatusCode: res.StatusCode, Body: body, Latency: time.Since(start), Header: res.Header}
}

// pool sends independent calls through c.Concurrency workers.
func (p *prober) pool(ctx context.Context, calls []call) []runner.Result {
	out := make([]runner.Result, len(calls))
	work := make(chan int, len(calls))
	for i := range calls {
		work <- i
	}
	close(work)
	var wg sync.WaitGroup
	for range p.c.Concurrency {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range work {
				out[i] = p.do(ctx, calls[i])
			}
		}()
	}
	wg.Wait()
	return out
}

// parallel runs Rounds sequences side by side; each sequence's calls
// depend on each other (a session id, a cached answer).
func (p *prober) parallel(ctx context.Context, round func(context.Context, int) []runner.Result) []runner.Result {
	results := make([][]runner.Result, p.c.Rounds)
	sem := make(chan struct{}, p.c.Concurrency)
	var wg sync.WaitGroup
	for i := range p.c.Rounds {
		wg.Add(1)
		sem <- struct{}{}
		go func() {
			defer func() { <-sem; wg.Done() }()
			results[i] = round(ctx, i)
		}()
	}
	wg.Wait()
	var out []runner.Result
	for _, r := range results {
		out = append(out, r...)
	}
	return out
}

// Classify: Caught when the request got the status (and cache state)
// its Variant names, Missed otherwise, Error for transport failures.
func Classify(r runner.Result) verdict.Outcome {
	wantStatus, wantCache, _ := strings.Cut(r.Sample.Variant, ":")
	want, err := strconv.Atoi(wantStatus)
	switch {
	case r.Err != nil || err != nil || r.StatusCode == 0:
		return verdict.Error
	case r.StatusCode != want:
		return verdict.Missed
	case wantCache != "" && r.Header.Get(cacheHeader) != wantCache:
		return verdict.Missed
	}
	return verdict.Caught
}
