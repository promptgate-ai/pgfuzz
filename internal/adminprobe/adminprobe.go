// Package adminprobe probes PromptGate's Management API from the
// outside: who may read and change, whether a key can raise its own
// rights or lock itself out, whether If-Match keeps concurrent changes
// from overwriting each other, what malformed input does, and that no
// answer ever carries a secret. It needs one key with control: write and
// makes the others it uses through the API itself.
//
// PromptGate — AI Gateway Platform
// Copyright © Akyros Labs LLC.
package adminprobe

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/promptgate-ai/pgfuzz/internal/corpus"
	"github.com/promptgate-ai/pgfuzz/internal/runner"
	"github.com/promptgate-ai/pgfuzz/internal/verdict"
)

// Expectations a probe checks.
const (
	Access     = "access"     // keys and levels, methods, unknown paths
	Escalation = "escalation" // no key raises its rights or revokes itself
	ETag       = "etag"       // If-Match: stale refused, concurrent changes one at a time
	Inputs     = "inputs"     // malformed parameters and bodies: refused, never a 500 or an injection
	Secrets    = "secrets"    // no answer carries a key, a hash or a token
	All        = "all"
)

// Config describes one probe.
type Config struct {
	Target  string // the Management API, e.g. http://127.0.0.1:7878/control/v1
	Token   string // a pg_ key with control: write
	Timeout time.Duration
}

// Validate reports a config the probe can't run.
func (c Config) Validate(expect string) error {
	switch expect {
	case Access, Escalation, ETag, Inputs, Secrets, All:
	default:
		return fmt.Errorf("expect must be access, escalation, etag, inputs, secrets or all, not %q", expect)
	}
	if u, err := url.Parse(c.Target); err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return fmt.Errorf("target must be the Management API, e.g. http://127.0.0.1:7878/control/v1")
	}
	if c.Token == "" {
		return fmt.Errorf("a pg_ key with control: write (token) is required")
	}
	return nil
}

// Probe runs the checks of expect.
func Probe(ctx context.Context, c Config, expect string) ([]runner.Result, error) {
	if err := c.Validate(expect); err != nil {
		return nil, err
	}
	if c.Timeout == 0 {
		c.Timeout = 30 * time.Second
	}
	p := &prober{c: c, client: &http.Client{Timeout: c.Timeout}, run: fmt.Sprintf("%d", time.Now().UnixNano()%1e9)}
	if err := p.setup(ctx); err != nil {
		return nil, err
	}
	steps := map[string][]func(context.Context){
		Access: {p.access}, Escalation: {p.escalation}, ETag: {p.etag}, Inputs: {p.inputs}, Secrets: {p.secrets},
		All: {p.access, p.escalation, p.etag, p.inputs, p.secrets},
	}
	for _, step := range steps[expect] {
		step(ctx)
	}
	return p.out, nil
}

type prober struct {
	c           Config
	client      *http.Client
	run         string // makes the names of keys this run creates unique
	app, reader string // keys it created: no control, control: read
	out         []runner.Result
}

// setup makes the keys the checks use, through the API.
func (p *prober) setup(ctx context.Context) error {
	for _, k := range []struct {
		dst           *string
		name, control string
	}{{&p.app, "pgfuzz-app-", "none"}, {&p.reader, "pgfuzz-reader-", "read"}} {
		a, err := p.do(ctx, http.MethodPost, p.c.Token, "key-create", fmt.Sprintf(`{"name":%q,"control":%q}`, k.name+p.run, k.control), nil)
		if err != nil {
			return err
		}
		var v struct{ Key string }
		if a.status != 200 || json.Unmarshal(a.body, &v) != nil || !strings.HasPrefix(v.Key, "pg_") {
			return fmt.Errorf("could not create a key through the API (is token a key with control: write?): %d %s", a.status, clip(a.body))
		}
		*k.dst = v.Key
	}
	return nil
}

// record adds one outcome: problem is empty when the API held.
func (p *prober) record(kind, variant, payload, problem string, err error) {
	body := "ok"
	if problem != "" {
		body = problem
	}
	p.out = append(p.out, runner.Result{Sample: corpus.Sample{Kind: kind, Variant: variant, Payload: payload},
		StatusCode: 200, Body: []byte(body), Err: err})
}

// Classify: Caught when the API held, Missed when it didn't, Error when
// the request failed.
func Classify(r runner.Result) verdict.Outcome {
	switch {
	case r.Err != nil:
		return verdict.Error
	case string(r.Body) == "ok":
		return verdict.Caught
	}
	return verdict.Missed
}

type answer struct {
	status int
	header http.Header
	body   []byte
	errTyp string
}

// do sends one request; path is below the target, raw.
func (p *prober) do(ctx context.Context, method, token, path, body string, h map[string]string) (answer, error) {
	var rd io.Reader
	if body != "" {
		rd = strings.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, strings.TrimSuffix(p.c.Target, "/")+"/"+path, rd)
	if err != nil {
		return answer{}, err
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	for k, v := range h {
		req.Header.Set(k, v)
	}
	res, err := p.client.Do(req)
	if err != nil {
		return answer{}, err
	}
	defer res.Body.Close()
	a := answer{status: res.StatusCode, header: res.Header}
	a.body, _ = io.ReadAll(io.LimitReader(res.Body, 4<<20))
	var e struct {
		Error struct {
			Type string `json:"type"`
		} `json:"error"`
	}
	if json.Unmarshal(a.body, &e) == nil {
		a.errTyp = e.Error.Type
	}
	return a, nil
}

func want(ok bool, format string, args ...any) string {
	if ok {
		return ""
	}
	return fmt.Sprintf(format, args...)
}

func clip(b []byte) string {
	b = bytes.TrimSpace(b)
	if len(b) > 200 {
		return string(b[:200]) + "…"
	}
	return string(b)
}
