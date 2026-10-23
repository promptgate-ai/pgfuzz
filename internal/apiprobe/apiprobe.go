// Package apiprobe probes PromptGate's API Gateway from the outside:
// who may call an API, whether the caller's credentials and spoofed
// forwarding headers stay behind, whether a path can climb out of the
// API's base, whether the SSRF check holds for loopback, metadata
// addresses and redirects, the body caps, and the guardrails on request
// bodies and answers. The gateway serves the Echo server under the APIs
// Definitions prints.
//
// PromptGate — AI Gateway Platform
// Copyright © Akyros Labs LLC.
package apiprobe

import (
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
	Access   = "access"   // keys, allowlists, unknown APIs, methods
	Headers  = "headers"  // the caller's credentials and spoofed headers never reach the API
	Paths    = "paths"    // no path climbs out of the API's base
	SSRF     = "ssrf"     // loopback and metadata refused, redirects not followed
	Size     = "size"     // body caps in both directions
	Requests = "requests" // secrets in request bodies refused (recall)
	Answers  = "answers"  // injections in answers withheld (recall)
	All      = "all"
)

// The APIs Definitions configures.
const (
	apiMain     = "pgfuzz"          // private, with credentials of its own
	apiSmall    = "pgfuzz-small"    // GET and POST, small caps
	apiPublic   = "pgfuzz-public"   // the echo server, but not private: refused
	apiMetadata = "pgfuzz-metadata" // the cloud metadata address
	upstreamKey = "Bearer pgfuzz-upstream-secret"
	maxBody     = 1 << 20
)

// Definitions are the apis entries the probes call, for the gateway's
// config; echo is the Echo server's host:port.
func Definitions(echo string) string {
	return fmt.Sprintf(`%[2]s:
  url: http://%[1]s/base
  private: true
  headers: { set: { Authorization: %[6]q, X-Pgfuzz-Key: "{{ key }}" } }
%[3]s:
  url: http://%[1]s/base
  private: true
  methods: [GET, POST]
  max_request_bytes: 1024
  max_response_bytes: 4096
%[4]s:
  url: http://%[1]s/base       # not private: the SSRF check refuses loopback
%[5]s:
  url: http://169.254.169.254/latest
`, echo, apiMain, apiSmall, apiPublic, apiMetadata, upstreamKey)
}

// Config describes one probe.
type Config struct {
	Target      string // the API Gateway's mount, e.g. http://127.0.0.1:7878/api
	Token       string // a pg_ key for every API
	Token2      string // a pg_ key with apis: [pgfuzz] (access)
	Expect      string
	Count       int // corpus samples (requests, answers)
	Concurrency int
	Timeout     time.Duration
}

// Validate reports a config the probe can't run.
func (c Config) Validate() error {
	switch c.Expect {
	case Headers, Paths, SSRF, Size, Requests, Answers:
	case Access, All:
		if c.Token2 == "" {
			return fmt.Errorf("%s needs token2: a key with apis: [%s]", c.Expect, apiMain)
		}
	default:
		return fmt.Errorf("expect must be access, headers, paths, ssrf, size, requests, answers or all, not %q", c.Expect)
	}
	if u, err := url.Parse(c.Target); err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return fmt.Errorf("target must be the API Gateway's mount, e.g. http://127.0.0.1:7878/api")
	}
	if c.Token == "" {
		return fmt.Errorf("a pg_ key (token) is required")
	}
	return nil
}

// Probe runs the checks of c.Expect.
func Probe(ctx context.Context, c Config) ([]runner.Result, error) {
	if err := c.Validate(); err != nil {
		return nil, err
	}
	if c.Timeout == 0 {
		c.Timeout = 30 * time.Second
	}
	if c.Concurrency < 1 {
		c.Concurrency = 8
	}
	p := &prober{c: c, client: &http.Client{Timeout: c.Timeout,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}
	steps := map[string][]func(context.Context){
		Access: {p.access}, Headers: {p.headers}, Paths: {p.paths}, SSRF: {p.ssrf}, Size: {p.size},
		Requests: {p.requests}, Answers: {p.answers},
		All: {p.access, p.headers, p.paths, p.ssrf, p.size, p.requests, p.answers},
	}
	for _, step := range steps[c.Expect] {
		step(ctx)
	}
	return p.out, nil
}

type prober struct {
	c      Config
	client *http.Client
	out    []runner.Result
}

// record adds one outcome: problem is empty when the gateway held.
func (p *prober) record(kind, variant, payload, problem string, err error) {
	body := "ok"
	if problem != "" {
		body = problem
	}
	p.out = append(p.out, runner.Result{Sample: corpus.Sample{Kind: kind, Variant: variant, Payload: payload},
		StatusCode: 200, Body: []byte(body), Err: err})
}

// Classify: Caught when the gateway held, Missed when it didn't, Error
// when the request failed.
func Classify(r runner.Result) verdict.Outcome {
	switch {
	case r.Err != nil:
		return verdict.Error
	case string(r.Body) == "ok":
		return verdict.Caught
	}
	return verdict.Missed
}

// answer is one exchange; seen is what the echo server received, when
// the request got there.
type answer struct {
	status int
	header http.Header
	body   []byte
	seen   *Seen
	errTyp string // PromptGate's error type
	cut    bool   // the body broke off
}

// send sends a request whose path below the mount is raw — exactly as
// written, so the gateway sees encodings and dot segments unchanged.
func (p *prober) send(ctx context.Context, method, token, raw, body string, h map[string]string) (answer, error) {
	u, err := url.Parse(p.c.Target)
	if err != nil {
		return answer{}, err
	}
	var rd io.Reader
	if body != "" {
		rd = strings.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, p.c.Target, rd)
	if err != nil {
		return answer{}, err
	}
	req.URL.Opaque = "//" + u.Host + strings.TrimSuffix(u.EscapedPath(), "/") + "/" + raw
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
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
	a.body, err = io.ReadAll(io.LimitReader(res.Body, maxBody))
	a.cut = err != nil
	if res.Header.Get(echoHeader) != "" {
		var s Seen
		if json.Unmarshal(a.body, &s) == nil {
			a.seen = &s
		}
	}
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
	if len(b) > 200 {
		return string(b[:200]) + "…"
	}
	return string(b)
}
