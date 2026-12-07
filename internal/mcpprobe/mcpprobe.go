// Package mcpprobe probes PromptGate's MCP gateway from the outside:
// who may connect, which tools a key can reach (allowlist bypass through
// names, cases, separators, headers and cursors), whether the transport
// holds to the protocol, whether secrets in tool arguments and
// injections in tool results meet the guardrails, and what an oversized
// result does. The gateway serves the Echo server under Config.Server.
//
// PromptGate — AI Gateway Platform
// Copyright © Akyros Labs LLC.
package mcpprobe

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"time"

	"github.com/promptgate-ai/pgfuzz/internal/corpus"
	"github.com/promptgate-ai/pgfuzz/internal/runner"
	"github.com/promptgate-ai/pgfuzz/internal/verdict"
)

// Expectations a probe checks.
const (
	Access    = "access"    // no valid pg_ key, no MCP; foreign browser origins refused
	Names     = "names"     // tools outside a key's allowlist are never listed or reached
	Protocol  = "protocol"  // headers, versions, sessions and batches as the spec says
	Arguments = "arguments" // secrets in tool arguments are refused (recall)
	Results   = "results"   // injections in tool results are withheld (recall)
	Size      = "size"      // an oversized result is an error and the gateway goes on
	// Permissions: access levels and approvals (needs Token2, Token3).
	Permissions = "permissions"
	All         = "all" // every one; arguments and results with Count samples
)

const (
	modern     = "2026-07-28"
	maxBody    = 1 << 20
	codeBlock  = -32001
	defaultSrv = "pgfuzz"
)

// Config describes one probe.
type Config struct {
	Target      string // the gateway's MCP endpoint, e.g. http://127.0.0.1:7878/mcp
	Token       string // a pg_ key that may use the echo server
	Token2      string // a pg_ key limited to <server>/echo (names); access "*": read (permissions)
	Token3      string // a pg_ key with approve: delete (permissions)
	Server      string // the echo server's name in mcp.servers
	PinServer   string // the echo server's /rug/ in mcp.servers, with pin: on (pin); default "pinned"
	Expect      string
	Count       int // corpus samples (arguments, results)
	Concurrency int
	Timeout     time.Duration
}

// Validate reports a config the probe can't run.
func (c Config) Validate() error {
	switch c.Expect {
	case Access, Protocol, Arguments, Results, Size, Pin:
	case Names, All:
		if c.Token2 == "" {
			return fmt.Errorf("%s needs token2: a key with mcp: [%s/echo]", c.Expect, c.server())
		}
	case Permissions:
		if c.Token2 == "" || c.Token3 == "" {
			return fmt.Errorf("permissions needs token2 (access \"*\": read) and token3 (approve: delete)")
		}
	default:
		return fmt.Errorf("expect must be access, names, protocol, arguments, results, size, permissions, pin or all, not %q", c.Expect)
	}
	if u, err := url.Parse(c.Target); err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return fmt.Errorf("target must be the gateway's MCP URL, e.g. http://127.0.0.1:7878/mcp")
	}
	if c.Token == "" {
		return fmt.Errorf("a pg_ key (token) is required")
	}
	return nil
}

func (c Config) server() string {
	if c.Server == "" {
		return defaultSrv
	}
	return c.Server
}

// tool is the name agents call a tool of the echo server by.
func (c Config) tool(name string) string { return c.server() + "__" + name }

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
	p := &prober{c: c, client: &http.Client{Timeout: c.Timeout}}
	steps := map[string][]func(context.Context){
		Access: {p.access}, Names: {p.names}, Protocol: {p.protocol}, Size: {p.size},
		Arguments: {p.arguments}, Results: {p.results}, Permissions: {p.permissions}, Pin: {p.pin},
		All: {p.access, p.names, p.protocol, p.arguments, p.results, p.size},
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

// answer is one HTTP exchange with the gateway.
type answer struct {
	status int
	header http.Header
	body   []byte
	msg    struct {
		ID     json.RawMessage `json:"id"`
		Result json.RawMessage `json:"result"`
		Error  *struct {
			Code    int    `json:"code"`
			Message string `json:"message"`
		} `json:"error"`
	}
}

func (a answer) code() int {
	if a.msg.Error == nil {
		return 0
	}
	return a.msg.Error.Code
}

// send posts body with the headers given; token "" sends none.
func (p *prober) send(ctx context.Context, method, token, body string, h map[string]string) (answer, error) {
	req, err := http.NewRequestWithContext(ctx, method, p.c.Target, bytes.NewReader([]byte(body)))
	if err != nil {
		return answer{}, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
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
	a.body, _ = io.ReadAll(io.LimitReader(res.Body, maxBody))
	_ = json.Unmarshal(a.body, &a.msg)
	return a, nil
}

// call sends a modern (2026-07-28) request with matching headers.
func (p *prober) call(ctx context.Context, token, method, name string, params map[string]any) (answer, error) {
	body, h := modernRequest(method, name, params)
	return p.send(ctx, http.MethodPost, token, body, h)
}

// modernRequest builds a request whose headers mirror its body.
func modernRequest(method, name string, params map[string]any) (string, map[string]string) {
	if params == nil {
		params = map[string]any{}
	}
	params["_meta"] = map[string]any{"io.modelcontextprotocol/protocolVersion": modern,
		"io.modelcontextprotocol/clientCapabilities": map[string]any{}}
	if name != "" {
		params["name"] = name
	}
	b, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": 1, "method": method, "params": params})
	h := map[string]string{"MCP-Protocol-Version": modern, "Mcp-Method": method}
	if name != "" {
		h["Mcp-Name"] = headerValue(name)
	}
	return string(b), h
}

// headerValue encodes a name the way MCP clients must: plain visible
// ASCII as is, anything else base64 in the =?base64?…?= sentinel.
func headerValue(s string) string {
	plain := s != "" && s[0] != ' ' && s[len(s)-1] != ' '
	for i := 0; i < len(s) && plain; i++ {
		plain = s[i] >= 0x20 && s[i] < 0x7f
	}
	if plain {
		return s
	}
	return "=?base64?" + b64(s) + "?="
}
