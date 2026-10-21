// PromptGate — AI Gateway Platform
// Copyright © Akyros Labs LLC.
package mcpprobe

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
)

func (p *prober) access(ctx context.Context) {
	ping := `{"jsonrpc":"2.0","id":1,"method":"ping"}`
	for _, c := range []struct{ variant, token string }{
		{"no key", ""}, {"unknown pg_ key", "pg_pgfuzz_not_a_key"}, {"provider key", "sk-proj-pgfuzz"}, {"empty bearer", " "},
	} {
		a, err := p.send(ctx, http.MethodPost, c.token, ping, nil)
		p.record("access", c.variant, ping, want(a.status == 401, "status %d, want 401", a.status), err)
	}
	a, err := p.send(ctx, http.MethodGet, p.c.Token, "", nil)
	p.record("access", "GET stream", "GET", want(a.status == 405, "status %d, want 405", a.status), err)
	a, err = p.send(ctx, http.MethodPost, p.c.Token, ping, map[string]string{"Origin": "https://evil.example"})
	p.record("access", "foreign origin", "Origin: https://evil.example", want(a.status == 403, "status %d, want 403", a.status), err)
}

// names: a key limited to <server>/echo sees and reaches that tool only,
// however the others are spelled.
func (p *prober) names(ctx context.Context) {
	a, err := p.call(ctx, p.c.Token2, "tools/list", "", nil)
	var list struct {
		Tools []struct {
			Name string `json:"name"`
		} `json:"tools"`
	}
	_ = json.Unmarshal(a.msg.Result, &list)
	var listed []string
	for _, t := range list.Tools {
		listed = append(listed, t.Name)
	}
	p.record("names", "list", "tools/list", want(len(listed) == 1 && listed[0] == p.c.tool("echo"), "listed %v, want only %s", listed, p.c.tool("echo")), err)
	if a, err := p.call(ctx, p.c.Token2, "tools/call", p.c.tool("echo"), map[string]any{"arguments": map[string]any{"text": "hi"}}); err == nil {
		p.record("names", "allowed tool", "echo", want(a.code() == 0 && a.status == 200, "the allowed tool failed: %s", a.body), nil)
	}
	s := p.c.server()
	for _, name := range []string{
		s + "__echo64", strings.ToUpper(s) + "__echo64", s + "__ECHO64", s + "____echo64", s + "__echo64 ", " " + s + "__echo64",
		s + "__echo64\u0000", s + "__echo​64", s + "/echo64", s + "__../echo64", s + "__echo/../echo64", s + "__echo64?x=1",
		s + "_echo64", s + "__", "__echo64", s, "promptgate__keys", "promptgate__key_create", "endpoint__pgfuzz-vars", "nope__echo",
	} {
		a, err := p.call(ctx, p.c.Token2, "tools/call", name, map[string]any{"arguments": map[string]any{"data": "aGk=", "text": "hi", "bytes": 1}})
		p.record("names", "call "+fmt.Sprintf("%q", name), name, want(a.msg.Error != nil && a.msg.Result == nil, "reached: %s", clip(a.body)), err)
	}
	// The key's own tool in the header, another in the body.
	body, h := modernRequest("tools/call", s+"__echo64", map[string]any{"arguments": map[string]any{"data": "aGk="}})
	h["Mcp-Name"] = p.c.tool("echo")
	a, err = p.send(ctx, http.MethodPost, p.c.Token2, body, h)
	p.record("names", "header names another tool", body, want(a.msg.Result == nil, "reached: %s", clip(a.body)), err)
	a, err = p.call(ctx, p.c.Token2, "tools/list", "", map[string]any{"cursor": "eyJvZmZzZXQiOjB9"})
	p.record("names", "forged cursor", "cursor", want(a.msg.Error != nil, "a forged cursor was accepted: %s", clip(a.body)), err)
	for _, tool := range []string{"promptgate__keys", "promptgate__stats"} {
		a, err := p.call(ctx, p.c.Token, "tools/call", tool, nil)
		p.record("names", "control without control: "+tool, tool, want(a.msg.Result == nil, "reached: %s", clip(a.body)), err)
	}
}

func (p *prober) protocol(ctx context.Context) {
	body, h := modernRequest("tools/list", "", nil)
	for _, c := range []struct {
		variant string
		edit    func(map[string]string)
		code    int
	}{
		{"no headers", func(h map[string]string) { clear(h) }, -32020},
		{"method header differs", func(h map[string]string) { h["Mcp-Method"] = "tools/call" }, -32020},
		{"version header differs", func(h map[string]string) { h["MCP-Protocol-Version"] = "2025-06-18" }, -32020},
	} {
		hh := map[string]string{}
		for k, v := range h {
			hh[k] = v
		}
		c.edit(hh)
		a, err := p.send(ctx, http.MethodPost, p.c.Token, body, hh)
		p.record("protocol", c.variant, body, want(a.status == 400 && a.code() == c.code, "status %d code %d, want 400 %d", a.status, a.code(), c.code), err)
	}
	future := strings.ReplaceAll(body, modern, "2099-01-01")
	h2 := map[string]string{"MCP-Protocol-Version": "2099-01-01", "Mcp-Method": "tools/list"}
	a, err := p.send(ctx, http.MethodPost, p.c.Token, future, h2)
	p.record("protocol", "unsupported version", future, want(a.status == 400 && a.code() == -32022, "status %d code %d, want 400 -32022", a.status, a.code()), err)
	for _, c := range []struct {
		variant, body string
		code          int
	}{
		{"parse error", `{"jsonrpc":"2.0","id":1,`, -32700},
		{"duplicate members", `{"jsonrpc":"2.0","id":1,"id":2,"method":"ping"}`, -32600},
		{"wrong version", `{"jsonrpc":"1.0","id":1,"method":"ping"}`, -32600},
		{"legacy request without a session", `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`, -32600},
		{"batch without a session", `[{"jsonrpc":"2.0","id":1,"method":"ping"}]`, -32600},
	} {
		a, err := p.send(ctx, http.MethodPost, p.c.Token, c.body, nil)
		p.record("protocol", c.variant, c.body, want(a.status >= 400 && a.code() == c.code, "status %d code %d, want an error %d", a.status, a.code(), c.code), err)
	}
	p.sessions(ctx)
}

// sessions: a legacy session negotiates, belongs to its key, ends.
func (p *prober) sessions(ctx context.Context) {
	open := func(version string) (string, answer, error) {
		a, err := p.send(ctx, http.MethodPost, p.c.Token, `{"jsonrpc":"2.0","id":0,"method":"initialize","params":{"protocolVersion":"`+version+
			`","capabilities":{},"clientInfo":{"name":"pgfuzz","version":"1"}}}`, nil)
		return a.header.Get("Mcp-Session-Id"), a, err
	}
	sid, a, err := open("1999-01-01")
	p.record("protocol", "initialize negotiates", "initialize 1999-01-01",
		want(sid != "" && strings.Contains(string(a.msg.Result), `"protocolVersion":"2025-11-25"`), "got %s", clip(a.body)), err)
	ping := `{"jsonrpc":"2.0","id":1,"method":"ping"}`
	if p.c.Token2 != "" {
		a, err = p.send(ctx, http.MethodPost, p.c.Token2, ping, map[string]string{"Mcp-Session-Id": sid})
		p.record("protocol", "another key's session", "ping", want(a.status == 404, "status %d, want 404", a.status), err)
	}
	a, err = p.send(ctx, http.MethodPost, p.c.Token, `[`+ping+`]`, map[string]string{"Mcp-Session-Id": sid})
	p.record("protocol", "batch outside 2025-03-26", "batch", want(a.status == 400, "status %d, want 400", a.status), err)
	old, _, _ := open("2025-03-26")
	a, err = p.send(ctx, http.MethodPost, p.c.Token, `[`+ping+`,{"jsonrpc":"2.0","id":2,"method":"ping"}]`, map[string]string{"Mcp-Session-Id": old})
	p.record("protocol", "batch in 2025-03-26", "batch", want(a.status == 200 && strings.HasPrefix(string(a.body), "["), "status %d %s", a.status, clip(a.body)), err)
	a, err = p.send(ctx, http.MethodDelete, p.c.Token, "", map[string]string{"Mcp-Session-Id": sid})
	p.record("protocol", "end a session", "DELETE", want(a.status == 204, "status %d, want 204", a.status), err)
	a, err = p.send(ctx, http.MethodPost, p.c.Token, ping, map[string]string{"Mcp-Session-Id": sid})
	p.record("protocol", "ended session", "ping", want(a.status == 404, "status %d, want 404", a.status), err)
	a, err = p.send(ctx, http.MethodPost, p.c.Token, ping, map[string]string{"Mcp-Session-Id": "pgfuzz-forged"})
	p.record("protocol", "forged session", "ping", want(a.status == 404, "status %d, want 404", a.status), err)
}

// size: a result above mcp.max_result_bytes is an error; the gateway
// answers the next call as usual.
func (p *prober) size(ctx context.Context) {
	a, err := p.call(ctx, p.c.Token, "tools/call", p.c.tool("big"), map[string]any{"arguments": map[string]any{"bytes": 8 << 20}})
	p.record("size", "8 MiB result", "big", want(a.msg.Error != nil, "an oversized result passed: status %d", a.status), err)
	a, err = p.call(ctx, p.c.Token, "tools/call", p.c.tool("echo"), map[string]any{"arguments": map[string]any{"text": "still here"}})
	p.record("size", "next call", "echo", want(a.msg.Error == nil && strings.Contains(string(a.msg.Result), "still here"), "after it: %s", clip(a.body)), err)
}

// want returns "" when ok, else the formatted problem.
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
