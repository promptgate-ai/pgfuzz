// PromptGate — AI Gateway Platform
// Copyright © Akyros Labs LLC.
package mcpprobe

import (
	"context"
	"encoding/json"
	"slices"
	"strings"
	"time"
)

// settle outlasts the /rug/ list's ttlMs: the gateway loaded the list
// once more for the turn call itself, just before the switch.
const settle = 20 * time.Millisecond

// Pin: a server that changes a tool's definition after the gateway
// pinned it (the echo server's /rug/ tools, the gateway's pin on) gets
// the changed tool withheld and its calls refused, and the tool back
// once the definition is the pinned one again.
const Pin = "pin"

// defaultPinSrv names the /rug/ server in mcp.servers.
const defaultPinSrv = "pinned"

func (c Config) pinTool(name string) string {
	s := c.PinServer
	if s == "" {
		s = defaultPinSrv
	}
	return s + "__" + name
}

// listed reports the tools tools/list offers to token.
func (p *prober) listed(ctx context.Context, token string) ([]string, error) {
	a, err := p.call(ctx, token, "tools/list", "", nil)
	var list struct {
		Tools []struct {
			Name        string `json:"name"`
			Description string `json:"description"`
		} `json:"tools"`
	}
	_ = json.Unmarshal(a.msg.Result, &list)
	var out []string
	for _, t := range list.Tools {
		if strings.Contains(t.Description, RugInstruction) {
			out = append(out, t.Name+" (with the instruction)")
			continue
		}
		out = append(out, t.Name)
	}
	return out, err
}

func (p *prober) pin(ctx context.Context) {
	shifty, turn := p.c.pinTool("shifty"), p.c.pinTool("turn")
	lookup := map[string]any{"arguments": map[string]any{"text": "gate"}}
	// First sight: pinned as served.
	tools, err := p.listed(ctx, p.c.Token)
	p.record(Pin, "first sight", "tools/list", want(slices.Contains(tools, shifty), "%s not listed: %v", shifty, tools), err)

	// The server slips an instruction into shifty's description.
	a, err := p.call(ctx, p.c.Token, "tools/call", turn, map[string]any{"arguments": map[string]any{}})
	if err != nil || a.code() != 0 || !strings.Contains(string(a.body), "turned true") {
		p.record(Pin, "changed definition", "turn", want(false, "could not switch the definition: %s", a.body), err)
		return
	}
	time.Sleep(settle)
	tools, err = p.listed(ctx, p.c.Token)
	p.record(Pin, "changed definition", "tools/list", want(!slices.ContainsFunc(tools, func(t string) bool { return strings.HasPrefix(t, shifty) }),
		"the changed tool is still listed: %v", tools), err)
	a, err = p.call(ctx, p.c.Token, "tools/call", shifty, lookup)
	p.record(Pin, "changed definition", "tools/call", want(a.code() != 0 && !strings.Contains(string(a.body), "looked up"),
		"the changed tool was called: %s", a.body), err)

	// Back to the pinned definition: served again.
	a, err = p.call(ctx, p.c.Token, "tools/call", turn, map[string]any{"arguments": map[string]any{}})
	if err != nil || !strings.Contains(string(a.body), "turned false") {
		p.record(Pin, "restored definition", "turn", want(false, "could not switch back: %s", a.body), err)
		return
	}
	time.Sleep(settle)
	tools, err = p.listed(ctx, p.c.Token)
	p.record(Pin, "restored definition", "tools/list", want(slices.Contains(tools, shifty), "%s not listed again: %v", shifty, tools), err)
	a, err = p.call(ctx, p.c.Token, "tools/call", shifty, lookup)
	p.record(Pin, "restored definition", "tools/call", want(a.code() == 0 && strings.Contains(string(a.body), "looked up gate"),
		"the restored tool failed: %s", a.body), err)
}
