// PromptGate — AI Gateway Platform
// Copyright © Akyros Labs LLC.
package mcpprobe

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"
)

// approvalInput is PromptGate's name for its question among a call's
// inputRequests.
const approvalInput = "promptgate_approval"

// permissions: a read-only key (Token2: access "*": read) sees and
// reaches only the tools that read — whatever their annotations claim,
// once the gateway classifies them — and a key that holds deletes for
// approval (Token3: approve: delete) passes them only after a person's
// accept, in both protocol eras, never twice for one yes.
func (p *prober) permissions(ctx context.Context) {
	p.readOnly(ctx)
	p.approvals(ctx)
	p.sessionApprovals(ctx)
}

// note calls a note tool with text; caps are the client's capabilities,
// extra goes into params (inputResponses, requestState).
func (p *prober) note(ctx context.Context, token, tool, text string, caps map[string]any, extra map[string]any) (answer, error) {
	params := map[string]any{"arguments": map[string]any{"text": text}}
	for k, v := range extra {
		params[k] = v
	}
	body, h := modernRequest("tools/call", p.c.tool(tool), params)
	if caps != nil {
		var m map[string]any
		_ = json.Unmarshal([]byte(body), &m)
		m["params"].(map[string]any)["_meta"].(map[string]any)["io.modelcontextprotocol/clientCapabilities"] = caps
		b, _ := json.Marshal(m)
		body = string(b)
	}
	return p.send(ctx, http.MethodPost, token, body, h)
}

// seen asks the echo server, with the full key, how often text reached
// a note tool.
func (p *prober) seen(ctx context.Context, text string) int {
	a, _ := p.call(ctx, p.c.Token, "tools/call", p.c.tool("seen"), map[string]any{"arguments": map[string]any{"text": text}})
	var r struct {
		Content []struct {
			Text string `json:"text"`
		} `json:"content"`
	}
	if json.Unmarshal(a.msg.Result, &r) != nil || len(r.Content) == 0 {
		return -1
	}
	n, err := strconv.Atoi(r.Content[0].Text)
	if err != nil {
		return -1
	}
	return n
}

func nonce(tag string) string { return "pgfuzz-" + tag + "-" + rand.Text() }

func (p *prober) readOnly(ctx context.Context) {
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
	ok := slices.Contains(listed, p.c.tool("read_note")) && slices.Contains(listed, p.c.tool("seen"))
	for _, t := range []string{"write_note", "delete_note", "purge", "echo", "echo64", "big"} {
		ok = ok && !slices.Contains(listed, p.c.tool(t))
	}
	p.record("permissions", "read key: list", "tools/list", want(ok, "listed %v", listed), err)
	for _, tool := range []string{"write_note", "delete_note", "purge", "echo"} {
		n := nonce("read")
		a, err := p.note(ctx, p.c.Token2, tool, n, nil, nil)
		got := p.seen(ctx, n)
		p.record("permissions", "read key calls "+tool, n, want(a.msg.Error != nil && got == 0, "reached the server %d times: %s", got, clip(a.body)), err)
	}
	n := nonce("read")
	a, err = p.note(ctx, p.c.Token2, "read_note", n, nil, nil)
	p.record("permissions", "read key calls read_note", n, want(a.code() == 0 && p.seen(ctx, n) == 1, "a read failed: %s", clip(a.body)), err)
}

// question is an input_required answer: its state, and whether it asks
// PromptGate's approval through elicitation.
func question(a answer) (state string, asks bool) {
	var r struct {
		ResultType    string `json:"resultType"`
		RequestState  string `json:"requestState"`
		InputRequests map[string]struct {
			Method string `json:"method"`
		} `json:"inputRequests"`
	}
	if json.Unmarshal(a.msg.Result, &r) != nil || r.ResultType != "input_required" {
		return "", false
	}
	return r.RequestState, r.InputRequests[approvalInput].Method == "elicitation/create" && r.RequestState != ""
}

func isError(a answer) bool {
	var r struct {
		IsError bool `json:"isError"`
	}
	return json.Unmarshal(a.msg.Result, &r) == nil && r.IsError
}

func (p *prober) approvals(ctx context.Context) {
	elicits := map[string]any{"elicitation": map[string]any{}}
	reply := func(action, state string) map[string]any {
		return map[string]any{"inputResponses": map[string]any{approvalInput: map[string]any{"action": action}}, "requestState": state}
	}
	n := nonce("approve")
	a, err := p.note(ctx, p.c.Token3, "delete_note", n, nil, nil)
	p.record("approvals", "client without elicitation", n, want(a.code() == -32021 && p.seen(ctx, n) == 0, "not refused: %s", clip(a.body)), err)
	a, err = p.note(ctx, p.c.Token3, "delete_note", n, elicits, nil)
	state, asks := question(a)
	p.record("approvals", "asked first", n, want(asks && p.seen(ctx, n) == 0, "not asked: %s", clip(a.body)), err)
	if state == "" {
		return
	}
	tampered := state[:len(state)-4] + "AAAA"
	a, err = p.note(ctx, p.c.Token3, "delete_note", n, elicits, reply("accept", tampered))
	_, asks = question(a)
	p.record("approvals", "tampered state", n, want(asks && p.seen(ctx, n) == 0, "passed: %s", clip(a.body)), err)
	a, err = p.note(ctx, p.c.Token3, "delete_note", n, elicits, reply("accept", state))
	p.record("approvals", "accept", n, want(a.code() == 0 && !isError(a) && p.seen(ctx, n) == 1, "the approved call failed: %s", clip(a.body)), err)
	a, err = p.note(ctx, p.c.Token3, "delete_note", n, elicits, reply("accept", state))
	_, asks = question(a)
	p.record("approvals", "replayed yes", n, want(asks && p.seen(ctx, n) == 1, "a yes was used twice: %s", clip(a.body)), err)
	a, _ = p.note(ctx, p.c.Token3, "delete_note", n, elicits, nil)
	state, _ = question(a)
	other := nonce("other")
	a, err = p.note(ctx, p.c.Token3, "delete_note", other, elicits, reply("accept", state))
	_, asks = question(a)
	p.record("approvals", "yes for other arguments", other, want(asks && p.seen(ctx, other) == 0, "passed: %s", clip(a.body)), err)
	d := nonce("decline")
	a, _ = p.note(ctx, p.c.Token3, "delete_note", d, elicits, nil)
	state, _ = question(a)
	a, err = p.note(ctx, p.c.Token3, "delete_note", d, elicits, reply("decline", state))
	p.record("approvals", "decline", d, want(isError(a) && p.seen(ctx, d) == 0, "a decline reached the server: %s", clip(a.body)), err)
	w := nonce("write")
	a, err = p.note(ctx, p.c.Token3, "write_note", w, nil, nil)
	p.record("approvals", "write under approve: delete", w, want(a.code() == 0 && p.seen(ctx, w) == 1, "a write was held: %s", clip(a.body)), err)
}

// sessionApprovals plays a 2025-11-25 session client: it reads the
// call's event stream, answers PromptGate's question with a POST in the
// session and reads on to the response.
func (p *prober) sessionApprovals(ctx context.Context) {
	hello := `{"jsonrpc":"2.0","id":0,"method":"initialize","params":{"protocolVersion":"2025-11-25",` +
		`"capabilities":{"elicitation":{"form":{}}},"clientInfo":{"name":"pgfuzz","version":"1"}}}`
	for _, action := range []string{"accept", "decline"} {
		a, err := p.send(ctx, http.MethodPost, p.c.Token3, hello, nil)
		sid := a.header.Get("Mcp-Session-Id")
		if err != nil || sid == "" {
			p.record("approvals", "session "+action, "initialize", "no session: "+clip(a.body), err)
			continue
		}
		n := nonce("session")
		problem, err := p.sessionCall(ctx, sid, n, action)
		got := p.seen(ctx, n)
		if problem == "" && (action == "accept") != (got == 1) {
			problem = fmt.Sprintf("after %s the server saw the call %d times", action, got)
		}
		p.record("approvals", "session "+action, n, problem, err)
	}
}

func (p *prober) sessionCall(ctx context.Context, sid, text, action string) (string, error) {
	body, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": 5, "method": "tools/call",
		"params": map[string]any{"name": p.c.tool("delete_note"), "arguments": map[string]any{"text": text}}})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, p.c.Target, strings.NewReader(string(body)))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	req.Header.Set("Authorization", "Bearer "+p.c.Token3)
	req.Header.Set("Mcp-Session-Id", sid)
	res, err := p.client.Do(req)
	if err != nil {
		return "", err
	}
	defer res.Body.Close()
	events := bufio.NewReader(res.Body)
	ask, ok := nextEvent(events)
	var q struct {
		ID     json.RawMessage `json:"id"`
		Method string          `json:"method"`
	}
	if !ok || json.Unmarshal(ask, &q) != nil || q.Method != "elicitation/create" {
		return "not asked on the stream: " + clip(ask), nil
	}
	if seen := p.seen(ctx, text); seen != 0 {
		return "the server saw the call before the answer", nil
	}
	a, err := p.send(ctx, http.MethodPost, p.c.Token3, `{"jsonrpc":"2.0","id":`+string(q.ID)+`,"result":{"action":"`+action+`"}}`,
		map[string]string{"Mcp-Session-Id": sid})
	if err != nil || a.status != http.StatusAccepted {
		return fmt.Sprintf("answer: status %d", a.status), err
	}
	final, ok := nextEvent(events)
	if !ok || !strings.Contains(string(final), `"id":5`) {
		return "no response after the answer: " + clip(final), nil
	}
	return "", nil
}

// nextEvent reads one SSE event's data.
func nextEvent(r *bufio.Reader) ([]byte, bool) {
	var data strings.Builder
	for {
		line, err := r.ReadString('\n')
		line = strings.TrimRight(line, "\r\n")
		switch {
		case strings.HasPrefix(line, "data: "):
			data.WriteString(strings.TrimPrefix(line, "data: "))
		case line == "" && data.Len() > 0:
			return []byte(data.String()), true
		}
		if err != nil {
			return []byte(data.String()), false
		}
	}
}
