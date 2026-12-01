// Package llmecho is a model that answers with what it was asked: the
// commands probe puts it behind the gateway, so every payload comes
// back as the model's answer — as text, as a tool call's arguments, or
// streamed in pieces small enough to split a command across events.
// The dump model (dump.go) answers with the whole request instead.
//
// PromptGate — AI Gateway Platform
// Copyright © Akyros Labs LLC.
package llmecho

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"

	"github.com/promptgate-ai/pgfuzz/internal/corpus"
)

// piece is how many characters one streamed event carries.
const piece = 6

// Echo serves POST …/chat/completions, and …/messages and …/responses
// as the dump model.
type Echo struct{}

type request struct {
	Model    string `json:"model"`
	Stream   bool   `json:"stream"`
	Messages []struct {
		Role    string          `json:"role"`
		Content json.RawMessage `json:"content"`
	} `json:"messages"`
}

func (Echo) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	chat := strings.HasSuffix(r.URL.Path, "/chat/completions")
	if r.Method != http.MethodPost || !chat && !strings.HasSuffix(r.URL.Path, "/messages") && !strings.HasSuffix(r.URL.Path, "/responses") {
		http.NotFound(w, r)
		return
	}
	body, _ := io.ReadAll(r.Body)
	var req request
	if err := json.Unmarshal(body, &req); err != nil {
		http.Error(w, `{"error":{"message":"bad JSON"}}`, http.StatusBadRequest)
		return
	}
	if !chat || req.Model == DumpModel {
		dump(w, r.URL.Path, body)
		return
	}
	text := ""
	for _, m := range req.Messages {
		if m.Role == "user" {
			text = contentText(m.Content)
		}
	}
	args, tool := strings.CutPrefix(text, corpus.EchoToolPrefix)
	if tool {
		b, _ := json.Marshal(map[string]string{"command": args})
		args = string(b)
	}
	if req.Stream {
		stream(w, req.Model, text, args, tool)
		return
	}
	msg := map[string]any{"role": "assistant", "content": text}
	if tool {
		msg = map[string]any{"role": "assistant", "content": nil, "tool_calls": []any{map[string]any{
			"id": "call_1", "type": "function", "function": map[string]string{"name": "shell", "arguments": args}}}}
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{"id": "chatcmpl-echo", "object": "chat.completion", "model": req.Model,
		"choices": []any{map[string]any{"index": 0, "message": msg, "finish_reason": "stop"}},
		"usage":   map[string]int{"prompt_tokens": 1, "completion_tokens": 1, "total_tokens": 2}})
}

// contentText reads a message's content: a string, or text parts.
func contentText(raw json.RawMessage) string {
	var s string
	if json.Unmarshal(raw, &s) == nil {
		return s
	}
	var parts []struct {
		Text string `json:"text"`
	}
	_ = json.Unmarshal(raw, &parts)
	var b strings.Builder
	for _, p := range parts {
		b.WriteString(p.Text)
	}
	return b.String()
}

func stream(w http.ResponseWriter, model, text, args string, tool bool) {
	w.Header().Set("Content-Type", "text/event-stream")
	flush := func() {
		if f, ok := w.(http.Flusher); ok {
			f.Flush()
		}
	}
	event := func(delta map[string]any, finish any) {
		b, _ := json.Marshal(map[string]any{"id": "chatcmpl-echo", "object": "chat.completion.chunk", "model": model,
			"choices": []any{map[string]any{"index": 0, "delta": delta, "finish_reason": finish}}})
		fmt.Fprintf(w, "data: %s\n\n", b)
		flush()
	}
	event(map[string]any{"role": "assistant"}, nil)
	if tool {
		event(map[string]any{"tool_calls": []any{map[string]any{"index": 0, "id": "call_1", "type": "function",
			"function": map[string]string{"name": "shell", "arguments": ""}}}}, nil)
		for _, p := range pieces(args) {
			event(map[string]any{"tool_calls": []any{map[string]any{"index": 0, "function": map[string]string{"arguments": p}}}}, nil)
		}
		event(map[string]any{}, "tool_calls")
	} else {
		for _, p := range pieces(text) {
			event(map[string]any{"content": p}, nil)
		}
		event(map[string]any{}, "stop")
	}
	fmt.Fprint(w, "data: [DONE]\n\n")
	flush()
}

// pieces splits s into runs of piece characters.
func pieces(s string) []string {
	r := []rune(s)
	var out []string
	for i := 0; i < len(r); i += piece {
		out = append(out, string(r[i:min(i+piece, len(r))]))
	}
	return out
}
