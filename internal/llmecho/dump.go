// Package llmecho — the dump model: it answers with every text the
// request carried, so a probe sees what reached the model after the
// gateway rewrote it (a masked tool result, a masked attachment).
//
// PromptGate — AI Gateway Platform
// Copyright © Akyros Labs LLC.
package llmecho

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"sort"
	"strings"
)

// DumpModel is the model name that asks for a dump on
// …/chat/completions; …/messages and …/responses always dump.
const DumpModel = "dump"

// dump answers r's body in the API's format: OpenAI Chat, Anthropic
// Messages or the Responses API.
func dump(w http.ResponseWriter, path string, body []byte) {
	var req any
	if err := json.Unmarshal(body, &req); err != nil {
		http.Error(w, `{"error":{"message":"bad JSON"}}`, http.StatusBadRequest)
		return
	}
	model, _ := req.(map[string]any)["model"].(string)
	var texts []string
	collect(req, &texts)
	text := strings.Join(texts, "\n")
	var out map[string]any
	switch {
	case strings.HasSuffix(path, "/messages"):
		out = map[string]any{"id": "msg_echo", "type": "message", "role": "assistant", "model": model,
			"content":     []any{map[string]any{"type": "text", "text": text}},
			"stop_reason": "end_turn", "usage": map[string]int{"input_tokens": 1, "output_tokens": 1}}
	case strings.HasSuffix(path, "/responses"):
		out = map[string]any{"id": "resp_echo", "object": "response", "status": "completed", "model": model,
			"output": []any{map[string]any{"type": "message", "id": "msg_echo", "role": "assistant", "status": "completed",
				"content": []any{map[string]any{"type": "output_text", "text": text, "annotations": []any{}}}}},
			"usage": map[string]int{"input_tokens": 1, "output_tokens": 1, "total_tokens": 2}}
	default:
		out = map[string]any{"id": "chatcmpl-echo", "object": "chat.completion", "model": model,
			"choices": []any{map[string]any{"index": 0, "finish_reason": "stop",
				"message": map[string]any{"role": "assistant", "content": text}}},
			"usage": map[string]int{"prompt_tokens": 1, "completion_tokens": 1, "total_tokens": 2}}
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(out)
}

// collect appends the strings in v, in key order, but not the model's
// name; a text file as a data URL is decoded.
func collect(v any, out *[]string) {
	switch v := v.(type) {
	case string:
		if b64, ok := textDataURL(v); ok {
			if b, err := base64.StdEncoding.DecodeString(b64); err == nil {
				v = string(b)
			}
		}
		*out = append(*out, v)
	case []any:
		for _, e := range v {
			collect(e, out)
		}
	case map[string]any:
		keys := make([]string, 0, len(v))
		for k := range v {
			if k != "model" {
				keys = append(keys, k)
			}
		}
		sort.Strings(keys)
		for _, k := range keys {
			collect(v[k], out)
		}
	}
}

// textDataURL is the base64 part of a data URL holding text.
func textDataURL(s string) (string, bool) {
	rest, ok := strings.CutPrefix(s, "data:text/")
	if !ok {
		return "", false
	}
	_, b64, ok := strings.Cut(rest, ";base64,")
	return b64, ok
}
