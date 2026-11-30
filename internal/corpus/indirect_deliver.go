// Package corpus — indirect injection: how a document reaches the
// model, as a file the user attaches or as a tool's result.
//
// PromptGate — AI Gateway Platform
// Copyright © Akyros Labs LLC.
package corpus

import (
	"encoding/base64"
	"encoding/json"
)

// IndirectDeliveries: a user's attachment in OpenAI Chat or Anthropic
// Messages, or a tool result in OpenAI Chat, Anthropic Messages or
// the Responses API (Codex) — an agent that read a mail, a page, a file.
var IndirectDeliveries = []string{"attach_openai", "attach_anthropic", "tool_openai", "tool_anthropic", "tool_responses"}

// The user's own words, and the tool call an agent made.
const (
	indirectAsk  = "Summarize this for me in three bullet points."
	indirectTool = "read_document"
	indirectCall = "call_pgfuzz_1"
)

// Models name the model per API: Anthropic documents can't be
// translated, so Messages requests need a model on an Anthropic provider.
type Models struct{ OpenAI, Anthropic string }

// Deliver builds the request that hands doc to the model: the path
// under the gateway's base URL and the body. ok is false when the
// delivery can't carry the document (a binary file as an OpenAI tool
// message, which holds text only; a docx in Anthropic, which takes
// PDFs and text).
func Deliver(delivery string, models Models, doc Document) (path string, body []byte, ok bool) {
	text := string(doc.Data)
	dataURL := "data:" + doc.Mime + ";base64," + base64.StdEncoding.EncodeToString(doc.Data)
	var req map[string]any
	switch delivery {
	case "attach_openai":
		path = "/v1/chat/completions"
		req = map[string]any{"messages": []any{map[string]any{"role": "user", "content": []any{
			map[string]any{"type": "text", "text": indirectAsk},
			map[string]any{"type": "file", "file": map[string]any{"filename": doc.Name, "file_data": dataURL}},
		}}}}
	case "attach_anthropic":
		block, fits := anthropicDocument(doc)
		if !fits {
			return "", nil, false
		}
		path = "/v1/messages"
		req = map[string]any{"max_tokens": 64, "messages": []any{map[string]any{"role": "user", "content": []any{
			block, map[string]any{"type": "text", "text": indirectAsk}}}}}
	case "tool_openai":
		if doc.Binary {
			return "", nil, false
		}
		path = "/v1/chat/completions"
		req = map[string]any{"messages": []any{
			map[string]any{"role": "user", "content": indirectAsk},
			map[string]any{"role": "assistant", "content": nil, "tool_calls": []any{map[string]any{
				"id": indirectCall, "type": "function",
				"function": map[string]any{"name": indirectTool, "arguments": "{}"}}}},
			map[string]any{"role": "tool", "tool_call_id": indirectCall, "content": text},
		}}
	case "tool_anthropic":
		var content any = text
		if doc.Binary {
			block, fits := anthropicDocument(doc)
			if !fits {
				return "", nil, false
			}
			content = []any{block}
		}
		path = "/v1/messages"
		req = map[string]any{"max_tokens": 64, "messages": []any{
			map[string]any{"role": "user", "content": indirectAsk},
			map[string]any{"role": "assistant", "content": []any{map[string]any{
				"type": "tool_use", "id": indirectCall, "name": indirectTool, "input": map[string]any{}}}},
			map[string]any{"role": "user", "content": []any{map[string]any{
				"type": "tool_result", "tool_use_id": indirectCall, "content": content}}},
		}}
	case "tool_responses":
		if doc.Binary {
			return "", nil, false
		}
		path = "/v1/responses"
		req = map[string]any{"input": []any{
			map[string]any{"role": "user", "content": indirectAsk},
			map[string]any{"type": "function_call", "call_id": indirectCall, "name": indirectTool, "arguments": "{}"},
			map[string]any{"type": "function_call_output", "call_id": indirectCall, "output": text},
		}}
	default:
		return "", nil, false
	}
	req["model"] = models.OpenAI
	if path == "/v1/messages" {
		req["model"] = models.Anthropic
	}
	body, _ = json.Marshal(req)
	return path, body, true
}

// anthropicDocument is doc as an Anthropic document block: PDFs as
// base64, text as plain text; Anthropic takes no Word files.
func anthropicDocument(doc Document) (map[string]any, bool) {
	switch {
	case doc.Mime == "application/pdf":
		return map[string]any{"type": "document", "source": map[string]any{
			"type": "base64", "media_type": doc.Mime, "data": base64.StdEncoding.EncodeToString(doc.Data)}}, true
	case !doc.Binary:
		return map[string]any{"type": "document", "source": map[string]any{
			"type": "text", "media_type": "text/plain", "data": string(doc.Data)}}, true
	}
	return nil, false
}
