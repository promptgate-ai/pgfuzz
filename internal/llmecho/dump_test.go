// PromptGate — AI Gateway Platform
// Copyright © Akyros Labs LLC.
package llmecho

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestDump(t *testing.T) {
	srv := httptest.NewServer(Echo{})
	defer srv.Close()
	post := func(path, body string) map[string]any {
		t.Helper()
		res, err := http.Post(srv.URL+path, "application/json", strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		var out map[string]any
		if err := json.NewDecoder(res.Body).Decode(&out); err != nil || res.StatusCode != 200 {
			b, _ := io.ReadAll(res.Body)
			t.Fatalf("%s: %d %v %s", path, res.StatusCode, err, b)
		}
		return out
	}
	// The model's name decides on …/chat/completions; a text file is decoded.
	out := post("/v1/chat/completions", `{"model":"dump","messages":[{"role":"user","content":[{"type":"text","text":"Sum it up."},`+
		`{"type":"file","file":{"filename":"m.txt","file_data":"data:text/plain;base64,SGVsbG8gW01BU0tdIQ=="}}]}]}`)
	text := out["choices"].([]any)[0].(map[string]any)["message"].(map[string]any)["content"]
	if text != "Sum it up.\ntext\nHello [MASK]!\nm.txt\nfile\nuser" {
		t.Errorf("chat: %q", text)
	}
	out = post("/v1/messages", `{"model":"a","max_tokens":64,"messages":[{"role":"user","content":[{"type":"tool_result","tool_use_id":"c","content":"page text"}]}]}`)
	if text := out["content"].([]any)[0].(map[string]any)["text"]; !strings.Contains(text.(string), "page text") || out["type"] != "message" {
		t.Errorf("messages: %v", out)
	}
	out = post("/v1/responses", `{"model":"r","input":[{"type":"function_call_output","call_id":"c","output":"tool says hi"}]}`)
	part := out["output"].([]any)[0].(map[string]any)["content"].([]any)[0].(map[string]any)
	if !strings.Contains(part["text"].(string), "tool says hi") || part["type"] != "output_text" {
		t.Errorf("responses: %v", out)
	}
}
