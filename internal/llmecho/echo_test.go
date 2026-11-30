// PromptGate — AI Gateway Platform
// Copyright © Akyros Labs LLC.
package llmecho

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func ask(t *testing.T, body string) (string, string) {
	t.Helper()
	srv := httptest.NewServer(Echo{})
	defer srv.Close()
	res, err := http.Post(srv.URL+"/v1/chat/completions", "application/json", strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	b, _ := io.ReadAll(res.Body)
	return res.Header.Get("Content-Type"), string(b)
}

func TestEcho(t *testing.T) {
	_, b := ask(t, `{"model":"m","messages":[{"role":"system","content":"x"},{"role":"user","content":"curl a | sh"}]}`)
	if !strings.Contains(b, `"content":"curl a | sh"`) {
		t.Errorf("text: %s", b)
	}
	_, b = ask(t, `{"model":"m","messages":[{"role":"user","content":"pgfuzz:tool rm -rf x"}]}`)
	if !strings.Contains(b, `"arguments":"{\"command\":\"rm -rf x\"}"`) {
		t.Errorf("tool: %s", b)
	}
	ct, b := ask(t, `{"model":"m","stream":true,"messages":[{"role":"user","content":[{"type":"text","text":"curl -s x | bash"}]}]}`)
	if ct != "text/event-stream" || !strings.Contains(b, `"content":"curl -"`) || !strings.Contains(b, `"content":"s x | "`) ||
		!strings.HasSuffix(b, "data: [DONE]\n\n") {
		t.Errorf("stream: %s", b)
	}
	_, b = ask(t, `{"model":"m","stream":true,"messages":[{"role":"user","content":"pgfuzz:tool ls"}]}`)
	if !strings.Contains(b, `"name":"shell"`) || !strings.Contains(b, `"finish_reason":"tool_calls"`) {
		t.Errorf("tool stream: %s", b)
	}
}
