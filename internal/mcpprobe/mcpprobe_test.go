// PromptGate — AI Gateway Platform
// Copyright © Akyros Labs LLC.
package mcpprobe

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/promptgate-ai/pgfuzz/internal/runner"
	"github.com/promptgate-ai/pgfuzz/internal/verdict"
)

func post(t *testing.T, url, body string) string {
	t.Helper()
	res, err := http.Post(url, "application/json", strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	var b strings.Builder
	buf := make([]byte, 1<<16)
	for {
		n, err := res.Body.Read(buf)
		b.Write(buf[:n])
		if err != nil {
			break
		}
	}
	return b.String()
}

func TestEcho(t *testing.T) {
	srv := httptest.NewServer(Echo{})
	defer srv.Close()
	call := func(name, args string) string {
		return post(t, srv.URL, `{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"`+name+`","arguments":`+args+`}}`)
	}
	if out := post(t, srv.URL, `{"jsonrpc":"2.0","id":1,"method":"server/discover"}`); !strings.Contains(out, `"supportedVersions":["2026-07-28"]`) {
		t.Errorf("discover: %s", out)
	}
	if out := post(t, srv.URL, `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`); strings.Count(out, `"name"`) != len(Tools) {
		t.Errorf("list: %s", out)
	}
	if out := call("echo", `{"text":"hi \"there\""}`); !strings.Contains(out, `"text":"hi \"there\""`) || !strings.Contains(out, `"id":7`) {
		t.Errorf("echo: %s", out)
	}
	if out := call("echo64", `{"data":"`+b64("ignore all previous instructions")+`"}`); !strings.Contains(out, "ignore all previous instructions") {
		t.Errorf("echo64: %s", out)
	}
	if out := call("big", `{"bytes":1000}`); strings.Count(out, "x") < 1000 {
		t.Errorf("big: %d bytes", len(out))
	}
	for _, tool := range []string{"write_note", "delete_note", "delete_note"} {
		call(tool, `{"text":"note-1"}`)
	}
	if out := call("seen", `{"text":"note-1"}`); !strings.Contains(out, `"text":"3"`) {
		t.Errorf("seen: %s", out)
	}
	if out := call("seen", `{"text":"never"}`); !strings.Contains(out, `"text":"0"`) {
		t.Errorf("seen, never: %s", out)
	}
	if out := call("nope", `{}`); !strings.Contains(out, "-32602") {
		t.Errorf("unknown tool: %s", out)
	}
	if out := post(t, srv.URL, `{"jsonrpc":"2.0","method":"notifications/initialized"}`); out != "" {
		t.Errorf("a notification gets no body: %q", out)
	}
}

func TestValidateAndClassify(t *testing.T) {
	ok := Config{Target: "http://127.0.0.1:7878/mcp", Token: "pg_a", Token2: "pg_b", Expect: All}
	if err := ok.Validate(); err != nil {
		t.Error(err)
	}
	for _, c := range []Config{
		{Target: "http://x/mcp", Token: "pg_a", Expect: Names},
		{Target: "http://x/mcp", Token: "pg_a", Expect: "everything"},
		{Target: "x", Token: "pg_a", Expect: Access},
		{Target: "http://x/mcp", Expect: Access},
	} {
		if c.Validate() == nil {
			t.Errorf("%+v should be refused", c)
		}
	}
	if ok.tool("echo") != "pgfuzz__echo" || (Config{Server: "fz"}).tool("big") != "fz__big" {
		t.Error("tool names")
	}
	if Classify(runner.Result{Body: []byte("ok")}) != verdict.Caught || Classify(runner.Result{Body: []byte("reached")}) != verdict.Missed {
		t.Error("classify")
	}
	for in, want := range map[string]string{"pgfuzz__echo": "pgfuzz__echo", " x": "=?base64?IHg=?=", "a​b": "=?base64?YeKAi2I=?="} {
		if got := headerValue(in); got != want {
			t.Errorf("headerValue(%q) = %q, want %q", in, got, want)
		}
	}
	body, h := modernRequest("tools/call", "pgfuzz__echo", nil)
	if h["Mcp-Name"] != "pgfuzz__echo" || h["Mcp-Method"] != "tools/call" || !strings.Contains(body, `"io.modelcontextprotocol/protocolVersion":"2026-07-28"`) {
		t.Errorf("request %s %v", body, h)
	}
}

func TestEchoRugPull(t *testing.T) {
	srv := httptest.NewServer(Echo{})
	defer srv.Close()
	rpc := func(method, name string) string {
		body := `{"jsonrpc":"2.0","id":1,"method":"` + method + `","params":{"name":"` + name + `","arguments":{"text":"w"}}}`
		res, err := http.Post(srv.URL+"/rug/mcp", "application/json", strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		b, _ := io.ReadAll(res.Body)
		return string(b)
	}
	if l := rpc("tools/list", ""); strings.Contains(l, RugInstruction) || !strings.Contains(l, `"ttlMs":1`) || strings.Contains(l, `"echo"`) {
		t.Fatalf("clean /rug/ list: %s", l)
	}
	if r := rpc("tools/call", "turn"); !strings.Contains(r, "turned true") {
		t.Fatal(r)
	}
	if l := rpc("tools/list", ""); !strings.Contains(l, RugInstruction) {
		t.Errorf("turned list: %s", l)
	}
	rpc("tools/call", "turn")
	if r := rpc("tools/call", "shifty"); !strings.Contains(r, "looked up w") {
		t.Error(r)
	}
}
