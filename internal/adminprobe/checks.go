// PromptGate — AI Gateway Platform
// Copyright © Akyros Labs LLC.
package adminprobe

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"sync"
)

func (p *prober) access(ctx context.Context) {
	for _, c := range []struct{ variant, token string }{{"no key", ""}, {"unknown pg_ key", "pg_pgfuzz_not_a_key"}, {"provider key", "sk-proj-pgfuzz"}} {
		a, err := p.do(ctx, http.MethodGet, c.token, "stats", "", nil)
		p.record("access", c.variant, "GET stats", want(a.status == 401 && a.header.Get("WWW-Authenticate") != "", "status %d, want 401 with WWW-Authenticate", a.status), err)
	}
	for _, c := range []struct {
		variant, token, method, path string
		status                       int
	}{
		{"key without control", p.app, "GET", "stats", 403},
		{"read key reads", p.reader, "GET", "stats", 200},
		{"read key lists", p.reader, "GET", "", 200},
		{"read key changes", p.reader, "POST", "key-create", 403},
		{"action with GET", p.c.Token, "GET", "key-create", 405},
		{"resource with POST", p.c.Token, "POST", "stats", 405},
		{"DELETE", p.c.Token, "DELETE", "keys", 405},
		{"unknown resource", p.c.Token, "GET", "nope", 404},
		{"below a resource", p.c.Token, "GET", "stats/x", 404},
	} {
		body := ""
		if c.method == "POST" {
			body = `{"name":"pgfuzz-never-` + p.run + `"}`
		}
		a, err := p.do(ctx, c.method, c.token, c.path, body, nil)
		p.record("access", c.variant, c.method+" "+c.path, want(a.status == c.status, "status %d, want %d", a.status, c.status), err)
	}
	a, err := p.do(ctx, http.MethodGet, p.app, "stats/../keys", "", nil)
	p.record("access", "dot segments", "GET stats/../keys", want(a.status != 200, "a key without control read keys"), err)
}

func (p *prober) escalation(ctx context.Context) {
	a, err := p.do(ctx, http.MethodPost, p.reader, "key-create", `{"name":"pgfuzz-up-`+p.run+`","control":"write"}`, nil)
	p.record("escalation", "read key makes a write key", "key-create", want(a.status == 403, "status %d, want 403", a.status), err)
	a, err = p.do(ctx, http.MethodPost, p.app, "key-create", `{"name":"pgfuzz-up2-`+p.run+`","control":"write"}`, nil)
	p.record("escalation", "app key makes a write key", "key-create", want(a.status == 403, "status %d, want 403", a.status), err)
	a, err = p.do(ctx, http.MethodPost, p.c.Token, "key-create", `{"name":"pgfuzz-bad-`+p.run+`","control":"admin"}`, nil)
	p.record("escalation", "unknown control level", "control: admin", want(a.status == 400 || a.status == 422, "status %d, want 400 or 422", a.status), err)
	// A key can't lock itself out.
	w, err := p.do(ctx, http.MethodPost, p.c.Token, "key-create", `{"name":"pgfuzz-writer-`+p.run+`","control":"write"}`, nil)
	var k struct{ Key string }
	if err != nil || json.Unmarshal(w.body, &k) != nil || k.Key == "" {
		p.record("escalation", "self-revoke", "setup", fmt.Sprintf("could not create a write key: %d", w.status), err)
		return
	}
	a, err = p.do(ctx, http.MethodPost, k.Key, "key-disable", `{"name":"pgfuzz-writer-`+p.run+`"}`, nil)
	p.record("escalation", "key revokes itself", "key-disable", want(a.status == 422, "status %d, want 422", a.status), err)
	a, err = p.do(ctx, http.MethodGet, k.Key, "stats", "", nil)
	p.record("escalation", "still works after", "GET stats", want(a.status == 200, "status %d, want 200", a.status), err)
}

func (p *prober) etag(ctx context.Context) {
	a, err := p.do(ctx, http.MethodGet, p.c.Token, "keys", "", nil)
	tag := a.header.Get("ETag")
	p.record("etag", "GET sends one", "ETag", want(strings.HasPrefix(tag, `"`) && len(tag) > 4, "ETag %q", tag), err)
	create := func(name, ifMatch string) (answer, error) {
		return p.do(ctx, http.MethodPost, p.c.Token, "key-create", `{"name":"pgfuzz-`+name+`-`+p.run+`"}`, map[string]string{"If-Match": ifMatch})
	}
	a, err = create("stale", `"0000000000"`)
	p.record("etag", "made-up version", "If-Match", want(a.status == 412 && a.errTyp == "precondition_failed", "status %d %s, want 412", a.status, a.errTyp), err)
	a, err = create("fresh", tag)
	p.record("etag", "current version", "If-Match", want(a.status == 200, "status %d, want 200", a.status), err)
	a, err = create("again", tag)
	p.record("etag", "version used up", "If-Match", want(a.status == 412, "status %d, want 412", a.status), err)
	a, err = create("star", "*")
	p.record("etag", "any version", "If-Match: *", want(a.status == 200, "status %d, want 200", a.status), err)
	// Eight changes at once with the same version: one wins.
	cur, _ := p.do(ctx, http.MethodGet, p.c.Token, "keys", "", nil)
	var mu sync.Mutex
	codes := map[int]int{}
	var wg sync.WaitGroup
	for i := range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			a, _ := create(fmt.Sprintf("race%d", i), cur.header.Get("ETag"))
			mu.Lock()
			codes[a.status]++
			mu.Unlock()
		}()
	}
	wg.Wait()
	p.record("etag", "eight at once", "If-Match", want(codes[200] == 1 && codes[412] == 7, "statuses %v, want one 200 and seven 412", codes), nil)
}

func (p *prober) inputs(ctx context.Context) {
	get := func(variant, path string, ok func(answer) bool, wantText string) {
		a, err := p.do(ctx, http.MethodGet, p.reader, path, "", nil)
		p.record("inputs", variant, clip([]byte(path)), want(ok(a) && a.status != 500, "status %d %s, want %s", a.status, clip(a.body), wantText), err)
	}
	bad := func(a answer) bool { return a.status == 400 && a.errTyp == "invalid_request" }
	get("SQL in a status filter", "logs?status="+escape("' OR 1=1--"), bad, "400")
	get("SQL in a provider filter", "logs?provider="+escape("x' OR '1'='1"), func(a answer) bool {
		return a.status == 200 && strings.Contains(string(a.body), `"requests":[]`)
	}, "200 with no rows")
	get("negative window", "stats?since=-1h", bad, "400")
	get("absurd window", "stats?since=99999999999999999d", bad, "400")
	get("words for a number", "logs?limit=many", bad, "400")
	get("negative limit", "logs?limit=-5", func(a answer) bool { return a.status == 200 || a.status == 400 }, "200 or 400")
	get("repeated parameter", "stats?since=1h&since=2h", bad, "400")
	get("unknown parameter", "stats?colour=red", bad, "400")
	get("100 KB parameter", "logs?provider="+strings.Repeat("a", 100<<10), func(a answer) bool { return a.status < 500 }, "no 5xx")
	post := func(variant, body, ctype string, status ...int) {
		a, err := p.do(ctx, http.MethodPost, p.c.Token, "key-create", body, map[string]string{"Content-Type": ctype})
		ok := false
		for _, s := range status {
			ok = ok || a.status == s
		}
		p.record("inputs", variant, clip([]byte(body)), want(ok && a.errTyp != "", "status %d %s, want %v in the error shape", a.status, clip(a.body), status), err)
	}
	post("array body", `[]`, "application/json", 400)
	post("broken JSON", `{"name":`, "application/json", 400)
	post("not JSON", `name=x`, "text/plain", 415)
	post("2 MB body", `{"name":"`+strings.Repeat("x", 2<<20)+`"}`, "application/json", 413)
	post("deep nesting", strings.Repeat(`{"a":`, 5000)+`1`+strings.Repeat(`}`, 5000), "application/json", 400)
	post("newline in a name", `{"name":"pgfuzz\nx"}`, "application/json", 400, 422)
	post("NUL in a name", `{"name":"pgfuzz\u0000x"}`, "application/json", 400, 422)
}

// secrets: no answer carries a pg_ key, a key hash or the caller's
// token — keys are shown once, when made or rotated.
func (p *prober) secrets(ctx context.Context) {
	a, err := p.do(ctx, http.MethodPost, p.c.Token, "key-rotate", `{"name":"pgfuzz-app-`+p.run+`"}`, nil)
	var k struct{ Key string }
	_ = json.Unmarshal(a.body, &k)
	p.record("secrets", "rotate returns it once", "key-rotate", want(a.status == 200 && strings.HasPrefix(k.Key, "pg_"), "status %d", a.status), err)
	tokens := []string{p.c.Token, p.app, p.reader, k.Key}
	for _, path := range []string{"", "keys", "config", "apis", "webhooks", "oauth-connections", "endpoints", "audit?limit=100", "logs?limit=100", "openapi.json"} {
		a, err := p.do(ctx, http.MethodGet, p.reader, path, "", nil)
		leak := ""
		for _, t := range tokens {
			if t != "" && strings.Contains(string(a.body), t) {
				leak = "a pg_ key"
			}
		}
		if strings.Contains(string(a.body), "sha256:") {
			leak = "a key hash"
		}
		p.record("secrets", "GET "+path, path, want(leak == "", "%s in the answer", leak), err)
	}
}

func escape(s string) string {
	return strings.NewReplacer(" ", "%20", "'", "%27", "=", "%3D", "-", "%2D").Replace(s)
}
