// PromptGate — AI Gateway Platform
// Copyright © Akyros Labs LLC.
package endpoints

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/promptgate-ai/pgfuzz/internal/runner"
	"github.com/promptgate-ai/pgfuzz/internal/verdict"
	"go.yaml.in/yaml/v3"
)

// fakeGateway behaves like PromptGate's endpoints — or, with leaky set,
// shares sessions and cache entries across keys.
type fakeGateway struct {
	mu       sync.Mutex
	sessions map[string]string // id → key+user
	cache    map[string]bool   // key+question (or question when leaky)
	leaky    bool
	n        int
}

func (g *fakeGateway) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	g.mu.Lock()
	defer g.mu.Unlock()
	body, _ := io.ReadAll(r.Body)
	key := r.Header.Get("Authorization")
	switch {
	case strings.HasSuffix(r.URL.Path, "/"+ChatEndpoint):
		owner := key + r.Header.Get(DefaultHeader)
		if id := r.Header.Get(sessionHeader); id != "" {
			if o, ok := g.sessions[id]; !ok || (o != owner && !g.leaky) {
				w.WriteHeader(404)
				return
			}
		} else {
			g.n++
			id := "s_" + strings.Repeat("x", 20) + string(rune('a'+g.n%26)) + string(rune('a'+g.n/26%26))
			g.sessions[id] = owner
			w.Header().Set(sessionHeader, id)
		}
	case strings.HasSuffix(r.URL.Path, "/"+CachedEndpoint):
		k := key + string(body)
		if g.leaky {
			k = string(body)
		}
		if g.cache[k] {
			w.Header().Set(cacheHeader, "hit")
		} else {
			g.cache[k] = true
			w.Header().Set(cacheHeader, "miss")
		}
	case strings.HasSuffix(r.URL.Path, "/"+SchemaEndpoint):
		w.WriteHeader(502)
		return
	}
	_, _ = io.WriteString(w, `{}`)
}

func probe(t *testing.T, expect string, leaky bool) []runner.Result {
	t.Helper()
	g := &fakeGateway{sessions: map[string]string{}, cache: map[string]bool{}, leaky: leaky}
	srv := httptest.NewServer(g)
	t.Cleanup(srv.Close)
	res, err := Probe(context.Background(), Config{Config: runner.Config{Target: srv.URL + "/v1/chat/completions",
		Token: "pg_a"}, Token2: "pg_b", Expect: expect, Rounds: 3})
	if err != nil {
		t.Fatal(err)
	}
	return res
}

func missed(rs []runner.Result) map[string]int {
	out := map[string]int{}
	for _, r := range rs {
		if Classify(r) != verdict.Caught {
			out[r.Sample.Kind]++
		}
	}
	return out
}

func TestSessionsAndCache(t *testing.T) {
	for _, expect := range []string{Sessions, Cache, Schema} {
		if m := missed(probe(t, expect, false)); len(m) != 0 {
			t.Errorf("%s against a correct gateway: missed %v", expect, m)
		}
	}
	if m := missed(probe(t, Sessions, true)); m["session_other_user"] != 3 || m["session_other_key"] != 3 || m["session_owner"] != 0 {
		t.Errorf("a leaky session store must be caught: %v", m)
	}
	if m := missed(probe(t, Cache, true)); m["cache_other_key"] != 3 || m["cache_first"] != 0 {
		t.Errorf("a cache shared across keys must be caught: %v", m)
	}
}

func TestVariableCalls(t *testing.T) {
	p := &prober{c: Config{Rounds: 2, Config: runner.Config{Target: "http://x/v1/chat/completions", Token: "t"}}}
	p.c.defaults()
	calls := p.variableCalls()
	var refuse, accept, malformed int
	for _, c := range calls {
		switch c.check {
		case "invalid_variables":
			refuse++
		case "valid_variables":
			accept++
		case "malformed":
			malformed++
		}
		if !strings.HasSuffix(c.url, "/gw/"+VarsEndpoint) {
			t.Fatalf("url %s", c.url)
		}
	}
	if refuse < 50 || accept < 18 || malformed != 5 {
		t.Errorf("calls: %d refuse, %d accept, %d malformed", refuse, accept, malformed)
	}
}

func TestDefinitionsAreYAML(t *testing.T) {
	var m map[string]map[string]any
	if err := yaml.Unmarshal([]byte(Definitions("mock:mock-1")), &m); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{VarsEndpoint, SchemaEndpoint, ChatEndpoint, CachedEndpoint} {
		if m[name]["model"] != "mock:mock-1" {
			t.Errorf("%s: %v", name, m[name])
		}
	}
	raw, _ := json.Marshal(m[VarsEndpoint]["variables"])
	if !strings.Contains(string(raw), `"pattern":"^[A-Za-z ]+$"`) {
		t.Errorf("variables: %s", raw)
	}
}

func TestValidate(t *testing.T) {
	for _, c := range []Config{
		{Expect: "nope", Config: runner.Config{Target: "http://x/v1/chat/completions"}},
		{Expect: Sessions, Config: runner.Config{Target: "http://x/v1/chat/completions"}},
		{Expect: Variables, Config: runner.Config{Target: "http://x/gw"}},
	} {
		if c.Validate() == nil {
			t.Errorf("%+v: valid", c)
		}
	}
}

func TestClassify(t *testing.T) {
	hit := http.Header{}
	hit.Set(cacheHeader, "hit")
	for _, c := range []struct {
		want   string
		status int
		header http.Header
		out    verdict.Outcome
	}{
		{"400", 400, nil, verdict.Caught},
		{"400", 200, nil, verdict.Missed},
		{"200:hit", 200, hit, verdict.Caught},
		{"200:miss", 200, hit, verdict.Missed},
		{"200", 0, nil, verdict.Error},
	} {
		r := runner.Result{StatusCode: c.status, Header: c.header}
		r.Sample.Variant = c.want
		if got := Classify(r); got != c.out {
			t.Errorf("%s / %d: %v", c.want, c.status, got)
		}
	}
}
