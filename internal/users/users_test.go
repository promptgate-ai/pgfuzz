// PromptGate — AI Gateway Platform
// Copyright © Akyros Labs LLC.
package users

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/promptgate-ai/pgfuzz/internal/runner"
	"github.com/promptgate-ai/pgfuzz/internal/verdict"
)

// gateway answers like PromptGate with users.* configured: policy is
// "optional", "required" or "ignore"; shared makes it count every user
// against one allowance — the bug the isolated probe exists to catch.
func gateway(t *testing.T, policy string, limit int, shared bool) string {
	var mu sync.Mutex
	used := map[string]int{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer pg_test" {
			w.WriteHeader(401)
			return
		}
		id := r.Header.Get("X-PromptGate-User")
		switch {
		case policy == "required" && id == "":
			w.WriteHeader(400)
			return
		case policy == "ignore" || id == "":
			w.WriteHeader(200)
			return
		}
		if shared {
			id = "everyone"
		}
		mu.Lock()
		used[id]++
		over := used[id] > limit
		mu.Unlock()
		if over {
			w.WriteHeader(429)
			return
		}
		w.WriteHeader(200)
	}))
	t.Cleanup(srv.Close)
	return srv.URL
}

func probe(t *testing.T, target, expect string) map[string][2]int {
	t.Helper()
	res, err := Probe(context.Background(), Config{Config: runner.Config{Target: target, Token: "pg_test", Concurrency: 8},
		Header: DefaultHeader, Expect: expect, Users: 5, PerUser: 3})
	if err != nil {
		t.Fatal(err)
	}
	got := map[string][2]int{} // check/expected → [as expected, other]
	for _, r := range res {
		k := r.Sample.Kind + "/" + r.Sample.Variant
		c := got[k]
		switch Classify(r) {
		case verdict.Caught:
			c[0]++
		case verdict.Missed:
			c[1]++
		default:
			t.Fatalf("error result %+v", r)
		}
		got[k] = c
	}
	return got
}

func TestIsolated(t *testing.T) {
	got := probe(t, gateway(t, "optional", 3, false), Isolated)
	want := map[string][2]int{"within_limit/200": {15, 0}, "over_limit/429": {5, 0}, "other_users/200": {5, 0}}
	for k, v := range want {
		if got[k] != v {
			t.Errorf("%s = %v, want %v", k, got[k], v)
		}
	}
	// One allowance for everyone: the probe must notice.
	got = probe(t, gateway(t, "optional", 3, true), Isolated)
	if got["within_limit/200"][1] == 0 || got["other_users/200"][0] != 0 {
		t.Errorf("shared limit not detected: %v", got)
	}
}

func TestRequiredAndIgnored(t *testing.T) {
	if got := probe(t, gateway(t, "required", 3, false), Required); got["without_id/400"] != [2]int{5, 0} || got["with_id/200"] != [2]int{5, 0} {
		t.Errorf("required: %v", got)
	}
	if got := probe(t, gateway(t, "optional", 3, false), Required); got["without_id/400"] != [2]int{0, 5} {
		t.Errorf("a key that doesn't require ids must fail: %v", got)
	}
	if got := probe(t, gateway(t, "ignore", 3, false), Ignored); got["ignored_id/200"] != [2]int{4, 0} {
		t.Errorf("ignored: %v", got)
	}
	if got := probe(t, gateway(t, "optional", 3, false), Ignored); got["ignored_id/200"] != [2]int{3, 1} {
		t.Errorf("a key that limits ids must fail: %v", got)
	}
}

func TestValidateAndClassify(t *testing.T) {
	for want, c := range map[string]Config{
		"expect must be":  {Expect: "x", Users: 1, Header: "h"},
		"users must be":   {Expect: Required, Header: "h"},
		"per_user":        {Expect: Isolated, Users: 1, Header: "h"},
		"header must not": {Expect: Required, Users: 1},
	} {
		if err := c.Validate(); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v", want, err)
		}
	}
	if Classify(runner.Result{StatusCode: 0}) != verdict.Error || Classify(runner.Result{StatusCode: 200}) != verdict.Error {
		t.Error("no status or no expectation is an error")
	}
}

func TestIDsUniquePerRun(t *testing.T) {
	c := Config{Header: DefaultHeader, Prefix: "p-"}
	s := c.samples("x", 200, 2, 2, "")
	if len(s) != 4 || s[0].Headers[DefaultHeader] != "p-0" || s[1].Headers[DefaultHeader] != "p-1" || s[2].Headers[DefaultHeader] != "p-0" {
		t.Errorf("samples %+v", s)
	}
	if none := c.samples("x", 400, 1, 1, "\x00"); none[0].Headers != nil {
		t.Error("no-id samples must send no header")
	}
}
