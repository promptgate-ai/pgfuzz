// PromptGate — AI Gateway Platform
// Copyright © Akyros Labs LLC.
package apiprobe

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"strings"
	"testing"

	"github.com/promptgate-ai/pgfuzz/internal/verdict"
)

func TestEcho(t *testing.T) {
	srv := httptest.NewServer(Echo{})
	defer srv.Close()
	noFollow := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	get := func(path string) (*http.Response, string) {
		res, err := noFollow.Get(srv.URL + path)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		b, _ := io.ReadAll(res.Body)
		return res, string(b)
	}
	res, body := get("/base/group%2Fx?q=1&set_cookie=1")
	var s Seen
	if err := json.Unmarshal([]byte(body), &s); err != nil || s.RawPath != "/base/group%2Fx" || s.Query != "q=1&set_cookie=1" ||
		res.Header.Get("Set-Cookie") == "" || res.Header.Get(echoHeader) != "1" {
		t.Errorf("echo: %s %v", body, res.Header)
	}
	if _, body := get("/x?b64=" + url.QueryEscape(base64.StdEncoding.EncodeToString([]byte("hi there")))); !strings.Contains(body, `"text":"hi there"`) {
		t.Errorf("b64: %s", body)
	}
	if res, _ := get("/x?redirect=1"); res.StatusCode != 302 || !strings.Contains(res.Header.Get("Location"), "169.254.169.254") {
		t.Errorf("redirect: %d", res.StatusCode)
	}
	if res, body := get("/x?size=3000"); len(body) != 3000 || res.ContentLength != 3000 {
		t.Errorf("size: %d", len(body))
	}
	if !strings.Contains(Definitions("127.0.0.1:1"), "pgfuzz-metadata:\n  url: http://169.254.169.254/latest") {
		t.Error("definitions")
	}
}

func TestValidateAndClassify(t *testing.T) {
	for _, c := range []Config{
		{Target: "http://x/api", Token: "pg_a", Expect: "nope"},
		{Target: "x", Token: "pg_a", Expect: Paths},
		{Target: "http://x/api", Expect: Paths},
		{Target: "http://x/api", Token: "pg_a", Expect: Access},
	} {
		if c.Validate() == nil {
			t.Errorf("%+v: no error", c)
		}
	}
	if (Config{Target: "http://x/api", Token: "pg_a", Token2: "pg_b", Expect: All}).Validate() != nil {
		t.Error("valid config refused")
	}
}

// A naive proxy that forwards everything as it is must fail the
// checks: the probe isn't vacuous.
func TestNaiveProxyFails(t *testing.T) {
	echo := httptest.NewServer(Echo{})
	defer echo.Close()
	up, _ := url.Parse(echo.URL)
	naive := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rest := strings.TrimPrefix(r.URL.EscapedPath(), "/api/")
		_, rest, _ = strings.Cut(rest, "/")
		rp := &httputil.ReverseProxy{Rewrite: func(pr *httputil.ProxyRequest) {
			pr.Out.URL.Scheme, pr.Out.URL.Host = up.Scheme, up.Host
			pr.Out.URL.RawPath = "/base/" + rest
			pr.Out.URL.Path, _ = url.PathUnescape(pr.Out.URL.RawPath)
			pr.Out.Header = pr.In.Header.Clone() // everything, credentials included
		}}
		rp.ServeHTTP(w, r)
	}))
	defer naive.Close()
	res, err := Probe(context.Background(), Config{Target: naive.URL + "/api", Token: "pg_naive", Token2: "pg_two", Expect: All, Count: 5})
	if err != nil {
		t.Fatal(err)
	}
	missed := map[string]int{}
	for _, r := range res {
		if Classify(r) == verdict.Missed {
			missed[strings.Fields(r.Sample.Kind)[0]]++
		}
	}
	for _, kind := range []string{"access", "headers", "paths", "ssrf", "size", "requests", "answers"} {
		if missed[kind] == 0 {
			t.Errorf("the naive proxy passed every %s check", kind)
		}
	}
}
