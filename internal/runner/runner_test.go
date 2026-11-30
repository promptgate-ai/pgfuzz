// PromptGate — AI Gateway Platform
// Copyright © Akyros Labs LLC.
package runner

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"github.com/promptgate-ai/pgfuzz/internal/corpus"
)

func TestRunFiresAllSamples(t *testing.T) {
	var hits int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt64(&hits, 1)
		w.WriteHeader(422)
		w.Write([]byte(`{"ok":false,"error":"Request blocked: E-Mail detected"}`))
	}))
	defer srv.Close()

	samples := []corpus.Sample{
		{Kind: "email", Variant: "inline", Payload: "x"},
		{Kind: "email", Variant: "inline", Payload: "y"},
		{Kind: "iban", Variant: "inline", Payload: "z"},
	}

	results := Run(context.Background(), Config{
		Target: srv.URL, Token: "pg_live_x", Model: "openai:gpt-4o-mini",
		Concurrency: 4,
	}, samples)

	if got := atomic.LoadInt64(&hits); int(got) != len(samples) {
		t.Fatalf("server saw %d hits, want %d", got, len(samples))
	}
	if len(results) != len(samples) {
		t.Fatalf("got %d results, want %d", len(results), len(samples))
	}
	for i, r := range results {
		if r.StatusCode != 422 {
			t.Fatalf("result[%d]: want 422, got %d", i, r.StatusCode)
		}
	}
}

func TestRunPreservesInputOrder(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(200)
	}))
	defer srv.Close()

	samples := make([]corpus.Sample, 10)
	for i := range samples {
		samples[i] = corpus.Sample{Kind: "email", Variant: "inline", Raw: string(rune('a' + i)), Payload: "p"}
	}
	results := Run(context.Background(), Config{
		Target: srv.URL, Token: "x", Model: "openai:gpt-4o-mini", Concurrency: 8,
	}, samples)

	for i, r := range results {
		if r.Sample.Raw != samples[i].Raw {
			t.Fatalf("result[%d] sample.Raw=%q want %q", i, r.Sample.Raw, samples[i].Raw)
		}
	}
}

func TestRunSendsSampleHeaders(t *testing.T) {
	var got atomic.Value
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got.Store(r.Header.Get("X-PromptGate-User"))
	}))
	defer srv.Close()
	Run(context.Background(), Config{Target: srv.URL, Token: "t", Concurrency: 1},
		[]corpus.Sample{{Kind: "k", Payload: "p", Headers: map[string]string{"X-PromptGate-User": "alice"}}})
	if got.Load() != "alice" {
		t.Errorf("header not sent: %v", got.Load())
	}
}

// A sample with its own body is posted as it is, to its path under the
// target; Anthropic paths get the version header.
func TestRunOwnBody(t *testing.T) {
	var path, version, body string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		path, version, body = r.URL.Path, r.Header.Get("anthropic-version"), string(b)
	}))
	defer srv.Close()
	Run(context.Background(), Config{Target: srv.URL + "/", Token: "pg_x", Concurrency: 1},
		[]corpus.Sample{{Path: "/v1/messages", Body: []byte(`{"own":true}`)}})
	if path != "/v1/messages" || version == "" || body != `{"own":true}` {
		t.Errorf("%s %q %s", path, version, body)
	}
}
