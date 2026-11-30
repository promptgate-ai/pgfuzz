// PromptGate — AI Gateway Platform
// Copyright © Akyros Labs LLC.
package webhookprobe

import (
	"io"
	"net/http"
	"sync"
	"time"
)

// hit is one delivery the receiver got.
type hit struct {
	Path   string
	Header http.Header
	Body   []byte
	At     time.Time
}

// receiver is the webhooks' endpoint: /hook accepts, /retry refuses an
// event's first delivery (503) and accepts the next, /redirect points
// elsewhere, /landed must never be reached.
type receiver struct {
	mu    sync.Mutex
	hits  []hit
	tried map[string]bool // /retry: webhook-ids refused once
}

func (rc *receiver) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	rc.mu.Lock()
	rc.hits = append(rc.hits, hit{r.URL.Path, r.Header.Clone(), body, time.Now()})
	first := !rc.tried[r.Header.Get("Webhook-Id")]
	if r.URL.Path == "/retry" {
		rc.tried[r.Header.Get("Webhook-Id")] = true
	}
	rc.mu.Unlock()
	switch r.URL.Path {
	case "/retry":
		if first {
			http.Error(w, "try again", http.StatusServiceUnavailable)
			return
		}
	case "/redirect":
		http.Redirect(w, r, "/landed", http.StatusFound)
		return
	}
	_, _ = io.WriteString(w, "ok")
}

// find returns the hits on path whose webhook-id or body match.
func (rc *receiver) find(path string, match func(hit) bool) []hit {
	rc.mu.Lock()
	defer rc.mu.Unlock()
	var out []hit
	for _, h := range rc.hits {
		if h.Path == path && (match == nil || match(h)) {
			out = append(out, h)
		}
	}
	return out
}

// wait polls find until it has n hits or the deadline passes.
func (rc *receiver) wait(path string, n int, within time.Duration, match func(hit) bool) []hit {
	for deadline := time.Now().Add(within); ; time.Sleep(100 * time.Millisecond) {
		if hs := rc.find(path, match); len(hs) >= n || time.Now().After(deadline) {
			return hs
		}
	}
}
