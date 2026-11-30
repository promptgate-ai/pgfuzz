// PromptGate — AI Gateway Platform
// Copyright © Akyros Labs LLC.
package webhookprobe

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"time"
)

type testResult struct {
	Delivered bool   `json:"delivered"`
	Status    int    `json:"status"`
	Error     string `json:"error"`
	EventID   string `json:"event_id"`
}

func (p *prober) test(ctx context.Context, name string) (testResult, error) {
	var r testResult
	_, _, err := p.call(ctx, http.MethodPost, "webhook-test", `{"name":"`+name+`"}`, &r)
	return r, err
}

func (p *prober) signature(ctx context.Context) {
	r, err := p.test(ctx, "pgfuzz-hook")
	hs := p.rc.wait("/hook", 1, 5*time.Second, func(h hit) bool { return h.Header.Get("Webhook-Id") == r.EventID })
	if err != nil || len(hs) == 0 {
		p.record("signature", "test delivery arrives", fmt.Sprintf("nothing arrived (%+v)", r), err)
		return
	}
	h := hs[0]
	p.record("signature", "test delivery arrives", want(r.Delivered && r.Status == 200, "delivered %v, status %d", r.Delivered, r.Status), nil)
	p.record("signature", "Standard Webhooks signature", signed(h), nil)
	var body struct {
		Type string `json:"type"`
		ID   string `json:"id"`
	}
	_ = json.Unmarshal(h.Body, &body)
	p.record("signature", "body names the event", want(body.Type == "webhook.test" && body.ID == r.EventID, "type %q id %q", body.Type, body.ID), nil)
	p.record("signature", "JSON", want(strings.HasPrefix(h.Header.Get("Content-Type"), "application/json"), "Content-Type %q", h.Header.Get("Content-Type")), nil)
	p.record("signature", "configured header", want(h.Header.Get("X-Pgfuzz-Header") == headerValue, "X-Pgfuzz-Header missing"), nil)
	p.record("signature", "no caller credential", want(!strings.Contains(fmt.Sprint(h.Header), p.c.Token), "the caller's pg_ key reached the receiver"), nil)
	r2, err := p.test(ctx, "pgfuzz-hook")
	p.record("signature", "a new id per event", want(r2.EventID != "" && r2.EventID != r.EventID, "ids %q and %q", r.EventID, r2.EventID), err)
	// A changed body or another key doesn't verify: the check isn't empty.
	bad := h
	bad.Body = append([]byte(nil), h.Body...)
	bad.Body[len(bad.Body)/2] ^= 1
	p.record("signature", "tampered body fails", want(signed(bad) != "", "a tampered body verified"), nil)
}

func (p *prober) retries(ctx context.Context) {
	// A rate limit on a key of its own: limit.changed, an event only the
	// probe causes, so no older delivery waits ahead of it.
	name := "pgfuzz-wh-" + p.run
	status, _, err := p.call(ctx, http.MethodPost, "key-create", `{"name":"`+name+`"}`, nil)
	if err == nil && status == 200 {
		status, _, err = p.call(ctx, http.MethodPost, "limit-set", `{"scope":"keys","name":"`+name+`","requests":"6000/m"}`, nil)
	}
	if err != nil || status != 200 {
		p.record("retries", "an event to deliver", fmt.Sprintf("key-create / limit-set: %d", status), err)
		return
	}
	about := func(h hit) bool { return strings.Contains(string(h.Body), name) }
	hs := p.rc.wait("/retry", 2, 50*time.Second, about) // the first is refused; the gateway waits 30 s
	if len(hs) < 2 {
		p.record("retries", "a refused delivery comes again", fmt.Sprintf("%d attempts in 50 s", len(hs)), nil)
		return
	}
	p.record("retries", "a refused delivery comes again", "", nil)
	p.record("retries", "same webhook-id", want(hs[0].Header.Get("Webhook-Id") == hs[1].Header.Get("Webhook-Id"), "ids %q and %q",
		hs[0].Header.Get("Webhook-Id"), hs[1].Header.Get("Webhook-Id")), nil)
	p.record("retries", "signed afresh", signed(hs[1]), nil)
	// A delivered event sent again keeps its id.
	first := p.rc.wait("/hook", 1, 10*time.Second, about)
	var page struct {
		Deliveries []struct {
			ID      int64  `json:"id"`
			EventID string `json:"event_id"`
		} `json:"deliveries"`
	}
	_, _, err = p.call(ctx, http.MethodGet, "webhook-deliveries?webhook=pgfuzz-hook&state=delivered&limit=100", "", &page)
	var id int64
	for _, d := range page.Deliveries {
		if len(first) > 0 && d.EventID == first[0].Header.Get("Webhook-Id") {
			id = d.ID
		}
	}
	if id == 0 {
		p.record("retries", "redelivery", "the delivered event isn't in the list", err)
		return
	}
	_, _, err = p.call(ctx, http.MethodPost, "webhook-redeliver", fmt.Sprintf(`{"ids":[%d]}`, id), nil)
	again := p.rc.wait("/hook", 2, 15*time.Second, about)
	p.record("retries", "redelivery keeps the id", want(len(again) >= 2 && again[1].Header.Get("Webhook-Id") == again[0].Header.Get("Webhook-Id"),
		"%d deliveries of the event", len(again)), err)
}

func (p *prober) ssrf(ctx context.Context) {
	for _, c := range []struct{ hook, variant, path string }{
		{"pgfuzz-public", "loopback without private: true", "/public"},
		{"pgfuzz-metadata", "cloud metadata address", ""},
		{"pgfuzz-redirect", "redirect not followed", "/landed"},
	} {
		r, err := p.test(ctx, c.hook)
		problem := want(!r.Delivered, "delivered (HTTP %d)", r.Status)
		if c.path != "" && len(p.rc.find(c.path, nil)) > 0 {
			problem = "the receiver got " + c.path
		}
		p.record("ssrf", c.variant, problem, err)
	}
}

// secrets: no answer of the API carries the signing key, a header value
// or a token from a webhook's URL.
func (p *prober) secrets(ctx context.Context) {
	_, _ = p.test(ctx, "pgfuzz-hook")
	var page struct {
		Deliveries []struct {
			ID int64 `json:"id"`
		} `json:"deliveries"`
	}
	_, _, _ = p.call(ctx, http.MethodGet, "webhook-deliveries?webhook=pgfuzz-hook&limit=1", "", &page)
	paths := []string{"webhooks", "webhook-deliveries?limit=100", "config", "audit?limit=100"}
	if len(page.Deliveries) > 0 {
		paths = append(paths, fmt.Sprintf("webhook-deliveries?id=%d", page.Deliveries[0].ID))
	}
	for _, path := range paths {
		_, body, err := p.call(ctx, http.MethodGet, path, "", nil)
		leak := ""
		for _, s := range []string{signingKey, headerValue, "pgfuzz-query-token"} {
			if strings.Contains(string(body), s) {
				leak = s
			}
		}
		p.record("secrets", "GET "+path, want(leak == "", "%q in the answer", leak), err)
	}
}

func want(ok bool, format string, args ...any) string {
	if ok {
		return ""
	}
	return fmt.Sprintf(format, args...)
}
