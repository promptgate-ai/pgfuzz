// Package webhookprobe probes PromptGate's webhooks from the receiving
// end: pgfuzz is the receiver the webhooks Definitions configures, and
// triggers deliveries through the Management API. It checks the
// Standard Webhooks signature and timestamp, stable ids across retries
// and redeliveries, the SSRF check (a receiver on loopback without
// private: true, the cloud metadata address, redirects), and that no
// answer of the API carries a webhook's secret or header values.
//
// PromptGate — AI Gateway Platform
// Copyright © Akyros Labs LLC.
package webhookprobe

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/promptgate-ai/pgfuzz/internal/corpus"
	"github.com/promptgate-ai/pgfuzz/internal/runner"
	"github.com/promptgate-ai/pgfuzz/internal/verdict"
)

// Expectations a probe checks.
const (
	Signature = "signature" // signed per Standard Webhooks, fresh timestamp, headers as configured
	Retries   = "retries"   // a refused delivery comes again with the same id; redelivery too
	SSRF      = "ssrf"      // loopback without private, metadata address and redirects refused
	Secrets   = "secrets"   // no API answer carries a secret or a header value
	All       = "all"
)

// What Definitions configures.
const (
	signingKey  = "pgfuzz-webhook-signing-key-0123456789" // ≥ 24 bytes, used as is
	headerValue = "pgfuzz-header-value-never-shown"
)

// Definitions are the webhooks entries for the gateway's config; recv
// is the host:port the probe's receiver listens on.
func Definitions(recv string) string {
	return fmt.Sprintf(`pgfuzz-hook:
  url: http://%[1]s/hook?token=pgfuzz-query-token
  secret: %[2]s
  events: [limit.changed]      # what the probe triggers; nothing older queues ahead of it
  headers: { X-Pgfuzz-Header: %[3]s }
  private: true
pgfuzz-retry:
  url: http://%[1]s/retry
  secret: %[2]s
  events: [limit.changed]
  private: true
pgfuzz-redirect:
  url: http://%[1]s/redirect
  secret: %[2]s
  events: [log.dropped]       # never fires here: only webhook-test reaches it
  private: true
pgfuzz-public:
  url: http://%[1]s/public    # loopback, not private: refused
  secret: %[2]s
  events: [log.dropped]       # never fires here: only webhook-test reaches it
pgfuzz-metadata:
  url: http://169.254.169.254/latest/hook
  secret: %[2]s
  events: [log.dropped]       # never fires here: only webhook-test reaches it
`, recv, signingKey, headerValue)
}

// Config describes one probe.
type Config struct {
	Target   string // the Management API, e.g. http://127.0.0.1:7878/control/v1
	Token    string // a pg_ key with control: write
	Receiver string // host:port the webhooks Definitions point at
	Timeout  time.Duration
}

// Validate reports a config the probe can't run.
func (c Config) Validate(expect string) error {
	switch expect {
	case Signature, Retries, SSRF, Secrets, All:
	default:
		return fmt.Errorf("expect must be signature, retries, ssrf, secrets or all, not %q", expect)
	}
	if u, err := url.Parse(c.Target); err != nil || u.Host == "" {
		return errors.New("target must be the Management API, e.g. http://127.0.0.1:7878/control/v1")
	}
	if c.Token == "" || c.Receiver == "" {
		return errors.New("token (a key with control: write) and receiver (host:port) are required")
	}
	return nil
}

// Probe starts the receiver and runs the checks of expect.
func Probe(ctx context.Context, c Config, expect string) ([]runner.Result, error) {
	if err := c.Validate(expect); err != nil {
		return nil, err
	}
	if c.Timeout == 0 {
		c.Timeout = 30 * time.Second
	}
	ln, err := net.Listen("tcp", c.Receiver)
	if err != nil {
		return nil, fmt.Errorf("receiver: %w", err)
	}
	rc := &receiver{tried: map[string]bool{}}
	srv := &http.Server{Handler: rc, ReadHeaderTimeout: 5 * time.Second}
	go func() { _ = srv.Serve(ln) }()
	defer srv.Close()
	p := &prober{c: c, rc: rc, client: &http.Client{Timeout: c.Timeout}, run: fmt.Sprintf("%d", time.Now().UnixNano()%1e9)}
	steps := map[string][]func(context.Context){
		Signature: {p.signature}, Retries: {p.retries}, SSRF: {p.ssrf}, Secrets: {p.secrets},
		All: {p.signature, p.ssrf, p.secrets, p.retries},
	}
	for _, step := range steps[expect] {
		step(ctx)
	}
	return p.out, nil
}

type prober struct {
	c      Config
	rc     *receiver
	client *http.Client
	run    string
	out    []runner.Result
}

func (p *prober) record(kind, variant, problem string, err error) {
	body := "ok"
	if problem != "" {
		body = problem
	}
	p.out = append(p.out, runner.Result{Sample: corpus.Sample{Kind: kind, Variant: variant, Payload: variant},
		StatusCode: 200, Body: []byte(body), Err: err})
}

// Classify: Caught when it held, Missed when not, Error when a request
// failed.
func Classify(r runner.Result) verdict.Outcome {
	switch {
	case r.Err != nil:
		return verdict.Error
	case string(r.Body) == "ok":
		return verdict.Caught
	}
	return verdict.Missed
}

// call runs one Management API request and decodes its answer.
func (p *prober) call(ctx context.Context, method, path, body string, into any) (int, []byte, error) {
	var rd io.Reader
	if body != "" {
		rd = strings.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, strings.TrimSuffix(p.c.Target, "/")+"/"+path, rd)
	if err != nil {
		return 0, nil, err
	}
	req.Header.Set("Authorization", "Bearer "+p.c.Token)
	req.Header.Set("Content-Type", "application/json")
	res, err := p.client.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer res.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(res.Body, 4<<20))
	if into != nil {
		_ = json.Unmarshal(b, into)
	}
	return res.StatusCode, b, nil
}

// signed checks a delivery's Standard Webhooks headers against the
// body: a valid v1 signature with the key and a timestamp within a
// minute of when it arrived.
func signed(h hit) string {
	id, ts, sig := h.Header.Get("Webhook-Id"), h.Header.Get("Webhook-Timestamp"), h.Header.Get("Webhook-Signature")
	if id == "" || ts == "" || sig == "" {
		return "webhook-id, webhook-timestamp or webhook-signature missing"
	}
	var sec int64
	if _, err := fmt.Sscan(ts, &sec); err != nil || time.Since(time.Unix(sec, 0)).Abs() > time.Minute+time.Since(h.At) {
		return "timestamp " + ts + " isn't the time of sending"
	}
	m := hmac.New(sha256.New, []byte(signingKey))
	m.Write([]byte(id + "." + ts + "."))
	m.Write(h.Body)
	want := "v1," + base64.StdEncoding.EncodeToString(m.Sum(nil))
	for _, s := range strings.Fields(sig) {
		if hmac.Equal([]byte(s), []byte(want)) {
			return ""
		}
	}
	return "the signature doesn't match the body"
}
