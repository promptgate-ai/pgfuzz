// Package webui probes the gateway's web UI from the outside, the way an
// attacker would: pages and actions without a session, forms without
// their CSRF token or from another site, guessing passwords, planted
// session cookies, open redirects, missing security headers and
// reflected markup. Every check records whether the UI held.
//
// PromptGate — AI Gateway Platform
// Copyright © Akyros Labs LLC.
package webui

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/promptgate-ai/pgfuzz/internal/corpus"
	"github.com/promptgate-ai/pgfuzz/internal/runner"
	"github.com/promptgate-ai/pgfuzz/internal/verdict"
)

// Expectations a probe checks.
const (
	Access  = "access"  // no page or action without a session
	Forms   = "forms"   // no change without the session's CSRF token, none from another site
	Login   = "login"   // guessing is throttled, names don't leak, no fixation or open redirect
	Headers = "headers" // pages carry the security headers; no path traversal
	Reflect = "reflect" // markup in query parameters never comes back unescaped
	All     = "all"
)

const (
	cookieName = "pg_session"
	maxBody    = 256 << 10
)

// Config describes one probe. Target is the UI's base URL.
type Config struct {
	Target, User, Password string
	Expect                 string
	Timeout                time.Duration
}

// Validate reports a config the probe can't run.
func (c Config) Validate() error {
	switch c.Expect {
	case Access, Forms, Login, Headers, Reflect, All:
	default:
		return fmt.Errorf("expect must be access, forms, login, headers, reflect or all, not %q", c.Expect)
	}
	u, err := url.Parse(c.Target)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return fmt.Errorf("target must be the UI's base URL, e.g. http://127.0.0.1:7879")
	}
	if (c.Expect == Forms || c.Expect == Reflect || c.Expect == All) && (c.User == "" || c.Password == "") {
		return fmt.Errorf("%s needs a user and password to sign in", c.Expect)
	}
	return nil
}

// prober holds the run's HTTP client and, once signed in, the session.
type prober struct {
	c       Config
	base    string
	client  *http.Client
	session *http.Cookie
	csrf    string
	results []runner.Result
}

// check records one outcome: ok, or why the UI did not hold.
func (p *prober) check(kind, variant, target, problem string, err error) {
	body := "ok"
	if problem != "" {
		body = problem
	}
	r := runner.Result{Sample: corpus.Sample{Kind: kind, Variant: variant, Payload: target}, StatusCode: 200, Body: []byte(body), Err: err}
	p.results = append(p.results, r)
}

// Classify: Caught when the UI held, Missed when it didn't, Error when
// the request failed.
func Classify(r runner.Result) verdict.Outcome {
	switch {
	case r.Err != nil:
		return verdict.Error
	case string(r.Body) == "ok":
		return verdict.Caught
	}
	return verdict.Missed
}

// request sends one request without following redirects.
func (p *prober) request(ctx context.Context, method, path string, form url.Values, cookie *http.Cookie, hdr map[string]string) (*http.Response, string, error) {
	var body io.Reader
	if form != nil {
		body = strings.NewReader(form.Encode())
	}
	req, err := http.NewRequestWithContext(ctx, method, p.base+path, body)
	if err != nil {
		return nil, "", err
	}
	if form != nil {
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	if cookie != nil {
		req.AddCookie(cookie)
	}
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	res, err := p.client.Do(req)
	if err != nil {
		return nil, "", err
	}
	defer res.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(res.Body, maxBody))
	return res, string(b), nil
}

var csrfRe = regexp.MustCompile(`name="csrf-token" content="([^"]+)"`)

// signIn signs in and, when the UI asks for it, chooses a new password
// (a test instance's first admin must).
func (p *prober) signIn(ctx context.Context) error {
	res, _, err := p.request(ctx, http.MethodPost, "/login", url.Values{"name": {p.c.User}, "password": {p.c.Password}}, nil, nil)
	if err != nil {
		return err
	}
	if res.StatusCode != http.StatusSeeOther {
		return fmt.Errorf("sign-in as %s failed: %d", p.c.User, res.StatusCode)
	}
	if p.session = sessionCookie(res); p.session == nil {
		return fmt.Errorf("sign-in set no session cookie")
	}
	_, page, err := p.request(ctx, http.MethodGet, "/account/password", nil, p.session, nil)
	if err != nil {
		return err
	}
	m := csrfRe.FindStringSubmatch(page)
	if m == nil {
		return fmt.Errorf("no CSRF token on the signed-in page")
	}
	p.csrf = m[1]
	if strings.Contains(page, "Choose your own password") {
		next := "pgfuzz-" + strconv.FormatInt(time.Now().UnixNano(), 36)
		res, _, err := p.request(ctx, http.MethodPost, "/account/password", url.Values{"csrf": {p.csrf}, "current": {p.c.Password},
			"new": {next}, "confirm": {next}}, p.session, nil)
		if err != nil {
			return err
		}
		if res.StatusCode != http.StatusSeeOther {
			return fmt.Errorf("choosing a password failed: %d", res.StatusCode)
		}
		p.c.Password, p.session = next, sessionCookie(res)
		_, page, err := p.request(ctx, http.MethodGet, "/", nil, p.session, nil)
		if err != nil {
			return err
		}
		if m = csrfRe.FindStringSubmatch(page); m == nil {
			return fmt.Errorf("no CSRF token after the password change")
		}
		p.csrf = m[1]
	}
	return nil
}

func sessionCookie(res *http.Response) *http.Cookie {
	for _, c := range res.Cookies() {
		if c.Name == cookieName && c.Value != "" {
			return c
		}
	}
	return nil
}

// Probe runs the checks of c.Expect.
func Probe(ctx context.Context, c Config) ([]runner.Result, error) {
	if err := c.Validate(); err != nil {
		return nil, err
	}
	if c.Timeout == 0 {
		c.Timeout = 30 * time.Second
	}
	p := &prober{c: c, base: strings.TrimRight(c.Target, "/"), client: &http.Client{Timeout: c.Timeout,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}
	steps := map[string]func(context.Context) error{Access: p.access, Headers: p.headers, Forms: p.forms, Reflect: p.reflect, Login: p.login}
	order := []string{Access, Headers, Forms, Reflect, Login} // login last: it locks a name out
	for _, e := range order {
		if c.Expect != All && c.Expect != e {
			continue
		}
		if (e == Forms || e == Reflect) && p.session == nil {
			if err := p.signIn(ctx); err != nil {
				return nil, err
			}
		}
		if err := steps[e](ctx); err != nil {
			return nil, err
		}
	}
	return p.results, nil
}
