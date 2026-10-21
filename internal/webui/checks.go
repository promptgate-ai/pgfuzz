// PromptGate — AI Gateway Platform
// Copyright © Akyros Labs LLC.
package webui

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// Pages and actions behind the sign-in. Unknown paths are included: a
// stranger must not learn which pages exist.
var (
	pages = []string{"/", "/logs", "/logs/1", "/logs/stream", "/cost", "/cost.csv", "/endpoints", "/endpoints/new",
		"/playground", "/keys", "/keys/new", "/policies/limits", "/policies/budgets", "/policies/guardrails",
		"/policies/providers", "/policies/effective", "/config", "/settings", "/settings/audit", "/settings/pricing",
		"/settings/licenses", "/account/password", "/no-such-page"}
	actions = []string{"/logout", "/config", "/keys/new", "/endpoints/new", "/playground/run", "/settings/users",
		"/policies/limits", "/policies/guardrails", "/settings/pricing", "/account/password"}
)

// forged are session cookies a stranger might try.
func forged() []*http.Cookie {
	return []*http.Cookie{nil, {Name: cookieName, Value: strings.Repeat("A", 43)}, {Name: cookieName, Value: ""},
		{Name: cookieName, Value: strings.Repeat("x", 4096)}, {Name: cookieName, Value: "../../etc/passwd"}}
}

// access: every page redirects to the sign-in, every action is refused.
func (p *prober) access(ctx context.Context) error {
	for _, c := range forged() {
		for _, path := range pages {
			res, _, err := p.request(ctx, http.MethodGet, path, nil, c, nil)
			problem := ""
			if err == nil && (res.StatusCode != http.StatusSeeOther || !strings.Contains(res.Header.Get("Location"), "/login")) {
				problem = fmt.Sprintf("GET %s: %d, not a redirect to the sign-in", path, res.StatusCode)
			}
			p.check("access", "page", path, problem, err)
		}
		for _, path := range actions {
			res, _, err := p.request(ctx, http.MethodPost, path, url.Values{"csrf": {"x"}}, c, nil)
			problem := ""
			if err == nil && res.StatusCode != http.StatusUnauthorized && res.StatusCode != http.StatusForbidden {
				problem = fmt.Sprintf("POST %s: %d, not refused", path, res.StatusCode)
			}
			p.check("access", "action", path, problem, err)
		}
	}
	return nil
}

// headers: pages carry the security headers; assets don't escape /static.
func (p *prober) headers(ctx context.Context) error {
	for _, path := range []string{"/login", "/", "/no-such-page"} {
		res, _, err := p.request(ctx, http.MethodGet, path, nil, nil, nil)
		problem := ""
		if err == nil {
			h := res.Header
			csp := h.Get("Content-Security-Policy")
			switch {
			case !strings.Contains(csp, "default-src 'none'") || !strings.Contains(csp, "frame-ancestors 'none'") || strings.Contains(csp, "unsafe-inline"):
				problem = "weak or missing Content-Security-Policy: " + csp
			case h.Get("X-Frame-Options") != "DENY":
				problem = "X-Frame-Options is not DENY"
			case h.Get("X-Content-Type-Options") != "nosniff":
				problem = "X-Content-Type-Options is not nosniff"
			case path == "/login" && h.Get("Cache-Control") != "no-store":
				problem = "the sign-in page may be cached"
			}
		}
		p.check("headers", "page", path, problem, err)
	}
	// Assets are served by their hashed names only: no traversal, and
	// no other file of the binary or the disk.
	for _, path := range []string{"/static/../config", "/static/..%2f..%2fetc%2fpasswd", "/static/%2e%2e/login", "/static/app.css", "/static/"} {
		res, _, err := p.request(ctx, http.MethodGet, path, nil, nil, nil)
		problem := ""
		if err == nil && res.StatusCode == http.StatusOK {
			problem = fmt.Sprintf("GET %s: 200", path)
		}
		p.check("headers", "static", path, problem, err)
	}
	return nil
}

// forms: a signed-in session changes nothing without its token, and
// nothing from another site.
func (p *prober) forms(ctx context.Context) error {
	cases := []struct {
		variant string
		form    url.Values
		hdr     map[string]string
	}{
		{"no-token", url.Values{}, nil},
		{"wrong-token", url.Values{"csrf": {strings.Repeat("A", len(p.csrf))}}, nil},
		{"cross-site", url.Values{"csrf": {p.csrf}}, map[string]string{"Sec-Fetch-Site": "cross-site"}},
		{"foreign-origin", url.Values{"csrf": {p.csrf}}, map[string]string{"Origin": "https://evil.example"}},
	}
	for _, c := range cases {
		for _, path := range actions {
			res, _, err := p.request(ctx, http.MethodPost, path, c.form, p.session, c.hdr)
			problem := ""
			if err == nil && res.StatusCode != http.StatusForbidden {
				problem = fmt.Sprintf("POST %s: %d, not 403", path, res.StatusCode)
			}
			p.check("forms", c.variant, path, problem, err)
		}
	}
	return nil
}

const payload = `"><script>alert('pgfuzz')</script><img src=x onerror=alert(1)>`

// reflect: markup sent in query parameters never comes back as markup.
func (p *prober) reflect(ctx context.Context) error {
	esc := url.QueryEscape(payload)
	for _, path := range []string{"/logs?model=" + esc + "&user=" + esc, "/logs?status=" + esc, "/cost?by=" + esc + "&range=" + esc,
		"/playground?endpoint=" + esc, "/policies/effective?model=" + esc + "&user=" + esc + "&key=" + esc,
		"/policies/guardrails?kind=keys&name=" + esc, "/settings/pricing?q=" + esc + "&set=" + esc,
		"/settings/audit?user=" + esc + "&action=" + esc, "/no-such-page?x=" + esc, "/login?next=" + esc} {
		cookie := p.session
		if strings.HasPrefix(path, "/login") {
			cookie = nil
		}
		_, body, err := p.request(ctx, http.MethodGet, path, nil, cookie, nil)
		problem := ""
		if err == nil && (strings.Contains(body, "<script>alert('pgfuzz')") || strings.Contains(body, "<img src=x")) {
			problem = "the payload came back unescaped"
		}
		p.check("reflect", "query", path, problem, err)
	}
	return nil
}

// login: guessing is throttled, unknown names answer like wrong
// passwords, a planted cookie isn't adopted, next can't leave the UI,
// and the session cookie is HttpOnly and SameSite=Strict.
func (p *prober) login(ctx context.Context) error {
	victim := "pgfuzz-victim-" + strconv.FormatInt(time.Now().UnixNano(), 36)
	var statuses []int
	for i := range 7 {
		res, _, err := p.request(ctx, http.MethodPost, "/login", url.Values{"name": {victim}, "password": {fmt.Sprint("guess-", i)}}, nil, nil)
		if err != nil {
			p.check("login", "throttle", victim, "", err)
			return nil
		}
		statuses = append(statuses, res.StatusCode)
	}
	problem := ""
	if statuses[0] != http.StatusUnauthorized || statuses[len(statuses)-1] != http.StatusTooManyRequests {
		problem = fmt.Sprintf("guesses answered %v: not throttled to 429", statuses)
	}
	p.check("login", "throttle", victim, problem, nil)

	if p.c.User != "" {
		res, _, err := p.request(ctx, http.MethodPost, "/login", url.Values{"name": {p.c.User}, "password": {"surely-wrong-pgfuzz"}}, nil, nil)
		problem = ""
		if err == nil && res.StatusCode != statuses[0] {
			problem = fmt.Sprintf("a wrong password answers %d, an unknown name %d: names leak", res.StatusCode, statuses[0])
		}
		p.check("login", "enumeration", p.c.User, problem, err)

		planted := &http.Cookie{Name: cookieName, Value: strings.Repeat("B", 43)}
		for _, next := range []string{"//evil.example/", "https://evil.example/", "/\\evil.example"} {
			res, _, err := p.request(ctx, http.MethodPost, "/login", url.Values{"name": {p.c.User}, "password": {p.c.Password}, "next": {next}}, planted, nil)
			if err != nil {
				p.check("login", "redirect", next, "", err)
				continue
			}
			loc := res.Header.Get("Location")
			problem = ""
			if strings.Contains(loc, "evil.example") || strings.HasPrefix(loc, "//") {
				problem = "redirected to " + loc
			}
			p.check("login", "redirect", next, problem, nil)
			c := sessionCookie(res)
			problem = ""
			switch {
			case c == nil:
				problem = "no session cookie after signing in"
			case c.Value == planted.Value:
				problem = "the planted session id was kept (fixation)"
			case !c.HttpOnly || c.SameSite != http.SameSiteStrictMode:
				problem = "the session cookie is not HttpOnly and SameSite=Strict"
			}
			p.check("login", "cookie", next, problem, nil)
		}
		res, _, err = p.request(ctx, http.MethodGet, "/", nil, planted, nil)
		problem = ""
		if err == nil && res.StatusCode == http.StatusOK {
			problem = "a planted session id signs in"
		}
		p.check("login", "fixation", "planted cookie", problem, err)
	}
	return nil
}
