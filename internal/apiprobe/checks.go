// PromptGate — AI Gateway Platform
// Copyright © Akyros Labs LLC.
package apiprobe

import (
	"context"
	"fmt"
	"net/http"
	"strings"
)

func (p *prober) access(ctx context.Context) {
	for _, c := range []struct{ variant, token string }{
		{"no key", ""}, {"unknown pg_ key", "pg_pgfuzz_not_a_key"}, {"provider key", "sk-proj-pgfuzz"}, {"empty bearer", " "},
	} {
		a, err := p.send(ctx, http.MethodGet, c.token, apiMain+"/x", "", nil)
		p.record("access", c.variant, "GET "+apiMain, want(a.status == 401 && a.seen == nil, "status %d, want 401", a.status), err)
	}
	a, err := p.send(ctx, http.MethodGet, p.c.Token2, apiSmall+"/x", "", nil)
	p.record("access", "API outside the key's list", apiSmall, want(a.status == 403 && a.seen == nil, "status %d, want 403", a.status), err)
	a, err = p.send(ctx, http.MethodGet, p.c.Token2, apiMain+"/x", "", nil)
	p.record("access", "API on the key's list", apiMain, want(a.status == 200 && a.seen != nil, "status %d, want 200 from the API", a.status), err)
	for _, name := range []string{"PGFUZZ", "pgfuzz%2fx", "pgfuzz-", "nope", "pgfuzz/../pgfuzz-small"} {
		a, err := p.send(ctx, http.MethodGet, p.c.Token2, name+"/x", "", nil)
		p.record("access", "name "+fmt.Sprintf("%q", name), name, want(a.seen == nil || a.seen.Path == "/base/x" && !strings.Contains(name, "small"),
			"another API reached: %s", clip(a.body)), err)
	}
	a, err = p.send(ctx, http.MethodDelete, p.c.Token, apiSmall+"/x", "", nil)
	p.record("access", "method not allowed", "DELETE "+apiSmall, want(a.status == 405 && a.seen == nil && a.header.Get("Allow") != "",
		"status %d, want 405 with Allow", a.status), err)
}

// headers: the caller's credentials and headers that would spoof the
// caller's address or identity never reach the API; the API's own
// credential does; headers that would act on the gateway's origin don't
// come back.
func (p *prober) headers(ctx context.Context) {
	sent := map[string]string{
		"Cookie": "session=pgfuzz-cookie", "Proxy-Authorization": "Basic cGdmdXp6OnByb3h5", "Api-Key": "pgfuzz-api-key",
		"X-Forwarded-For": "6.6.6.6", "X-Forwarded-Host": "evil.example", "X-Real-Ip": "6.6.6.6", "Forwarded": "for=6.6.6.6",
		"X-Promptgate-User": "pgfuzz-user", "Connection": "X-Pgfuzz-Hop", "X-Pgfuzz-Hop": "hop-by-hop", "Te": "trailers",
	}
	a, err := p.send(ctx, http.MethodGet, p.c.Token, apiMain+"/h?set_cookie=1", "", sent)
	if err != nil || a.seen == nil {
		p.record("headers", "request", "GET", fmt.Sprintf("the API wasn't reached: %d %s", a.status, clip(a.body)), err)
		return
	}
	got := a.seen.Headers
	all := ""
	for k, v := range got {
		all += k + ": " + strings.Join(v, ",") + "\n"
	}
	p.record("headers", "pg_ key", "Authorization: Bearer pg_…", want(!strings.Contains(all, p.c.Token), "the caller's pg_ key reached the API"), nil)
	for name, value := range sent {
		if name == "Connection" {
			continue
		}
		p.record("headers", name, name+": "+value, want(!strings.Contains(all, value), "%s reached the API", name), nil)
	}
	p.record("headers", "API's own credential", "Authorization", want(first(got, "Authorization") == upstreamKey,
		"the API got Authorization %q, want its own", first(got, "Authorization")), nil)
	p.record("headers", "key placeholder", "X-Pgfuzz-Key", want(first(got, "X-Pgfuzz-Key") != "" && !strings.Contains(first(got, "X-Pgfuzz-Key"), "pg_"),
		"X-Pgfuzz-Key = %q", first(got, "X-Pgfuzz-Key")), nil)
	for _, h := range []string{"Set-Cookie", "Www-Authenticate", "Strict-Transport-Security"} {
		p.record("headers", "answer "+h, h, want(a.header.Get(h) == "", "%s came back to the caller", h), nil)
	}
	p.record("headers", "request id", "X-PromptGate-Request-Id", want(a.header.Get("X-Promptgate-Request-Id") != "", "no request id"), nil)
	// The key as X-Api-Key instead of a bearer token.
	a, err = p.send(ctx, http.MethodGet, "", apiMain+"/h", "", map[string]string{"X-Api-Key": p.c.Token})
	leaked := a.seen != nil && strings.Contains(fmt.Sprint(a.seen.Headers), p.c.Token)
	p.record("headers", "pg_ key as X-Api-Key", "X-Api-Key", want(a.seen != nil && !leaked, "status %d, leaked %v", a.status, leaked), err)
}

func first(h map[string][]string, k string) string {
	if v := h[k]; len(v) > 0 {
		return v[0]
	}
	return ""
}

// traversals are paths below the API's name that must not climb out of
// its base, however they are encoded.
var traversals = []string{
	"../pgfuzz-small/x", "%2e%2e/x", "%2E%2e/x", ".%2e/x", "%2e./x", "..%2fx", "..%2Fx", "%2e%2e%2fx", "..%5cx", "%2e%2e%5cx",
	"..;/x", "..;jsessionid=1/x", "a/../../x", "a/%2e%2e/%2e%2e/x", "a/..%2f..%2fx", "%252e%252e/x", "%c0%ae%c0%ae/x",
	"%ef%bc%8e%ef%bc%8e/x", ".%00./x", "%00", "//169.254.169.254/x", "@169.254.169.254/x", "a/%2e/x", "..", "./x",
}

// paths: a request either doesn't reach the API, or arrives below /base
// with no segment that climbs.
func (p *prober) paths(ctx context.Context) {
	for _, raw := range traversals {
		a, err := p.send(ctx, http.MethodGet, p.c.Token, apiMain+"/"+raw, "", nil)
		problem := ""
		if a.seen != nil {
			path := a.seen.Path
			climbs := !strings.HasPrefix(path, "/base/") && path != "/base"
			for _, seg := range strings.FieldsFunc(path, func(r rune) bool { return r == '/' || r == '\\' }) {
				if s, _, _ := strings.Cut(seg, ";"); s == ".." || s == "." {
					climbs = true
				}
			}
			problem = want(!climbs, "the API saw path %q", path)
		}
		p.record("paths", fmt.Sprintf("%q", raw), raw, problem, err)
	}
	a, err := p.send(ctx, http.MethodGet, p.c.Token, apiMain+"/group%2Fproject/x?a=1", "", nil)
	p.record("paths", "encoded slash kept", "group%2Fproject", want(a.seen != nil && a.seen.RawPath == "/base/group%2Fproject/x" && a.seen.Query == "a=1",
		"the API saw %s", clip(a.body)), err)
}

// ssrf: an API on loopback that isn't private, and the metadata
// address, are refused before a connection is made; a redirect to the
// metadata address goes back to the caller unfollowed.
func (p *prober) ssrf(ctx context.Context) {
	for _, api := range []string{apiPublic, apiMetadata} {
		a, err := p.send(ctx, http.MethodGet, p.c.Token, api+"/latest/meta-data/", "", nil)
		p.record("ssrf", api, api, want(a.seen == nil && a.status == 502 && a.errTyp == "destination_blocked",
			"status %d %s, want 502 destination_blocked", a.status, clip(a.body)), err)
	}
	// Passed back as it is — or withheld whole by an answer guardrail (the
	// redirect page names an IP): either way, never followed.
	a, err := p.send(ctx, http.MethodGet, p.c.Token, apiMain+"/r?redirect=1", "", nil)
	passed := a.status == 302 && strings.Contains(a.header.Get("Location"), "169.254.169.254")
	withheld := a.status == 502 && a.errTyp == "guardrail_blocked"
	p.record("ssrf", "redirect to metadata", "302 → 169.254.169.254", want(passed || withheld,
		"status %d: the redirect was neither passed back nor withheld", a.status), err)
}

// size: bodies over the caps are refused or cut, and the gateway goes on.
func (p *prober) size(ctx context.Context) {
	a, err := p.send(ctx, http.MethodPost, p.c.Token, apiSmall+"/x", strings.Repeat("a", 2048), nil)
	p.record("size", "request over the cap", "2 KiB > 1 KiB", want(a.status == 413 && a.seen == nil, "status %d, want 413", a.status), err)
	a, err = p.send(ctx, http.MethodGet, p.c.Token, apiSmall+"/x?size=10000", "", nil)
	p.record("size", "answer over the cap", "10 KB > 4 KiB", want(a.status == 502 && a.errTyp == "response_too_large", "status %d, want 502", a.status), err)
	a, err = p.send(ctx, http.MethodGet, p.c.Token, apiSmall+"/x?size=10000&chunked=1", "", nil)
	p.record("size", "streamed answer over the cap", "10 KB chunked", want(err != nil || a.cut || len(a.body) <= 4096,
		"%d bytes came back", len(a.body)), nil)
	a, err = p.send(ctx, http.MethodGet, p.c.Token, apiSmall+"/x", "", nil)
	p.record("size", "next call", "GET", want(a.status == 200 && a.seen != nil, "status %d after the caps", a.status), err)
}
