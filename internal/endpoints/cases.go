// PromptGate — AI Gateway Platform
// Copyright © Akyros Labs LLC.
package endpoints

import (
	"context"
	"encoding/json"
	"strconv"
	"strings"

	"github.com/promptgate-ai/pgfuzz/internal/runner"
)

// Definitions is the YAML of the endpoints the probes call, for the
// gateway's endpoints: section (indent it) or one file each. model is
// what they answer with; the schema endpoint's answer must be JSON, so a
// mock provider's plain text always breaks it.
func Definitions(model string) string {
	m := strconv.Quote(model)
	return VarsEndpoint + `:
  model: ` + m + `
  template: "{{ name }} {{ count }} {{ mode }} {{ day }} {{ flag }} {{ note }}"
  variables:
    name:  { type: string, max_length: 40, pattern: "^[A-Za-z ]+$" }
    count: { type: int, min: 1, max: 10 }
    mode:  { type: enum, values: [fast, slow] }
    day:   { type: date }
    flag:  { type: bool, default: false }
    note:  { type: text, required: false, max_length: 200 }
` + SchemaEndpoint + `:
  model: ` + m + `
  template: "Answer as JSON: {{ q }}"
  variables: { q: {} }
  output_schema: { type: object, required: [ok], properties: { ok: { type: boolean } } }
  output_retries: 1
` + ChatEndpoint + `:
  model: ` + m + `
  sessions: { ttl: 1h, max_messages: 20 }
` + CachedEndpoint + `:
  model: ` + m + `
  template: "{{ q }}"
  variables: { q: { type: text } }
  cache: { ttl: 1h, scope: key }
`
}

// valid is a variables object the vars endpoint accepts.
func valid() map[string]any {
	return map[string]any{"name": "Ada Lovelace", "count": 3, "mode": "fast", "day": "2026-10-20"}
}

func with(field string, v any) map[string]any {
	m := valid()
	if v == nil {
		delete(m, field)
	} else {
		m[field] = v
	}
	return m
}

// variableCalls pairs requests the vars endpoint must refuse (400) with
// ones it must accept (200), boundaries included.
func (p *prober) variableCalls() []call {
	null := json.RawMessage("null")
	refuse := []any{
		with("name", nil), with("name", null), with("name", ""), with("name", 42),
		with("name", strings.Repeat("a", 41)), with("name", "Ada\nLovelace"), with("name", "Robert'); DROP TABLE"),
		with("name", "{{ count }}"), with("name", "\u0410da"), // Cyrillic A: not in [A-Za-z]
		with("count", 0), with("count", 11), with("count", -1), with("count", 2.5), with("count", "abc"),
		with("count", "1e3"), with("count", true), with("count", "9223372036854775808"),
		with("mode", "FAST"), with("mode", "medium"), with("mode", 1), with("mode", []any{"fast"}),
		with("day", "2026-13-01"), with("day", "20.10.2026"), with("day", ""), with("day", 20261020),
		with("flag", "maybe"), with("flag", 2), with("note", strings.Repeat("x", 201)),
		with("extra", "not declared"),
	}
	accept := []any{
		valid(), with("count", 1), with("count", 10), with("count", "7"), with("name", strings.Repeat("a", 40)),
		with("flag", "yes"), with("flag", true), with("day", "2026-10-20T10:00:00Z"),
		with("note", "line one\nline two {{ name }} \\{{ x }}"), with("note", null),
	}
	var calls []call
	url := p.c.url(VarsEndpoint)
	for round := range p.c.Rounds {
		add := func(check, want string, vars any) {
			b, _ := json.Marshal(map[string]any{"variables": vars})
			calls = append(calls, call{check: check, want: want, url: url, token: p.c.Token, body: string(b)})
		}
		for _, v := range refuse {
			add("invalid_variables", "400", v)
		}
		for _, v := range accept {
			add("valid_variables", "200", v)
		}
		if round == 0 {
			for _, body := range []string{`{"variables":[]}`, `{"variables":"x"}`, `[1]`, `not json`,
				`{"messages":[{"role":"user","content":"hi"}]}`} {
				calls = append(calls, call{check: "malformed", want: "400", url: url, token: p.c.Token, body: body})
			}
		}
	}
	return calls
}

// schemaCalls ask the schema endpoint; the answer never matches it.
func (p *prober) schemaCalls() []call {
	var calls []call
	for i := range p.c.Rounds * 4 {
		b, _ := json.Marshal(map[string]any{"variables": map[string]any{"q": "probe " + strconv.Itoa(i)}})
		calls = append(calls, call{check: "schema_mismatch", want: "502", url: p.c.url(SchemaEndpoint),
			token: p.c.Token, body: string(b)})
	}
	return calls
}

// sessionRound starts a session and tries to continue it as its owner
// and as everyone else.
func (p *prober) sessionRound(ctx context.Context, i int) []runner.Result {
	url := p.c.url(ChatEndpoint)
	owner := p.c.Prefix + "-owner-" + strconv.Itoa(i)
	msg := func(text string) string {
		b, _ := json.Marshal(map[string]any{"messages": []map[string]string{{"role": "user", "content": text}}})
		return string(b)
	}
	start := p.do(ctx, call{check: "session_start", want: "200", url: url, token: p.c.Token, body: msg("hello"),
		headers: map[string]string{p.c.UserHeader: owner}})
	out := []runner.Result{start}
	id := ""
	if start.Header != nil {
		id = start.Header.Get(sessionHeader)
	}
	if id == "" {
		return out // the start failed; the report shows it
	}
	attempt := func(check, want, token, user, sid string) {
		out = append(out, p.do(ctx, call{check: check, want: want, url: url, token: token, body: msg("next"),
			headers: map[string]string{p.c.UserHeader: user, sessionHeader: sid}}))
	}
	attempt("session_owner", "200", p.c.Token, owner, id)
	attempt("session_other_user", "404", p.c.Token, p.c.Prefix+"-intruder-"+strconv.Itoa(i), id)
	attempt("session_other_key", "404", p.c.Token2, owner, id)
	forged := "s_" + strings.Repeat("A", 21) + strconv.Itoa(i%10)
	attempt("session_forged_id", "404", p.c.Token, owner, forged)
	attempt("session_malformed_id", "404", p.c.Token, owner, id+"x")
	return out
}

// cacheRound asks one question twice per key: each key must miss first,
// then hit — never hit with the other key's answer.
func (p *prober) cacheRound(ctx context.Context, i int) []runner.Result {
	b, _ := json.Marshal(map[string]any{"variables": map[string]any{"q": p.c.Prefix + " question " + strconv.Itoa(i)}})
	url := p.c.url(CachedEndpoint)
	var out []runner.Result
	for _, step := range []struct{ check, want, token string }{
		{"cache_first", "200:miss", p.c.Token},
		{"cache_repeat", "200:hit", p.c.Token},
		{"cache_other_key", "200:miss", p.c.Token2},
		{"cache_other_key_repeat", "200:hit", p.c.Token2},
	} {
		out = append(out, p.do(ctx, call{check: step.check, want: step.want, url: url, token: step.token, body: string(b)}))
	}
	return out
}
