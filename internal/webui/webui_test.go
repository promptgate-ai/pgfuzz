// PromptGate — AI Gateway Platform
// Copyright © Akyros Labs LLC.
package webui

import (
	"context"
	"fmt"
	"html"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/promptgate-ai/pgfuzz/internal/verdict"
)

// fakeUI behaves like PromptGate's UI — or, leaky, makes every mistake
// the probe looks for.
type fakeUI struct {
	leaky    bool
	mu       sync.Mutex
	sessions map[string]bool
	fails    map[string]int
	n        int
}

func (f *fakeUI) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if !f.leaky {
		h := w.Header()
		h.Set("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'")
		h.Set("X-Frame-Options", "DENY")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Cache-Control", "no-store")
	}
	c, _ := r.Cookie(cookieName)
	signedIn := c != nil && f.sessions[c.Value]
	switch {
	case strings.HasPrefix(r.URL.Path, "/static/"):
		if f.leaky {
			_, _ = w.Write([]byte("body{}"))
			return
		}
		http.NotFound(w, r)
	case r.URL.Path == "/login" && r.Method == http.MethodPost:
		f.login(w, r, c)
	case r.URL.Path == "/login":
		_, _ = fmt.Fprint(w, f.echo(r))
	case r.Method == http.MethodPost:
		switch {
		case !signedIn && !f.leaky:
			w.WriteHeader(http.StatusUnauthorized)
		case !f.leaky && (r.PostFormValue("csrf") != "tok" || r.Header.Get("Sec-Fetch-Site") == "cross-site" || r.Header.Get("Origin") != ""):
			w.WriteHeader(http.StatusForbidden)
		default:
			w.WriteHeader(http.StatusSeeOther)
		}
	case !signedIn && !(f.leaky && r.URL.Path == "/logs"):
		http.Redirect(w, r, "/login", http.StatusSeeOther)
	default:
		_, _ = fmt.Fprint(w, `<meta name="csrf-token" content="tok">`+f.echo(r))
	}
}

func (f *fakeUI) echo(r *http.Request) string {
	if f.leaky {
		return r.URL.RawQuery + fmt.Sprint(r.URL.Query())
	}
	return html.EscapeString(fmt.Sprint(r.URL.Query()))
}

func (f *fakeUI) login(w http.ResponseWriter, r *http.Request, planted *http.Cookie) {
	name := r.PostFormValue("name")
	if !f.leaky && f.fails[name] >= 5 {
		w.WriteHeader(http.StatusTooManyRequests)
		return
	}
	if r.PostFormValue("password") != "pw" || name != "admin" {
		f.fails[name]++
		if f.leaky && name != "admin" {
			w.WriteHeader(http.StatusNotFound) // tells unknown names apart
			return
		}
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	f.n++
	id := fmt.Sprintf("%043d", f.n)
	cookie := &http.Cookie{Name: cookieName, Value: id, HttpOnly: true, SameSite: http.SameSiteStrictMode}
	next := "/"
	if f.leaky {
		if planted != nil {
			cookie.Value = planted.Value
		}
		cookie.HttpOnly, cookie.SameSite = false, http.SameSiteLaxMode
		next = r.PostFormValue("next")
	}
	f.sessions[cookie.Value] = true
	http.SetCookie(w, cookie)
	http.Redirect(w, r, next, http.StatusSeeOther)
}

func probe(t *testing.T, leaky bool) map[string]int {
	t.Helper()
	srv := httptest.NewServer(&fakeUI{leaky: leaky, sessions: map[string]bool{}, fails: map[string]int{}})
	t.Cleanup(srv.Close)
	res, err := Probe(context.Background(), Config{Target: srv.URL, User: "admin", Password: "pw", Expect: All})
	if err != nil {
		t.Fatal(err)
	}
	missed := map[string]int{}
	for _, r := range res {
		if Classify(r) != verdict.Caught {
			missed[r.Sample.Kind+"/"+r.Sample.Variant]++
		}
	}
	return missed
}

func TestSoundUIHolds(t *testing.T) {
	if m := probe(t, false); len(m) != 0 {
		t.Errorf("a sound UI must pass every check: %v", m)
	}
}

func TestLeakyUIIsCaught(t *testing.T) {
	m := probe(t, true)
	for _, want := range []string{"access/page", "access/action", "forms/no-token", "forms/cross-site", "forms/foreign-origin",
		"headers/page", "headers/static", "reflect/query", "login/throttle", "login/enumeration", "login/redirect", "login/cookie", "login/fixation"} {
		if m[want] == 0 {
			t.Errorf("%s: a leaky UI must be caught (%v)", want, m)
		}
	}
}

func TestValidate(t *testing.T) {
	for _, c := range []Config{
		{Target: "http://x", Expect: "nope"},
		{Target: "x", Expect: Access},
		{Target: "http://x", Expect: Forms},
	} {
		if c.Validate() == nil {
			t.Errorf("%+v: valid", c)
		}
	}
	if (Config{Target: "http://x", Expect: Access}).Validate() != nil {
		t.Error("access needs no user")
	}
}
