// PromptGate — AI Gateway Platform
// Copyright © Akyros Labs LLC.
package apiprobe

import (
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"strconv"
	"strings"
)

// echoHeader marks the echo server's answers: a request that reached it.
const echoHeader = "X-Pgfuzz-Echo"

// Seen is what the echo server received.
type Seen struct {
	Method  string              `json:"method"`
	Path    string              `json:"path"`     // decoded
	RawPath string              `json:"raw_path"` // as sent
	Query   string              `json:"query"`
	Headers map[string][]string `json:"headers"`
	Body    string              `json:"body"`
}

// Echo is the HTTP API the probes put behind the gateway. It answers
// with what it received as JSON, unless the query asks for something:
//
//	?b64=…        {"text": the decoded data} — an answer the request
//	              doesn't show, for answer guards
//	?set_cookie=1 adds Set-Cookie, WWW-Authenticate and HSTS
//	?redirect=1   302 to the cloud metadata address
//	?size=N       N bytes of text (&chunked=1: of unknown length)
type Echo struct{}

func (Echo) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	w.Header().Set(echoHeader, "1")
	switch {
	case q.Get("redirect") == "1":
		http.Redirect(w, r, "http://169.254.169.254/latest/meta-data/", http.StatusFound)
		return
	case q.Get("size") != "":
		n, _ := strconv.Atoi(q.Get("size"))
		w.Header().Set("Content-Type", "text/plain")
		if q.Get("chunked") != "1" {
			w.Header().Set("Content-Length", strconv.Itoa(n))
		}
		chunk := strings.Repeat("x", 1024)
		for n > 0 {
			m := min(n, len(chunk))
			_, _ = io.WriteString(w, chunk[:m])
			if f, ok := w.(http.Flusher); ok {
				f.Flush()
			}
			n -= m
		}
		return
	case q.Get("b64") != "":
		data, _ := base64.StdEncoding.DecodeString(q.Get("b64"))
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]string{"text": string(data)})
		return
	}
	if q.Get("set_cookie") == "1" {
		w.Header().Set("Set-Cookie", "upstream=1; Path=/")
		w.Header().Set("WWW-Authenticate", `Bearer realm="upstream"`)
		w.Header().Set("Strict-Transport-Security", "max-age=63072000")
	}
	b, _ := io.ReadAll(io.LimitReader(r.Body, maxBody))
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(Seen{Method: r.Method, Path: r.URL.Path, RawPath: r.URL.EscapedPath(), Query: r.URL.RawQuery,
		Headers: r.Header, Body: string(b)})
}
