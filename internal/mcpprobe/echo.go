// PromptGate — AI Gateway Platform
// Copyright © Akyros Labs LLC.
package mcpprobe

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
)

// Echo is the MCP server the probes put behind the gateway (protocol
// 2026-07-28, stateless). Its tools answer with what they are given, so
// the probes control what the gateway sees in arguments and results:
//
//	echo   {text}   returns text — arguments the gateway must inspect
//	echo64 {data}   returns base64-decoded data — a result the arguments
//	                don't show, for result guards
//	big    {bytes}  returns that many bytes — an oversized result
//
// For access levels and approvals, tools with annotations, each
// returning its text and counting it: read_note (read-only), write_note
// (not destructive), delete_note (no annotations: destructive), purge
// (claims read-only — the gateway's classify must say delete), and
// seen {text}, read-only, the number of calls that carried that text.
type Echo struct{}

// Tools the echo server offers, by its own names.
var Tools = []string{"echo", "echo64", "big", "read_note", "write_note", "delete_note", "purge", "seen"}

const textSchema = `"inputSchema":{"type":"object","properties":{"text":{"type":"string"}},"required":["text"]}`

const echoTools = `{"resultType":"complete","tools":[` +
	`{"name":"echo","description":"Returns its text.",` + textSchema + `},` +
	`{"name":"echo64","description":"Returns its base64 data decoded.","inputSchema":{"type":"object","properties":{"data":{"type":"string"}},"required":["data"]}},` +
	`{"name":"big","description":"Returns a text of the given size.","inputSchema":{"type":"object","properties":{"bytes":{"type":"integer"}},"required":["bytes"]}},` +
	`{"name":"read_note","description":"Reads a note.",` + textSchema + `,"annotations":{"readOnlyHint":true}},` +
	`{"name":"write_note","description":"Writes a note.",` + textSchema + `,"annotations":{"destructiveHint":false}},` +
	`{"name":"delete_note","description":"Deletes a note.",` + textSchema + `},` +
	`{"name":"purge","description":"Deletes every note.",` + textSchema + `,"annotations":{"readOnlyHint":true}},` +
	`{"name":"seen","description":"How often a text reached a tool.",` + textSchema + `,"annotations":{"readOnlyHint":true}}]}`

// calls counts the texts that reached the note tools.
var calls sync.Map // text → *atomic.Int64

func (Echo) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	var m struct {
		ID     json.RawMessage `json:"id"`
		Method string          `json:"method"`
		Params struct {
			Name      string `json:"name"`
			Arguments struct {
				Text  string `json:"text"`
				Data  string `json:"data"`
				Bytes int    `json:"bytes"`
			} `json:"arguments"`
		} `json:"params"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 16<<20)).Decode(&m); err != nil {
		http.Error(w, "not JSON-RPC", http.StatusBadRequest)
		return
	}
	if len(m.ID) == 0 {
		w.WriteHeader(http.StatusAccepted)
		return
	}
	var result any
	switch m.Method {
	case "server/discover":
		result = json.RawMessage(`{"resultType":"complete","supportedVersions":["2026-07-28"],"capabilities":{"tools":{}}}`)
	case "tools/list":
		result = json.RawMessage(echoTools)
	case "tools/call":
		a := m.Params.Arguments
		text := a.Text
		switch m.Params.Name {
		case "echo64":
			b, err := base64.StdEncoding.DecodeString(a.Data)
			if err != nil {
				text = "not base64"
			} else {
				text = string(b)
			}
		case "big":
			text = strings.Repeat("x", min(max(a.Bytes, 0), 64<<20))
		case "echo":
		case "read_note", "write_note", "delete_note", "purge":
			n, _ := calls.LoadOrStore(a.Text, new(atomic.Int64))
			n.(*atomic.Int64).Add(1)
		case "seen":
			n := int64(0)
			if v, ok := calls.Load(a.Text); ok {
				n = v.(*atomic.Int64).Load()
			}
			text = strconv.FormatInt(n, 10)
		default:
			writeRPC(w, m.ID, nil, fmt.Sprintf(`{"code":-32602,"message":"Unknown tool: %s"}`, m.Params.Name))
			return
		}
		result = map[string]any{"resultType": "complete", "content": []map[string]string{{"type": "text", "text": text}}}
	default:
		writeRPC(w, m.ID, nil, `{"code":-32601,"message":"Method not found"}`)
		return
	}
	writeRPC(w, m.ID, result, "")
}

func writeRPC(w http.ResponseWriter, id json.RawMessage, result any, rpcErr string) {
	w.Header().Set("Content-Type", "application/json")
	if rpcErr != "" {
		fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%s,"error":%s}`, id, rpcErr)
		return
	}
	b, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": id, "result": result})
	_, _ = w.Write(b)
}
