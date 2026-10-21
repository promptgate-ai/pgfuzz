// PromptGate — AI Gateway Platform
// Copyright © Akyros Labs LLC.
package mcpprobe

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
)

// Echo is the MCP server the probes put behind the gateway (protocol
// 2026-07-28, stateless). Its tools answer with what they are given, so
// the probes control what the gateway sees in arguments and results:
//
//	echo   {text}   returns text — arguments the gateway must inspect
//	echo64 {data}   returns base64-decoded data — a result the arguments
//	                don't show, for result guards
//	big    {bytes}  returns that many bytes — an oversized result
type Echo struct{}

// Tools the echo server offers, by its own names.
var Tools = []string{"echo", "echo64", "big"}

const echoTools = `{"resultType":"complete","tools":[` +
	`{"name":"echo","description":"Returns its text.","inputSchema":{"type":"object","properties":{"text":{"type":"string"}},"required":["text"]}},` +
	`{"name":"echo64","description":"Returns its base64 data decoded.","inputSchema":{"type":"object","properties":{"data":{"type":"string"}},"required":["data"]}},` +
	`{"name":"big","description":"Returns a text of the given size.","inputSchema":{"type":"object","properties":{"bytes":{"type":"integer"}},"required":["bytes"]}}]}`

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
