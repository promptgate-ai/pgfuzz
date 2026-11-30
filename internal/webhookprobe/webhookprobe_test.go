// PromptGate — AI Gateway Platform
// Copyright © Akyros Labs LLC.
package webhookprobe

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"net/http"
	"strconv"
	"strings"
	"testing"
	"time"
)

func sign(key, id, ts string, body []byte) string {
	m := hmac.New(sha256.New, []byte(key))
	m.Write([]byte(id + "." + ts + "."))
	m.Write(body)
	return "v1," + base64.StdEncoding.EncodeToString(m.Sum(nil))
}

func TestSigned(t *testing.T) {
	body, now := []byte(`{"type":"webhook.test"}`), time.Now()
	ts := strconv.FormatInt(now.Unix(), 10)
	h := func(ts, sig string) hit {
		return hit{Header: http.Header{"Webhook-Id": {"msg_1"}, "Webhook-Timestamp": {ts}, "Webhook-Signature": {sig}}, Body: body, At: now}
	}
	if p := signed(h(ts, "v1,bm9wZQ== "+sign(signingKey, "msg_1", ts, body))); p != "" {
		t.Errorf("a valid signature among others: %s", p)
	}
	old := strconv.FormatInt(now.Add(-10*time.Minute).Unix(), 10)
	for name, x := range map[string]hit{
		"other key":  h(ts, sign("another-key-of-24-bytes-x", "msg_1", ts, body)),
		"stale":      h(old, sign(signingKey, "msg_1", old, body)),
		"no headers": {Body: body, At: now},
		"wrong body": {Header: h(ts, sign(signingKey, "msg_1", ts, []byte("{}"))).Header, Body: body, At: now},
	} {
		if signed(x) == "" {
			t.Errorf("%s verified", name)
		}
	}
	if d := Definitions("127.0.0.1:1"); !strings.Contains(d, "pgfuzz-retry:") || !strings.Contains(d, "169.254.169.254") {
		t.Errorf("definitions: %s", d)
	}
	if (Config{Target: "http://x/control/v1", Token: "pg_x"}).Validate(All) == nil {
		t.Error("no receiver accepted")
	}
}
