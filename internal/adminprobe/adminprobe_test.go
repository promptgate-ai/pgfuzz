// PromptGate — AI Gateway Platform
// Copyright © Akyros Labs LLC.
package adminprobe

import (
	"testing"

	"github.com/promptgate-ai/pgfuzz/internal/runner"
	"github.com/promptgate-ai/pgfuzz/internal/verdict"
)

func TestValidateAndClassify(t *testing.T) {
	ok := Config{Target: "http://127.0.0.1:7878/control/v1", Token: "pg_x"}
	if err := ok.Validate(All); err != nil {
		t.Error(err)
	}
	for _, c := range []struct {
		c      Config
		expect string
	}{{ok, "nope"}, {Config{Target: "control/v1", Token: "pg_x"}, All}, {Config{Target: ok.Target}, All}} {
		if c.c.Validate(c.expect) == nil {
			t.Errorf("%+v %s: accepted", c.c, c.expect)
		}
	}
	if Classify(runner.Result{Body: []byte("ok")}) != verdict.Caught || Classify(runner.Result{Body: []byte("status 200")}) != verdict.Missed {
		t.Error("classify")
	}
}
