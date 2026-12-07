// Package scripts tests the release scripts: publish-r2.sh against a
// fake aws CLI.
//
// PromptGate — AI Gateway Platform
// Copyright © Akyros Labs LLC.
package scripts

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// fakeAWS keeps objects as files under $FAKE_S3, their sha256 in a .meta
// file; $FAKE_FAIL names a key whose first $FAKE_FAIL_TIMES uploads fail.
const fakeAWS = `#!/bin/sh
shift 2
case "$1" in
s3api)
	[ -f "$FAKE_S3/$6" ] || exit 254
	if [ -f "$FAKE_S3/$6.meta" ]; then cat "$FAKE_S3/$6.meta"; else echo None; fi ;;
s3)
	key="${4#s3://*/}"
	if [ "$key" = "${FAKE_FAIL:-}" ]; then
		n=$(cat "$FAKE_S3/.fails" 2>/dev/null || echo 0)
		if [ "$n" -lt "$FAKE_FAIL_TIMES" ]; then echo $((n + 1)) > "$FAKE_S3/.fails"; exit 1; fi
	fi
	mkdir -p "$(dirname "$FAKE_S3/$key")"
	cp "$3" "$FAKE_S3/$key"
	shift 4
	while [ $# -gt 0 ]; do
		[ "$1" = --metadata ] && echo "${2#sha256=}" > "$FAKE_S3/$key.meta"
		shift
	done
	echo "$key" >> "$FAKE_S3/.log" ;;
esac
`

func publish(t *testing.T, bucket string, files []string, env ...string) (string, error) {
	t.Helper()
	bin := t.TempDir()
	if err := os.WriteFile(filepath.Join(bin, "aws"), []byte(fakeAWS), 0o755); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("sh", append([]string{"publish-r2.sh", "v1.0.0"}, files...)...)
	cmd.Env = append(os.Environ(), "PATH="+bin+string(os.PathListSeparator)+os.Getenv("PATH"),
		"FAKE_S3="+bucket, "R2_ACCOUNT_ID=a", "R2_BUCKET=b", "PUBLISH_PAUSE=0")
	cmd.Env = append(cmd.Env, env...)
	b, err := cmd.CombinedOutput()
	return string(b), err
}

func release(t *testing.T) []string {
	dir := t.TempDir()
	var files []string
	for _, n := range []string{"pgfuzz_v1.0.0_linux_amd64.tar.gz", "pgfuzz_v1.0.0_windows_amd64.zip", "pgfuzz.cdx.json", "checksums.txt"} {
		p := filepath.Join(dir, n)
		if err := os.WriteFile(p, []byte(n), 0o644); err != nil {
			t.Fatal(err)
		}
		files = append(files, p)
	}
	return files
}

func TestPublish(t *testing.T) {
	if _, err := exec.LookPath("sh"); err != nil {
		t.Skip("no sh")
	}
	bucket, files := t.TempDir(), release(t)
	out, err := publish(t, bucket, files)
	log, _ := os.ReadFile(filepath.Join(bucket, ".log"))
	keys := strings.Fields(string(log))
	if err != nil || len(keys) != 4 || keys[3] != "pgfuzz/v1.0.0/checksums.txt" {
		t.Fatalf("checksums.txt goes last: %v %v\n%s", keys, err, out)
	}
	if out, err = publish(t, bucket, files); err == nil || !strings.Contains(out, "already published") {
		t.Errorf("published must be refused: %v\n%s", err, out)
	}
	// Stopped before checksums.txt: the rest is skipped, checksums.txt uploaded.
	os.Remove(filepath.Join(bucket, "pgfuzz/v1.0.0/checksums.txt"))
	os.Remove(filepath.Join(bucket, "pgfuzz/v1.0.0/checksums.txt.meta"))
	if out, err = publish(t, bucket, files); err != nil || strings.Count(out, "already there") != 3 {
		t.Errorf("resume: %v\n%s", err, out)
	}
	// Different content is refused.
	os.Remove(filepath.Join(bucket, "pgfuzz/v1.0.0/checksums.txt"))
	os.Remove(filepath.Join(bucket, "pgfuzz/v1.0.0/checksums.txt.meta"))
	os.WriteFile(filepath.Join(bucket, "pgfuzz/v1.0.0/pgfuzz.cdx.json.meta"), []byte("00\n"), 0o644)
	if out, err = publish(t, bucket, files); err == nil || !strings.Contains(out, "never changes") {
		t.Errorf("other content must be refused: %v\n%s", err, out)
	}
}

func TestPublishRetries(t *testing.T) {
	if _, err := exec.LookPath("sh"); err != nil {
		t.Skip("no sh")
	}
	bucket := t.TempDir()
	out, err := publish(t, bucket, release(t), "FAKE_FAIL=pgfuzz/v1.0.0/pgfuzz_v1.0.0_windows_amd64.zip", "FAKE_FAIL_TIMES=2")
	if err != nil || !strings.Contains(out, "try 3 of 5") {
		t.Fatalf("retried: %v\n%s", err, out)
	}
	bucket = t.TempDir()
	out, err = publish(t, bucket, release(t), "FAKE_FAIL=pgfuzz/v1.0.0/pgfuzz_v1.0.0_windows_amd64.zip", "FAKE_FAIL_TIMES=9")
	if err == nil || !strings.Contains(out, "failed 5 times") {
		t.Errorf("gives up: %v\n%s", err, out)
	}
	if _, err := os.Stat(filepath.Join(bucket, "pgfuzz/v1.0.0/checksums.txt")); err == nil {
		t.Error("checksums.txt must not be uploaded when a file failed")
	}
}
