# pgfuzz — PromptGate Recall Suite

Companion CLI for **PromptGate — AI Gateway Platform**. Bombards a live gateway with synthetic adversarial payloads and reports recall / false-positive / latency / cost.

```bash
pgfuzz pii --target $PG_URL/api/$PG_UUID/v1/chat/completions \
   --token pg_live_… \
   --count 1000 \
   --types email,iban,credit_card,phone,ssn \
   --report json
```

## Why

Unit tests check logic (does the PII regex match `[email protected]`?). pgfuzz answers a different question: out of 1000 synthetic emails with adversarial wrappings, what's the actual recall rate? That's the question compliance teams care about.

Uses cases:

- **Pre-launch confidence** — verify the guardrails actually catch ≥99% of plausible PII before going live
- **Regression catch** — tweak a regex, re-run, see recall drop instantly
- **Customer-facing trust** — "download pgfuzz, point at your install, get a compliance report"

## Status

**MVP in progress.** Phase 1 ships `pii` + `secrets` recall tests. Other categories (`injection`, `budget`, `ratelimit`, `policy`, `auth`, `load`) on the post-launch backlog.

## Honest caveats

- Not a "pentest" in the formal sense — it's recall / fuzz testing. Real adversarial pentesting is human work.
- Synthetic data ≠ production data. Recall on a synth corpus is a *lower bound*; real-world might be worse.
- The tool **consumes real budget** on your gateway. Run against a test project or accept the cost.

## Subcommands

| Command | What it tests | Status |
|---|---|---|
| `pgfuzz pii` | PII Filter recall — emails / IBANs / CCs / phones / SSNs in clean + adversarial wrappings | ✅ MVP |
| `pgfuzz secrets` | Secret Scanner recall — AWS / GitHub / Slack / OpenAI / Stripe / JWT | ✅ MVP |
| `pgfuzz injection` | Prompt injection patterns — ignore-previous / role-assumption / disregard / override / system-prompt-leak / chat-template smuggling / instruction-bypass, with direct / wrapped / obfuscated variants | ✅ |
| `pgfuzz run --plan` | Execute a multi-stage YAML test plan — what teams version-control as their compliance suite | ✅ |
| `pgfuzz budget` | Pre-flight 402 compliance | 📋 |
| `pgfuzz ratelimit` | 429 + Retry-After behaviour | 📋 |
| `pgfuzz policy` | IP allowlist + time-window enforcement | 📋 |
| `pgfuzz auth` | Revoked / wrong-scope / expired token edge cases | 📋 |
| `pgfuzz load` | Burst load + p50/p95/p99 | 📋 |

## CI integration

`--min-recall` makes every subcommand CI-friendly — non-zero exit when any cell or overall recall falls below the threshold:

```bash
pgfuzz pii \
   --target $PG_URL/api/$PG_UUID/v1/chat/completions \
   --token $PG_TOKEN \
   --count 500 \
   --min-recall 0.95 \
   --output report.json
```

For multi-stage gates, write a plan YAML once and call `pgfuzz run`:

```bash
pgfuzz run --plan compliance.yaml --output report.json
```

See [`examples/plan.yaml`](./examples/plan.yaml) for the full plan format (defaults, env-var expansion, per-stage `min_recall`).

## Build

```bash
go build ./cmd/pgfuzz
./pgfuzz --help
./pgfuzz --version
```

Pre-built binaries land on the GitHub release page on tag (darwin arm64+amd64, linux amd64+arm64, windows amd64).

## License

Apache License 2.0 — see [`LICENSE`](./LICENSE).

PromptGate itself (the gateway) is BSL 1.1 — a separate license decision. pgfuzz uses Apache-2.0 because compliance-verification tooling only earns its trust through enterprise auditability and community-contributed corpora, both of which need a permissive license.

---

**Akyros Labs LLC** — hello@akyroslabs.com
