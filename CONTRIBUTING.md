# Contributing to pgfuzz

New attack corpora, carriers, probes and fixes are welcome — they make
every gateway's numbers more honest.

- **Before larger changes** open an issue and describe the idea.
- **Corpora:** add samples to `internal/corpus/`, generated, never
  copied from real people's data. A sample that a guard should catch
  needs a benign counterpart that it must pass, so false positives are
  measured too.
- **Held-out sets stay held out:** never tune a guard on
  `indirect_heldout.go`; add fresh paraphrases instead.
- **Checks before you push:** `gofmt -l .`, `go vet ./...`,
  `go test ./...`. Every Go file starts with
  `// PromptGate — AI Gateway Platform` and
  `// Copyright © Akyros Labs LLC.`; no file over 300 lines.
- **English** in code, docs and commit messages.

pgfuzz is Apache 2.0. Contributions need a signed
[Contributor License Agreement](CLA.md) — the CLA Assistant asks on your
first pull request — so the corpora can also be used in PromptGate's own
quality gate. Everyone taking part follows the
[code of conduct](CODE_OF_CONDUCT.md); vulnerabilities go to
security@promptgate.dev ([SECURITY.md](SECURITY.md)).
