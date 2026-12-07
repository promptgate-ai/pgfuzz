# Contributing to pgfuzz

New attack corpora, carriers, probes and fixes are welcome as issues -
they make every gateway's numbers more honest.

**We don't accept pull requests from outside contributors yet.** The
Contributor License Agreement that lets corpora flow into PromptGate's
own quality gate is still being reviewed. Until then, open an issue with
the samples or the idea; pull requests opened in the meantime are closed
with a pointer here.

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

pgfuzz is Apache 2.0. Code contributions will need a signed Contributor
License Agreement, so the corpora can also be used in PromptGate's own
quality gate. Everyone taking part follows the
[code of conduct](CODE_OF_CONDUCT.md); vulnerabilities go to
security@promptgate.dev ([SECURITY.md](SECURITY.md)).
