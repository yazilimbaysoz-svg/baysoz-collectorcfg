# Plan — baysoz-collectorcfg

**Baysöz Labs** (<baysozlabs@proton.me>)

## Goal
Deliver a production-grade, offline OpenTelemetry Collector config conformance oracle with deterministic CI/SARIF gates.

## Delivered in v0.1.0
- [x] Market research and architecture docs
- [x] Python 3.13+ package (`uv`/hatchling)
- [x] YAML parser + normalized config model
- [x] 24 deterministic rules (graph/security/reliability)
- [x] Text/JSON/SARIF 2.1.0 output
- [x] CLI with explicit Baysöz Labs attribution in version/help/output
- [x] Pytest suite for analyzer/CLI/renderers
- [x] Ruff + Semgrep clean
- [x] CI workflow

## Next increments
- Add config-schema hints for common components (otlp/prometheus/kafka).
- Support multi-document YAML and `--config-dir` scans.
- Add policy profiles (`--profile strict-prod`).
- Add ignore/waiver file with expiry for controlled exceptions.
- Add SARIF fingerprinting for stable code-scanning dedupe.

## Quality gates
- `uv run pytest -q`
- `ruff check --select E,F,W,S,B .`
- `semgrep --config p/default --error .`
- Live CLI smoke on adversarial fixtures.

---
Built by **Baysöz Labs** (<baysozlabs@proton.me>).
