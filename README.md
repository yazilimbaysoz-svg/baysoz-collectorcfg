# baysoz-collectorcfg

Offline OpenTelemetry Collector pipeline-graph, security, and reliability conformance oracle with deterministic SARIF CI gates.

**Baysöz Labs** — <baysozlabs@proton.me> — https://github.com/yazilimbaysoz-svg/baysoz-collectorcfg

[![CI](https://github.com/yazilimbaysoz-svg/baysoz-collectorcfg/actions/workflows/ci.yml/badge.svg)](https://github.com/yazilimbaysoz-svg/baysoz-collectorcfg/actions/workflows/ci.yml)
[![Python 3.13+](https://img.shields.io/badge/python-3.13%2B-3776AB.svg)](https://www.python.org/)
[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)
[![SARIF 2.1.0](https://img.shields.io/badge/SARIF-2.1.0-orange.svg)](https://docs.oasis-open.org/sarif/sarif/v2.1.0/sarif-v2.1.0.html)
[![Baysöz Labs](https://img.shields.io/badge/made%20by-Bays%C3%B6z%20Labs-111111.svg)](mailto:baysozlabs@proton.me)

## Why this exists

OpenTelemetry Collector configs are YAML graphs: receivers feed processors feed exporters, connectors bridge signals, and extensions run sidecars. In production, small config mistakes create silent telemetry loss, exposed endpoints, or unsafe rollouts. Existing workflows often rely on running `otelcol validate` with the exact binary/build, which is useful but not a portable offline policy gate and does not produce SARIF-native security/reliability findings for CI review.

`baysoz-collectorcfg` is a zero-service, offline, deterministic oracle that statically analyzes Collector config structure and emits actionable text/JSON/SARIF 2.1.0 findings. It is designed for CI gates, pre-merge reviews, and config audits.

Built and maintained by **Baysöz Labs** (<baysozlabs@proton.me>).

## Features

- Pipeline graph integrity: dangling receiver/processor/exporter/extension refs, missing pipelines, unknown signal names, broken connector wiring.
- Reliability checks: memory_limiter ordering, batch placement, missing health_check, debug/logging exporter footguns.
- Security checks: insecure `0.0.0.0` binds without TLS/auth, TLS verification disabled, exposed telemetry metrics address, hardcoded secret/token patterns.
- Deterministic output: stable ordering for text/JSON/SARIF.
- CI-native: SARIF 2.1.0 output for code scanning / review workflows.
- Offline: no collector binary, no network, no daemon.

## Install

```bash
uv venv
uv pip install -e .
```

## Usage

```bash
baysoz-collectorcfg scan collector.yaml
baysoz-collectorcfg scan collector.yaml --format json
baysoz-collectorcfg scan collector.yaml --format sarif -o report.sarif
baysoz-collectorcfg scan a.yaml b.yaml --fail-on warning
```

### CLI

```text
$ baysoz-collectorcfg --help
usage: baysoz-collectorcfg [-h] [--version] {scan} ...

Offline OpenTelemetry Collector pipeline-graph, security and reliability
conformance oracle with deterministic SARIF CI gates. Built by Baysöz Labs
<baysozlabs@proton.me>.

positional arguments:
  {scan}
    scan         Scan one or more OpenTelemetry Collector config files.

options:
  -h, --help     show this help message and exit
  --version      show program's version number and exit

Baysöz Labs <baysozlabs@proton.me> | https://github.com/yazilimbaysoz-svg/baysoz-collectorcfg
```

```text
$ baysoz-collectorcfg --version
baysoz-collectorcfg 0.1.0 (Baysöz Labs <baysozlabs@proton.me>)
```

## Real CLI output

Command:

```bash
baysoz-collectorcfg scan examples/bad-collector.yaml --format text
```

Output:

```text
baysoz-collectorcfg — OpenTelemetry Collector config conformance oracle
By Baysöz Labs <baysozlabs@proton.me>
Version: 0.1.0
Source: examples/bad-collector.yaml
Summary: 4 error(s), 5 warning(s), 0 note(s)
Findings:
- [ERROR] CC003 examples/bad-collector.yaml:service.pipelines.traces: Pipeline 'traces' references undeclared receiver 'jaeger'.
- [ERROR] CC005 examples/bad-collector.yaml:service.pipelines.traces: Pipeline 'traces' references undeclared exporter 'otlphttp'.
- [ERROR] CC006 examples/bad-collector.yaml:service.extensions: service.extensions references undeclared extension 'zpages'.
- [ERROR] CC016 examples/bad-collector.yaml:receivers.otlp.protocols.grpc.endpoint: Receiver 'otlp' binds to '0.0.0.0:4317' without tls/auth settings.
- [WARNING] CC009 examples/bad-collector.yaml:receivers.prometheus: Receiver 'prometheus' is declared but never used in any pipeline.
- [WARNING] CC011 examples/bad-collector.yaml:exporters.otlp: Exporter 'otlp' is declared but never used in any pipeline.
- [WARNING] CC014 examples/bad-collector.yaml:service.pipelines.traces: Pipeline 'traces' should place memory_limiter first (found at index 1).
- [WARNING] CC020 examples/bad-collector.yaml:service.pipelines.traces: Pipeline 'traces' uses debug exporter 'debug'; avoid in production.
- [WARNING] CC024 examples/bad-collector.yaml:exporters.otlp.headers.Authorization: Possible hardcoded secret at '$.exporters.otlp.headers.Authorization'.
Result: FAIL
```

## Architecture

```mermaid
flowchart LR
    A[YAML config file(s)] --> B[Parser / Normalizer]
    B --> C[CollectorConfig model]
    C --> D[Rule Engine]
    D --> E[Findings]
    E --> F[Text Renderer]
    E --> G[JSON Renderer]
    E --> H[SARIF 2.1.0 Renderer]
    F --> I[CLI / CI gate]
    G --> I
    H --> I
```

See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) for details.

## Rule catalog (selected)

| Rule | Severity | Meaning |
|---|---|---|
| CC003/CC004/CC005/CC006 | error | Dangling component references |
| CC007/CC008 | error | Pipeline missing receivers/exporters |
| CC014 | warning | `memory_limiter` should be first processor |
| CC016 | error | Insecure all-interface bind without TLS/auth |
| CC017 | warning | TLS verification disabled |
| CC019 | error | Connector not wired as exporter+receiver |
| CC020/CC021 | warning/note | debug/logging exporter footguns |
| CC024 | warning | Hardcoded secret/token pattern |

## Development

```bash
uv venv
uv pip install -e .
uv pip install pytest
uv run pytest -q
ruff check --select E,F,W,S,B .
```

## Security

See [SECURITY.md](SECURITY.md). This tool performs static offline analysis only; it does not execute configs or contact networks.

## License

MIT © 2026 Baysöz Labs <baysozlabs@proton.me>. See [LICENSE](LICENSE).

## Attribution

This project is built by **Baysöz Labs** (<baysozlabs@proton.me>).
