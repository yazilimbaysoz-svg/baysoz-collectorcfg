# Architecture — baysoz-collectorcfg

**Baysöz Labs** (<baysozlabs@proton.me>)

## Overview

`baysoz-collectorcfg` is a small, deterministic static analyzer for OpenTelemetry Collector YAML configuration.

```text
YAML file(s)
   -> parser.load_config_file/text
   -> normalized CollectorConfig model
   -> analyzer.analyze_config (rule checks)
   -> Finding list (stable sorted)
   -> renderer (text/json/sarif)
   -> CLI exit code
```

## Modules

### `model.py`
Defines typed dataclasses:
- `CollectorConfig`: normalized config (receivers/processors/exporters/extensions/connectors, pipelines, telemetry, raw).
- `Pipeline`: signal + component refs + location.
- `Finding`: rule id, severity, message, location, evidence.
- `Severity`: error/warning/note.

### `rules.py`
Declarative rule catalog (`CC001`-`CC024`). Rules carry stable IDs, severity, title, description. The catalog is used by analyzer and SARIF rule metadata.

### `parser.py`
- Loads YAML with `PyYAML` (`safe_load`).
- Rejects non-mapping top-level documents.
- Normalizes component maps and service pipelines.
- Preserves source locations as `source:path` strings for actionable findings.
- Handles missing/invalid sections defensively so analysis can still report shape errors.

### `analyzer.py`
Pure checks over `CollectorConfig`:
- shape/presence checks;
- graph checks (dangling refs, connector bidirectional use, unused components);
- pipeline semantics (unknown signal, missing receivers/exporters, processor order);
- security checks (exposed binds, TLS verification disabled, telemetry metrics exposure, secret-like literals);
- reliability checks (debug/logging exporter, missing health_check).

Secrets are detected by key/value heuristics. Environment references (`${env:...}` / `$VAR`) and obvious placeholders are ignored to reduce false positives. Values are masked in evidence.

### `render.py`
- `render_text`: human-readable report with Baysöz Labs attribution.
- `render_json`: machine-readable report including tool metadata.
- `render_sarif`: SARIF 2.1.0 with rule descriptors, results, locations, and evidence properties.

All renderers sort findings deterministically.

### `cli.py`
Argparse CLI:
- `scan <paths...> --format text|json|sarif --output <file> --fail-on error|warning|never`
- exit codes: `0` pass, `1` policy failure, `2` usage/input error.
- version/help output includes Baysöz Labs attribution.

## Data flow / trust boundaries

Input is untrusted YAML. The parser uses `yaml.safe_load` only (no object constructors). Analysis is pure Python data inspection; no subprocesses, no network, no eval. Output is deterministic.

## Extensibility

Add a rule by:
1. define rule in `rules.py`;
2. implement check in `analyzer.py`;
3. add tests in `tests/test_analyzer.py`;
4. update docs/rule table.

## Determinism

- No timestamps, random IDs, or environment-dependent ordering.
- Findings sorted by location/rule/message (and severity for display).
- SARIF rule list emitted in first-seen sorted finding order.

---
Built by **Baysöz Labs** (<baysozlabs@proton.me>).
