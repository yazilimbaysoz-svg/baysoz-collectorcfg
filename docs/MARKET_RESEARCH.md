# Market Research — baysoz-collectorcfg

**Baysöz Labs** (<baysozlabs@proton.me>)  
Date: 2026-12-17

## Problem

OpenTelemetry Collector configuration is the control plane for telemetry flow. A collector config declares components (receivers/processors/exporters/extensions/connectors) and wires them into pipelines. Misconfiguration has high operational blast radius:

- **Silent telemetry loss**: dangling exporter/receiver references, missing pipelines, or broken connector wiring can cause partial or total signal drops.
- **Reliability regressions**: missing `memory_limiter` ordering or bad processor placement can worsen overload behavior; missing `health_check` hurts rollout safety.
- **Security exposure**: receivers/extensions bound to `0.0.0.0` without TLS/auth expose ingestion/debug surfaces; TLS verification disabled weakens transport trust; secrets in YAML leak through repos and CI logs.
- **Review friction**: config changes are YAML diffs that are hard to review without a mental model of the full graph.

The ecosystem has runtime validation (`otelcol validate` / component validation) and vendor-specific config tools, but there is a gap for an **offline, deterministic, CI-native policy oracle** that:
1. runs without the exact collector distro/build,
2. checks graph integrity and security footguns statically,
3. emits SARIF 2.1.0 for code scanning and PR annotation,
4. is lightweight and easy to pin in CI.

## Existing landscape (observed)

### Runtime/official
- **opentelemetry-collector** (`open-telemetry/opentelemetry-collector`, Go, ~7.9k stars): the reference collector. It validates config at runtime/startup and provides component-level validation, but validation is coupled to the built collector distribution and component set. It is not a standalone SARIF policy gate.
- **otelcol-contrib / distros**: distro-specific validation requires the matching binary and modules.

### Adjacent Baysöz Labs portfolio
The local portfolio already contains many offline conformance oracles (SARIF-gated) for observability/security formats: `baysoz-openmetricscanon`, `baysoz-promrules`/`baysoz-rulegraph`-style rule graph checks, `baysoz-otelenv`, `baysoz-declconfig`, `baysoz-tailcanon`, `baysoz-metriccanon`, etc. There is no existing `collector config` graph/security oracle in the provided inventory.

### Community tools
Searches for "otel collector config lint/validator/security audit" surfaced no dominant, widely adopted standalone offline linter with SARIF policy gates comparable to the collector's own runtime validation. Most available snippets are small scripts or distro-bound checks. (GitHub search API was rate-limited during this run; local ecosystem evidence was gathered from OpenTelemetry repo signals and portfolio gaps.)

## Evidence of pain

- OpenTelemetry Collector issue tracker shows active operational/config reliability concerns (examples observed 2026-12-17): queue shutdown data-loss edge case (#16705), memory limiter lifecycle/shutdown behavior (#16702/#16701), schema validation gaps (#16703). These indicate config/runtime behavior around pipelines, memory_limiter, and validation remains an active engineering surface.
- Collector configs commonly combine untrusted network exposure (OTLP receivers), secrets (exporter headers/tokens), and complex routing (connectors, multiple pipelines). Miswiring is easy because component IDs are string references.
- Security teams need repeatable policy checks (no 0.0.0.0 without auth/TLS, no secret literals, no debug exporter in prod) that can run in PRs without executing collectors.

## Chosen product

**`baysoz-collectorcfg`** — Offline OpenTelemetry Collector config conformance oracle.

### Why this is genuinely needed
- Fills a concrete gap: static, distro-agnostic graph+security policy gate for OTel Collector YAML.
- Complements (not replaces) `otelcol validate`: catches policy/risk issues and produces SARIF for CI before runtime.
- Fits the `systems-observability` lane and Baysöz Labs' proven SARIF-oracle pattern.
- Low runtime cost, no heavy services, no local LLMs, deterministic results.

### Scope (v0.1.0)
- Parse YAML collector config.
- Build normalized component/pipeline model.
- Apply 24 deterministic rules covering graph integrity, reliability, and security.
- Emit text/JSON/SARIF 2.1.0.
- CI-grade exit codes (`--fail-on error|warning|never`).

### Non-goals
- Not a full OTel component schema validator for every contrib component.
- Not a runtime collector.
- No network calls, no telemetry submission.

## Target users

- Platform/SRE teams reviewing collector config PRs.
- Security engineers enforcing telemetry pipeline guardrails.
- Vendors/operators managing many collector configs across environments.

## Differentiation

| Capability | otelcol validate | baysoz-collectorcfg |
|---|---:|---:|
| Offline static run without distro binary | no | yes |
| SARIF 2.1.0 output | no | yes |
| Secret-literal detection | no | yes |
| Bind-exposure policy checks | limited | yes |
| Connector wiring graph check | runtime/component-specific | static graph rule |
| Deterministic CI gate mode | partial | yes |

## Risk & ethics

The tool is defensive. It reports misconfigurations and risky patterns; it does not generate exploit payloads. Secret detection is pattern-based and may produce false positives; findings are explainable and can be gated by severity.

---
Built by **Baysöz Labs** (<baysozlabs@proton.me>).
