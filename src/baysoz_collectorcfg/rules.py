"""Rule definitions for baysoz-collectorcfg.

Built by Baysöz Labs <baysozlabs@proton.me>.
"""

from __future__ import annotations

from dataclasses import dataclass

from .model import Severity


@dataclass(frozen=True)
class Rule:
    rule_id: str
    severity: Severity
    title: str
    description: str


RULES: dict[str, Rule] = {
    rid: Rule(rid, sev, title, desc)
    for rid, sev, title, desc in [
        (
            "CC001",
            Severity.ERROR,
            "invalid-config-shape",
            "Top-level config must be a mapping with a service section.",
        ),
        (
            "CC002",
            Severity.ERROR,
            "missing-pipelines",
            "service.pipelines is missing or empty; collector would do no useful work.",
        ),
        (
            "CC003",
            Severity.ERROR,
            "dangling-receiver-ref",
            "Pipeline references a receiver that is not declared under receivers.",
        ),
        (
            "CC004",
            Severity.ERROR,
            "dangling-processor-ref",
            "Pipeline references a processor that is not declared under processors.",
        ),
        (
            "CC005",
            Severity.ERROR,
            "dangling-exporter-ref",
            "Pipeline references an exporter that is not declared under exporters or connectors.",
        ),
        (
            "CC006",
            Severity.ERROR,
            "dangling-extension-ref",
            "service.extensions references an extension not declared under extensions.",
        ),
        (
            "CC007",
            Severity.ERROR,
            "pipeline-missing-receivers",
            "Pipeline declares no receivers.",
        ),
        (
            "CC008",
            Severity.ERROR,
            "pipeline-missing-exporters",
            "Pipeline declares no exporters.",
        ),
        (
            "CC009",
            Severity.WARNING,
            "unused-receiver",
            "Receiver is declared but never referenced by any pipeline.",
        ),
        (
            "CC010",
            Severity.WARNING,
            "unused-processor",
            "Processor is declared but never referenced by any pipeline.",
        ),
        (
            "CC011",
            Severity.WARNING,
            "unused-exporter",
            "Exporter is declared but never referenced by any pipeline or connector context.",
        ),
        (
            "CC012",
            Severity.WARNING,
            "unused-extension",
            "Extension is declared but not enabled in service.extensions.",
        ),
        (
            "CC013",
            Severity.ERROR,
            "duplicate-pipeline-name",
            "Pipeline name is duplicated (ambiguous routing).",
        ),
        (
            "CC014",
            Severity.WARNING,
            "memory-limiter-not-first",
            "memory_limiter processor should be first in pipeline to shed load before other work.",
        ),
        (
            "CC015",
            Severity.WARNING,
            "batch-not-last-or-near-last",
            "batch processor is usually most effective near the end of the processor chain.",
        ),
        (
            "CC016",
            Severity.ERROR,
            "insecure-endpoint-binding",
            "Endpoint binds to 0.0.0.0 without explicit TLS/auth hints; exposes service broadly.",
        ),
        (
            "CC017",
            Severity.WARNING,
            "tls-insecure-skip-verify",
            "TLS config sets insecure_skip_verify/insecure to true.",
        ),
        (
            "CC018",
            Severity.WARNING,
            "telemetry-metrics-address-exposed",
            "service.telemetry.metrics address binds to 0.0.0.0; metrics endpoint exposed broadly.",
        ),
        (
            "CC019",
            Severity.ERROR,
            "connector-pipeline-mismatch",
            "Connector is referenced but not used as both exporter and receiver across pipelines.",
        ),
        (
            "CC020",
            Severity.WARNING,
            "debug-exporter-in-pipeline",
            "debug/logging exporter enabled in pipeline; can flood logs and leak payloads in prod.",
        ),
        (
            "CC021",
            Severity.NOTE,
            "deprecated-logging-exporter",
            "Exporter uses deprecated 'logging' name; prefer 'debug' exporter.",
        ),
        (
            "CC022",
            Severity.WARNING,
            "no-healthcheck-extension",
            "health_check extension not enabled; reduces operability and safe rollouts.",
        ),
        (
            "CC023",
            Severity.ERROR,
            "invalid-pipeline-signal",
            "Pipeline name has unknown signal prefix; expected traces|metrics|logs|profiles.",
        ),
        (
            "CC024",
            Severity.WARNING,
            "hardcoded-secret",
            "Config appears to contain a hardcoded secret/token/password value.",
        ),
    ]
}
