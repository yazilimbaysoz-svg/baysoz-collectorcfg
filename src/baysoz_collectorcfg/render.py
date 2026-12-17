"""Renderers for baysoz-collectorcfg findings.

Built by Baysöz Labs <baysozlabs@proton.me>.
"""

from __future__ import annotations

import json
from typing import Any

from . import __version__
from .model import Finding, Severity
from .rules import RULES

_SEVERITY_RANK = {Severity.ERROR: 0, Severity.WARNING: 1, Severity.NOTE: 2}


def sort_findings(findings: list[Finding]) -> list[Finding]:
    return sorted(
        findings,
        key=lambda f: (_SEVERITY_RANK[f.severity], f.rule_id, f.location, f.message),
    )


def summarize(findings: list[Finding]) -> dict[str, int]:
    summary = {"error": 0, "warning": 0, "note": 0, "total": len(findings)}
    for f in findings:
        summary[f.severity.value] += 1
    return summary


def render_text(findings: list[Finding], source: str) -> str:
    ordered = sort_findings(findings)
    summary = summarize(ordered)
    lines: list[str] = []
    lines.append("baysoz-collectorcfg — OpenTelemetry Collector config conformance oracle")
    lines.append("By Baysöz Labs <baysozlabs@proton.me>")
    lines.append(f"Version: {__version__}")
    lines.append(f"Source: {source}")
    lines.append(
        "Summary: "
        f"{summary['error']} error(s), {summary['warning']} warning(s), {summary['note']} note(s)"
    )
    if not ordered:
        lines.append("Result: PASS (no findings)")
        return "\n".join(lines) + "\n"
    lines.append("Findings:")
    for f in ordered:
        lines.append(f"- [{f.severity.value.upper()}] {f.rule_id} {f.location}: {f.message}")
    lines.append("Result: FAIL" if summary["error"] > 0 else "Result: WARN")
    return "\n".join(lines) + "\n"


def render_json(findings: list[Finding], source: str) -> str:
    ordered = sort_findings(findings)
    payload = {
        "tool": {
            "name": "baysoz-collectorcfg",
            "version": __version__,
            "vendor": "Baysöz Labs",
            "contact": "baysozlabs@proton.me",
        },
        "source": source,
        "summary": summarize(ordered),
        "findings": [f.to_dict() for f in ordered],
    }
    return json.dumps(payload, indent=2, ensure_ascii=False) + "\n"


def _sarif_level(sev: Severity) -> str:
    if sev == Severity.ERROR:
        return "error"
    if sev == Severity.WARNING:
        return "warning"
    return "note"


def _artifact_uri(location: str, fallback: str) -> str:
    # location format is "<source>:<path>"; source may contain ":" on Windows but we target linux.
    if ":" in location:
        candidate = location.rsplit(":", 1)[0]
        if candidate:
            return candidate
    return fallback


def render_sarif(findings: list[Finding], source: str) -> str:
    ordered = sort_findings(findings)
    rules_seen = []
    seen_ids: set[str] = set()
    for f in ordered:
        if f.rule_id in seen_ids:
            continue
        seen_ids.add(f.rule_id)
        rule = RULES.get(f.rule_id)
        if rule is None:
            continue
        rules_seen.append(
            {
                "id": rule.rule_id,
                "name": rule.rule_id,
                "shortDescription": {"text": rule.title},
                "fullDescription": {"text": rule.description},
                "defaultConfiguration": {"level": _sarif_level(rule.severity)},
                "properties": {"tags": ["observability", "opentelemetry", "collector"]},
            }
        )

    results: list[dict[str, Any]] = []
    for f in ordered:
        uri = _artifact_uri(f.location, source)
        results.append(
            {
                "ruleId": f.rule_id,
                "level": _sarif_level(f.severity),
                "message": {"text": f.message},
                "locations": [
                    {
                        "physicalLocation": {"artifactLocation": {"uri": uri}},
                        "logicalLocations": [{"name": f.location, "kind": "config"}],
                    }
                ],
                "properties": {"evidence": f.evidence},
            }
        )

    sarif = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "baysoz-collectorcfg",
                        "version": __version__,
                        "informationUri": "https://github.com/yazilimbaysoz-svg/baysoz-collectorcfg",
                        "organization": "Baysöz Labs",
                        "contact": {"email": "baysozlabs@proton.me"},
                        "rules": rules_seen,
                    }
                },
                "invocations": [{"executionSuccessful": True}],
                "results": results,
            }
        ],
    }
    return json.dumps(sarif, indent=2, ensure_ascii=False) + "\n"
