from __future__ import annotations

import json

from baysoz_collectorcfg.analyzer import analyze_config
from baysoz_collectorcfg.parser import load_config_text
from baysoz_collectorcfg.render import render_json, render_sarif, render_text


def _findings():
    cfg = load_config_text(
        """
receivers:
  otlp:
    protocols:
      grpc:
        endpoint: 0.0.0.0:4317
exporters:
  debug: {}
service:
  pipelines:
    traces:
      receivers: [otlp, missing]
      exporters: [debug]
""",
        source="sample.yaml",
    )
    return analyze_config(cfg), "sample.yaml"


def test_render_text_contains_brand_and_summary() -> None:
    findings, src = _findings()
    out = render_text(findings, src)
    assert "Baysöz Labs <baysozlabs@proton.me>" in out
    assert "baysoz-collectorcfg" in out
    assert "Summary:" in out
    assert "CC003" in out


def test_render_json_shape() -> None:
    findings, src = _findings()
    payload = json.loads(render_json(findings, src))
    assert payload["tool"]["name"] == "baysoz-collectorcfg"
    assert payload["tool"]["vendor"] == "Baysöz Labs"
    assert payload["tool"]["contact"] == "baysozlabs@proton.me"
    assert isinstance(payload["findings"], list)
    assert payload["summary"]["total"] == len(payload["findings"])


def test_render_sarif_2_1_0() -> None:
    findings, src = _findings()
    sarif = json.loads(render_sarif(findings, src))
    assert sarif["version"] == "2.1.0"
    assert sarif["$schema"] == "https://json.schemastore.org/sarif-2.1.0.json"
    run = sarif["runs"][0]
    driver = run["tool"]["driver"]
    assert driver["name"] == "baysoz-collectorcfg"
    assert driver["organization"] == "Baysöz Labs"
    assert driver["contact"]["email"] == "baysozlabs@proton.me"
    rule_ids = {r["id"] for r in driver["rules"]}
    result_ids = {r["ruleId"] for r in run["results"]}
    assert result_ids.issubset(rule_ids)
    first = run["results"][0]["locations"][0]["physicalLocation"]["artifactLocation"]
    assert first["uri"] == "sample.yaml"
