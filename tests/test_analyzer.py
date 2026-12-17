from __future__ import annotations

from pathlib import Path

from baysoz_collectorcfg.analyzer import analyze_config
from baysoz_collectorcfg.parser import load_config_file, load_config_text


def _rule_ids(text: str) -> set[str]:
    cfg = load_config_text(text, source="test.yaml")
    return {f.rule_id for f in analyze_config(cfg)}


def test_clean_config_has_no_errors() -> None:
    cfg = load_config_text(
        """
receivers:
  otlp:
    protocols:
      grpc:
        endpoint: 127.0.0.1:4317
      http:
        endpoint: 127.0.0.1:4318
processors:
  memory_limiter:
    check_interval: 1s
    limit_mib: 512
  batch:
    timeout: 5s
exporters:
  otlp:
    endpoint: collector.example.com:4317
    tls:
      insecure: false
extensions:
  health_check:
    endpoint: 127.0.0.1:13133
service:
  extensions: [health_check]
  pipelines:
    traces:
      receivers: [otlp]
      processors: [memory_limiter, batch]
      exporters: [otlp]
    metrics:
      receivers: [otlp]
      processors: [memory_limiter, batch]
      exporters: [otlp]
""",
        source="clean.yaml",
    )
    findings = analyze_config(cfg)
    errors = [f for f in findings if f.severity.value == "error"]
    assert errors == []
    ids = {f.rule_id for f in findings}
    assert "CC022" not in ids
    assert "CC014" not in ids


def test_dangling_component_refs_detected() -> None:
    ids = _rule_ids(
        """
receivers:
  otlp: {}
exporters:
  otlp: {}
service:
  pipelines:
    traces:
      receivers: [otlp, missing_rx]
      processors: [missing_proc]
      exporters: [otlp, missing_exp]
"""
    )
    assert "CC003" in ids
    assert "CC004" in ids
    assert "CC005" in ids


def test_missing_pipeline_and_shape() -> None:
    ids = _rule_ids("receivers: {}\nprocessors: {}\n")
    assert "CC001" in ids

    ids2 = _rule_ids("service: {}\n")
    assert "CC002" in ids2


def test_unused_components_detected() -> None:
    ids = _rule_ids(
        """
receivers:
  otlp: {}
  jaeger: {}
processors:
  batch: {}
exporters:
  debug: {}
  otlp: {}
extensions:
  health_check: {}
  pprof: {}
service:
  extensions: [health_check]
  pipelines:
    traces:
      receivers: [otlp]
      processors: [batch]
      exporters: [otlp]
"""
    )
    assert "CC009" in ids  # jaeger unused
    assert "CC012" in ids  # pprof unused
    # debug exporter unused but not referenced - should be flagged
    assert "CC011" in ids


def test_memory_limiter_order_and_batch_position() -> None:
    ids = _rule_ids(
        """
receivers:
  otlp: {}
processors:
  batch: {}
  memory_limiter: {}
  attributes: {}
exporters:
  otlp: {}
extensions:
  health_check: {}
service:
  extensions: [health_check]
  pipelines:
    traces:
      receivers: [otlp]
      processors: [batch, memory_limiter, attributes]
      exporters: [otlp]
"""
    )
    assert "CC014" in ids
    assert "CC015" in ids


def test_insecure_endpoint_and_tls_skip_verify() -> None:
    ids = _rule_ids(
        """
receivers:
  otlp:
    protocols:
      grpc:
        endpoint: 0.0.0.0:4317
exporters:
  otlp:
    endpoint: remote:4317
    tls:
      insecure_skip_verify: true
extensions:
  health_check: {}
service:
  extensions: [health_check]
  telemetry:
    metrics:
      address: 0.0.0.0:8888
  pipelines:
    traces:
      receivers: [otlp]
      exporters: [otlp]
"""
    )
    assert "CC016" in ids
    assert "CC017" in ids
    assert "CC018" in ids


def test_debug_exporter_and_deprecated_logging() -> None:
    ids = _rule_ids(
        """
receivers:
  otlp: {}
exporters:
  debug: {}
  logging: {}
extensions:
  health_check: {}
service:
  extensions: [health_check]
  pipelines:
    traces:
      receivers: [otlp]
      exporters: [debug]
    logs:
      receivers: [otlp]
      exporters: [logging]
"""
    )
    assert "CC020" in ids
    assert "CC021" in ids


def test_hardcoded_secret_detected_but_env_refs_ignored() -> None:
    cfg = load_config_text(
        """
receivers:
  otlp: {}
exporters:
  otlphttp:
    endpoint: https://api.example.com
    headers:
      Authorization: "Bearer sk-live-SECRETSECRET1234"
  safe:
    endpoint: https://api.example.com
    headers:
      Authorization: "${env:OTEL_AUTH}"
extensions:
  health_check: {}
service:
  extensions: [health_check]
  pipelines:
    traces:
      receivers: [otlp]
      exporters: [otlphttp, safe]
""",
        source="secret.yaml",
    )
    findings = analyze_config(cfg)
    secret_findings = [f for f in findings if f.rule_id == "CC024"]
    assert len(secret_findings) == 1
    assert "Authorization" in secret_findings[0].evidence["key"]
    assert "SECRETSECRET" not in secret_findings[0].message


def test_connector_must_be_used_bidirectionally() -> None:
    ids = _rule_ids(
        """
receivers:
  otlp: {}
exporters:
  otlp: {}
connectors:
  spanmetrics: {}
extensions:
  health_check: {}
service:
  extensions: [health_check]
  pipelines:
    traces:
      receivers: [otlp]
      exporters: [spanmetrics]
"""
    )
    assert "CC019" in ids


def test_connector_valid_when_used_both_sides() -> None:
    ids = _rule_ids(
        """
receivers:
  otlp: {}
exporters:
  otlp: {}
connectors:
  spanmetrics: {}
extensions:
  health_check: {}
service:
  extensions: [health_check]
  pipelines:
    traces:
      receivers: [otlp]
      exporters: [spanmetrics]
    metrics:
      receivers: [spanmetrics]
      exporters: [otlp]
"""
    )
    assert "CC019" not in ids
    assert "CC003" not in ids
    assert "CC005" not in ids


def test_invalid_signal_name() -> None:
    ids = _rule_ids(
        """
receivers:
  otlp: {}
exporters:
  otlp: {}
extensions:
  health_check: {}
service:
  extensions: [health_check]
  pipelines:
    tracs:
      receivers: [otlp]
      exporters: [otlp]
"""
    )
    assert "CC023" in ids


def test_load_config_file(tmp_path: Path) -> None:
    p = tmp_path / "otel.yaml"
    p.write_text(
        """
receivers:
  otlp: {}
exporters:
  otlp: {}
extensions:
  health_check: {}
service:
  extensions: [health_check]
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [otlp]
""",
        encoding="utf-8",
    )
    cfg = load_config_file(p)
    assert cfg.pipelines[0].signal == "logs"
    assert analyze_config(cfg) == []
