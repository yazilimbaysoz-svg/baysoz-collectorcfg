from __future__ import annotations

import json
from pathlib import Path

from baysoz_collectorcfg.cli import main


def _write(path: Path, content: str) -> str:
    path.write_text(content, encoding="utf-8")
    return str(path)


GOOD = """
receivers:
  otlp:
    protocols:
      grpc:
        endpoint: 127.0.0.1:4317
processors:
  memory_limiter: {}
  batch: {}
exporters:
  otlp:
    endpoint: collector:4317
    tls: {}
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
"""

BAD = """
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
      exporters: [debug, missing_exp]
"""


def test_cli_scan_text_pass(tmp_path: Path, capsys) -> None:
    p = _write(tmp_path / "good.yaml", GOOD)
    rc = main(["scan", p, "--format", "text"])
    out = capsys.readouterr().out
    assert rc == 0
    assert "Baysöz Labs <baysozlabs@proton.me>" in out
    assert "PASS" in out


def test_cli_scan_json_fail_on_error(tmp_path: Path, capsys) -> None:
    p = _write(tmp_path / "bad.yaml", BAD)
    rc = main(["scan", p, "--format", "json", "--fail-on", "error"])
    out = capsys.readouterr().out
    payload = json.loads(out)
    assert rc == 1
    assert payload["tool"]["vendor"] == "Baysöz Labs"
    assert payload["tool"]["contact"] == "baysozlabs@proton.me"
    assert payload["summary"]["error"] > 0
    ids = {f["rule_id"] for f in payload["findings"]}
    assert "CC003" in ids
    assert "CC016" in ids


def test_cli_scan_sarif_output_file(tmp_path: Path) -> None:
    p = _write(tmp_path / "bad.yaml", BAD)
    out_file = tmp_path / "report.sarif"
    rc = main(["scan", p, "--format", "sarif", "-o", str(out_file), "--fail-on", "never"])
    assert rc == 0
    sarif = json.loads(out_file.read_text(encoding="utf-8"))
    assert sarif["version"] == "2.1.0"
    run = sarif["runs"][0]
    assert run["tool"]["driver"]["name"] == "baysoz-collectorcfg"
    assert run["tool"]["driver"]["organization"] == "Baysöz Labs"
    assert run["tool"]["driver"]["contact"]["email"] == "baysozlabs@proton.me"
    assert len(run["results"]) > 0


def test_cli_missing_file(tmp_path: Path, capsys) -> None:
    rc = main(["scan", str(tmp_path / "nope.yaml")])
    err = capsys.readouterr().err
    assert rc == 2
    assert "file not found" in err
    assert "Baysöz Labs" in err


def test_cli_invalid_yaml(tmp_path: Path, capsys) -> None:
    p = _write(tmp_path / "bad.yaml", "service: [\n")
    rc = main(["scan", p])
    err = capsys.readouterr().err
    assert rc == 2
    assert "YAML parse error" in err


def test_cli_fail_on_warning(tmp_path: Path) -> None:
    # config with only warnings (unused receiver)
    p = _write(
        tmp_path / "warn.yaml",
        """
receivers:
  otlp: {}
  jaeger: {}
exporters:
  otlp:
    endpoint: 127.0.0.1:4317
extensions:
  health_check: {}
service:
  extensions: [health_check]
  pipelines:
    traces:
      receivers: [otlp]
      exporters: [otlp]
""",
    )
    rc = main(["scan", p, "--fail-on", "warning"])
    assert rc == 1
