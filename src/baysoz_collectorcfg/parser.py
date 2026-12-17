"""YAML config loading and normalization for baysoz-collectorcfg.

Built by Baysöz Labs <baysozlabs@proton.me>.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

import yaml

from .model import CollectorConfig, Pipeline


class ConfigLoadError(ValueError):
    """Raised when a config cannot be parsed into a mapping."""


def _as_mapping(value: Any) -> dict[str, Any]:
    if value is None:
        return {}
    if isinstance(value, dict):
        # Normalize keys to strings for consistent lookup.
        return {str(k): v for k, v in value.items()}
    raise ConfigLoadError(f"expected mapping, got {type(value).__name__}")


def _as_list(value: Any) -> list[Any]:
    if value is None:
        return []
    if isinstance(value, list):
        return value
    # Some malformed configs use a scalar where a list is expected.
    return [value]


def _load_yaml_text(text: str, source: str) -> dict[str, Any]:
    try:
        data = yaml.safe_load(text)
    except yaml.YAMLError as exc:  # pragma: no cover - exercised via caller
        raise ConfigLoadError(f"{source}: YAML parse error: {exc}") from exc
    if data is None:
        return {}
    if not isinstance(data, dict):
        raise ConfigLoadError(f"{source}: top-level YAML document must be a mapping")
    return _as_mapping(data)


def load_config_text(text: str, source: str = "<string>") -> CollectorConfig:
    raw = _load_yaml_text(text, source)
    return normalize_config(raw, source)


def load_config_file(path: str | Path) -> CollectorConfig:
    p = Path(path)
    text = p.read_text(encoding="utf-8")
    return load_config_text(text, source=str(p))


def _normalize_pipelines(service: dict[str, Any], source: str) -> list[Pipeline]:
    pipelines_raw = service.get("pipelines")
    if not isinstance(pipelines_raw, dict):
        return []
    pipelines: list[Pipeline] = []
    for name, cfg in pipelines_raw.items():
        name_s = str(name)
        cfg_map = _as_mapping(cfg) if isinstance(cfg, dict) else {}
        signal = name_s.split("/", 1)[0]
        pipelines.append(
            Pipeline(
                name=name_s,
                signal=signal,
                receivers=[str(x) for x in _as_list(cfg_map.get("receivers"))],
                processors=[str(x) for x in _as_list(cfg_map.get("processors"))],
                exporters=[str(x) for x in _as_list(cfg_map.get("exporters"))],
                location=f"{source}:service.pipelines.{name_s}",
            )
        )
    return pipelines


def normalize_config(raw: dict[str, Any], source: str) -> CollectorConfig:
    service = raw.get("service")
    service_map = _as_mapping(service) if isinstance(service, dict) else {}
    telemetry = service_map.get("telemetry")
    telemetry_map = _as_mapping(telemetry) if isinstance(telemetry, dict) else {}

    return CollectorConfig(
        source=source,
        receivers=_as_mapping(raw.get("receivers")),
        processors=_as_mapping(raw.get("processors")),
        exporters=_as_mapping(raw.get("exporters")),
        extensions=_as_mapping(raw.get("extensions")),
        connectors=_as_mapping(raw.get("connectors")),
        service_extensions=[str(x) for x in _as_list(service_map.get("extensions"))],
        pipelines=_normalize_pipelines(service_map, source),
        telemetry=telemetry_map,
        raw=raw,
    )
