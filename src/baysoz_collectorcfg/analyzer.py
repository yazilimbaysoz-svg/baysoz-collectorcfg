"""Conformance analyzer for OpenTelemetry Collector configs.

Built by Baysöz Labs <baysozlabs@proton.me>.
"""

from __future__ import annotations

from collections import Counter
from typing import Any

from .model import CollectorConfig, Finding, Severity
from .rules import RULES

VALID_SIGNALS = {"traces", "metrics", "logs", "profiles"}

SECRET_KEY_MARKERS = (
    "password",
    "secret",
    "token",
    "api_key",
    "apikey",
    "access_key",
    "private_key",
    "client_secret",
    "authorization",
)

SECRET_VALUE_PREFIXES = ("ghp_", "gho_", "github_pat_", "xoxb-", "xoxp-", "AKIA", "sk-")


def _rule(rule_id: str) -> tuple[str, Severity, str]:
    rule = RULES[rule_id]
    return rule.rule_id, rule.severity, rule.title


def _mk(rule_id: str, message: str, location: str, **evidence: Any) -> Finding:
    _, severity, _ = _rule(rule_id)
    return Finding(
        rule_id=rule_id,
        severity=severity,
        message=message,
        location=location,
        evidence=evidence,
    )


def _walk_strings(value: Any, path: str = "$") -> list[tuple[str, str, Any]]:
    """Return list of (path, key, value) for scalar leaves."""
    items: list[tuple[str, str, Any]] = []
    if isinstance(value, dict):
        for k, v in value.items():
            k_s = str(k)
            items.extend(_walk_strings(v, f"{path}.{k_s}"))
    elif isinstance(value, list):
        for i, v in enumerate(value):
            items.extend(_walk_strings(v, f"{path}[{i}]"))
    else:
        items.append((path, path.rsplit(".", 1)[-1], value))
    return items


def _is_secret_like(key: str, value: Any) -> bool:
    if not isinstance(value, str):
        return False
    v = value.strip()
    if not v:
        return False
    # Ignore env-var references and obvious placeholders.
    if v.startswith("${") and v.endswith("}"):
        return False
    if v.startswith("$"):
        return False
    lowered = v.lower()
    if lowered in {"<redacted>", "changeme", "example", "dummy", "null", "none"}:
        return False
    key_l = key.lower()
    key_match = any(marker in key_l for marker in SECRET_KEY_MARKERS)
    if key_match and len(v) >= 8:
        # Skip values that look like template refs or file refs.
        if "{" in v or "}" in v:
            return False
        return True
    if any(v.startswith(prefix) for prefix in SECRET_VALUE_PREFIXES) and len(v) >= 12:
        return True
    # Bearer/Basic inline auth in headers-like values.
    if key_l in {"authorization", "auth"} and (" " in v or len(v) > 16):
        return True
    return False


def _endpoint_host(endpoint: Any) -> str | None:
    if not isinstance(endpoint, str):
        return None
    e = endpoint.strip()
    if not e:
        return None
    # Accept forms: 0.0.0.0:4317, :4317, http://0.0.0.0:4317, [::]:4317
    if "://" in e:
        e = e.split("://", 1)[1]
    # strip path
    e = e.split("/", 1)[0]
    if e.startswith("["):
        # [::]:4317
        host = e[1:].split("]", 1)[0]
        return host
    if ":" in e:
        return e.rsplit(":", 1)[0]
    return e


def _is_insecure_bind(host: str | None) -> bool:
    insecure_hosts = {"0.0.0.0", "::", ""}  # noqa: S104 - detection, not binding
    return host in insecure_hosts


def _has_tls_or_auth(cfg: Any) -> bool:
    if not isinstance(cfg, dict):
        return False
    for key in ("tls", "auth", "authentication"):
        if key in cfg and cfg[key] not in (None, False, {}):
            return True
    return False


def _check_shape(cfg: CollectorConfig) -> list[Finding]:
    findings: list[Finding] = []
    raw = cfg.raw
    if not isinstance(raw, dict):
        findings.append(_mk("CC001", "Config is not a mapping.", cfg.source))
        return findings
    if "service" not in raw or not isinstance(raw.get("service"), dict):
        findings.append(
            _mk("CC001", "Missing or invalid top-level 'service' mapping.", f"{cfg.source}:service")
        )
    return findings


def _check_pipelines(cfg: CollectorConfig) -> list[Finding]:
    findings: list[Finding] = []
    if not cfg.pipelines:
        # only emit if service exists; shape check covers missing service
        if isinstance(cfg.raw.get("service"), dict):
            findings.append(
                _mk(
                    "CC002",
                    "service.pipelines is missing or empty.",
                    f"{cfg.source}:service.pipelines",
                )
            )
        return findings

    names = [p.name for p in cfg.pipelines]
    dupes = [n for n, c in Counter(names).items() if c > 1]
    for name in sorted(dupes):
        findings.append(
            _mk(
                "CC013",
                f"Pipeline '{name}' is declared more than once.",
                f"{cfg.source}:service.pipelines.{name}",
                pipeline=name,
            )
        )

    for p in cfg.pipelines:
        if p.signal not in VALID_SIGNALS:
            findings.append(
                _mk(
                    "CC023",
                    f"Pipeline '{p.name}' uses unknown signal '{p.signal}'.",
                    p.location,
                    pipeline=p.name,
                    signal=p.signal,
                    allowed=sorted(VALID_SIGNALS),
                )
            )
        if not p.receivers:
            findings.append(
                _mk(
                    "CC007",
                    f"Pipeline '{p.name}' declares no receivers.",
                    p.location,
                    pipeline=p.name,
                )
            )
        if not p.exporters:
            findings.append(
                _mk(
                    "CC008",
                    f"Pipeline '{p.name}' declares no exporters.",
                    p.location,
                    pipeline=p.name,
                )
            )
    return findings


def _component_base(name: str) -> str:
    # otel component IDs may be "otlp", "otlp/2", "spanmetrics/default"
    return name.split("/", 1)[0]


def _check_dangling_refs(cfg: CollectorConfig) -> list[Finding]:
    findings: list[Finding] = []
    receiver_names = set(cfg.receivers.keys())
    processor_names = set(cfg.processors.keys())
    exporter_names = set(cfg.exporters.keys()) | set(cfg.connectors.keys())
    extension_names = set(cfg.extensions.keys())
    connector_names = set(cfg.connectors.keys())

    # Track connector use as exporter and receiver for CC019.
    connector_as_exporter: set[str] = set()
    connector_as_receiver: set[str] = set()

    for p in cfg.pipelines:
        for r in p.receivers:
            if r not in receiver_names and r not in connector_names:
                findings.append(
                    _mk(
                        "CC003",
                        f"Pipeline '{p.name}' references undeclared receiver '{r}'.",
                        p.location,
                        pipeline=p.name,
                        receiver=r,
                    )
                )
            if r in connector_names:
                connector_as_receiver.add(r)
        for proc in p.processors:
            if proc not in processor_names:
                findings.append(
                    _mk(
                        "CC004",
                        f"Pipeline '{p.name}' references undeclared processor '{proc}'.",
                        p.location,
                        pipeline=p.name,
                        processor=proc,
                    )
                )
        for e in p.exporters:
            if e not in exporter_names:
                findings.append(
                    _mk(
                        "CC005",
                        f"Pipeline '{p.name}' references undeclared exporter '{e}'.",
                        p.location,
                        pipeline=p.name,
                        exporter=e,
                    )
                )
            if e in connector_names:
                connector_as_exporter.add(e)

    for ext in cfg.service_extensions:
        if ext not in extension_names:
            findings.append(
                _mk(
                    "CC006",
                    f"service.extensions references undeclared extension '{ext}'.",
                    f"{cfg.source}:service.extensions",
                    extension=ext,
                )
            )

    for c in sorted(connector_names):
        used_as_exp = c in connector_as_exporter
        used_as_rcv = c in connector_as_receiver
        if used_as_exp != used_as_rcv:
            findings.append(
                _mk(
                    "CC019",
                    (
                        f"Connector '{c}' must be referenced as both an exporter "
                        "and a receiver."
                    ),
                    f"{cfg.source}:connectors.{c}",
                    connector=c,
                    used_as_exporter=used_as_exp,
                    used_as_receiver=used_as_rcv,
                )
            )
    return findings


def _check_unused(cfg: CollectorConfig) -> list[Finding]:
    findings: list[Finding] = []
    used_receivers: set[str] = set()
    used_processors: set[str] = set()
    used_exporters: set[str] = set()
    for p in cfg.pipelines:
        used_receivers.update(p.receivers)
        used_processors.update(p.processors)
        used_exporters.update(p.exporters)

    for name in sorted(set(cfg.receivers.keys()) - used_receivers - set(cfg.connectors.keys())):
        findings.append(
            _mk(
                "CC009",
                f"Receiver '{name}' is declared but never used in any pipeline.",
                f"{cfg.source}:receivers.{name}",
                receiver=name,
            )
        )
    for name in sorted(set(cfg.processors.keys()) - used_processors):
        findings.append(
            _mk(
                "CC010",
                f"Processor '{name}' is declared but never used in any pipeline.",
                f"{cfg.source}:processors.{name}",
                processor=name,
            )
        )
    for name in sorted(set(cfg.exporters.keys()) - used_exporters - set(cfg.connectors.keys())):
        findings.append(
            _mk(
                "CC011",
                f"Exporter '{name}' is declared but never used in any pipeline.",
                f"{cfg.source}:exporters.{name}",
                exporter=name,
            )
        )
    enabled_ext = set(cfg.service_extensions)
    for name in sorted(set(cfg.extensions.keys()) - enabled_ext):
        findings.append(
            _mk(
                "CC012",
                f"Extension '{name}' is declared but not enabled in service.extensions.",
                f"{cfg.source}:extensions.{name}",
                extension=name,
            )
        )
    return findings


def _check_processor_order(cfg: CollectorConfig) -> list[Finding]:
    findings: list[Finding] = []
    for p in cfg.pipelines:
        if not p.processors:
            continue
        bases = [_component_base(x) for x in p.processors]
        if "memory_limiter" in bases and bases[0] != "memory_limiter":
            findings.append(
                _mk(
                    "CC014",
                    (
                    f"Pipeline '{p.name}' should place memory_limiter first "
                    f"(found at index {bases.index('memory_limiter')})."
                ),
                    p.location,
                    pipeline=p.name,
                    processors=p.processors,
                )
            )
        if "batch" in bases:
            b_idx = bases.index("batch")
            # Allow batch last, or second-to-last; otherwise warn.
            if b_idx < len(bases) - 2:
                findings.append(
                    _mk(
                        "CC015",
                        (
                        f"Pipeline '{p.name}' places batch at index {b_idx}; "
                        "consider moving batch near the end."
                    ),
                        p.location,
                        pipeline=p.name,
                        processors=p.processors,
                    )
                )
    return findings


def _iter_endpoint_nodes(value: Any, path: str) -> list[tuple[str, Any, dict[str, Any] | None]]:
    """Find endpoint-bearing mappings. Returns (path, endpoint, parent_mapping)."""
    nodes: list[tuple[str, Any, dict[str, Any] | None]] = []
    if isinstance(value, dict):
        if "endpoint" in value:
            nodes.append((f"{path}.endpoint", value.get("endpoint"), value))
        for k, v in value.items():
            if k == "endpoint":
                continue
            nodes.extend(_iter_endpoint_nodes(v, f"{path}.{k}"))
    elif isinstance(value, list):
        for i, v in enumerate(value):
            nodes.extend(_iter_endpoint_nodes(v, f"{path}[{i}]"))
    return nodes


def _check_security(cfg: CollectorConfig) -> list[Finding]:
    findings: list[Finding] = []

    # Exposed endpoints on receivers/exporters/extensions.
    component_groups: list[tuple[str, dict[str, Any]]] = [
        ("receivers", cfg.receivers),
        ("exporters", cfg.exporters),
        ("extensions", cfg.extensions),
    ]
    for kind, group in component_groups:
        for name, comp_cfg in group.items():
            if not isinstance(comp_cfg, dict):
                continue
            base = f"{cfg.source}:{kind}.{name}"
            endpoint_nodes = _iter_endpoint_nodes(comp_cfg, base)
            if not endpoint_nodes and "endpoint" in comp_cfg:
                endpoint_nodes = [(f"{base}.endpoint", comp_cfg.get("endpoint"), comp_cfg)]
            for ep_path, endpoint, parent in endpoint_nodes:
                host = _endpoint_host(endpoint)
                if not _is_insecure_bind(host):
                    continue
                # Consider auth/tls on endpoint-bearing node or component root.
                has_auth = _has_tls_or_auth(parent) or _has_tls_or_auth(comp_cfg)
                if has_auth:
                    continue
                findings.append(
                    _mk(
                        "CC016",
                        (
                            f"{kind[:-1].capitalize()} '{name}' binds to '{endpoint}' "
                            "without tls/auth settings."
                        ),
                        ep_path,
                        component=name,
                        kind=kind,
                        endpoint=endpoint,
                    )
                )

            # tls.insecure / tls.insecure_skip_verify anywhere in component config
            for path, key, value in _walk_strings(comp_cfg, f"{cfg.source}:{kind}.{name}"):
                key_l = str(key).lower()
                if key_l in {"insecure_skip_verify", "insecure"} and value is True:
                    findings.append(
                        _mk(
                            "CC017",
                            f"{kind[:-1].capitalize()} '{name}' disables TLS verification.",
                            path.lstrip("$."),
                            component=name,
                            kind=kind,
                            field=key,
                        )
                    )

    # Telemetry metrics address.
    metrics = cfg.telemetry.get("metrics")
    if isinstance(metrics, dict):
        addr = metrics.get("address")
        host = _endpoint_host(addr)
        exposed_hosts = {"0.0.0.0", "::"}  # noqa: S104 - detection, not binding
        if _is_insecure_bind(host) and host in exposed_hosts:
            # address ":8888" is common local default; flag explicit all-interface binds.
            findings.append(
                _mk(
                    "CC018",
                    f"Telemetry metrics address '{addr}' is exposed on all interfaces.",
                    f"{cfg.source}:service.telemetry.metrics.address",
                    address=addr,
                )
            )

    # Hardcoded secrets.
    for path, key, value in _walk_strings(cfg.raw):
        if _is_secret_like(key, value):
            display = str(value)
            masked = display[:4] + "..." if len(display) > 8 else "***"
            findings.append(
                _mk(
                    "CC024",
                    f"Possible hardcoded secret at '{path}'.",
                    f"{cfg.source}:{path.lstrip('$.')}",
                    key=key,
                    value_preview=masked,
                )
            )
    return findings


def _check_reliability(cfg: CollectorConfig) -> list[Finding]:
    findings: list[Finding] = []
    for p in cfg.pipelines:
        for e in p.exporters:
            base = _component_base(e)
            if base == "debug":
                findings.append(
                    _mk(
                        "CC020",
                        f"Pipeline '{p.name}' uses debug exporter '{e}'; avoid in production.",
                        p.location,
                        pipeline=p.name,
                        exporter=e,
                    )
                )
            if base == "logging":
                findings.append(
                    _mk(
                        "CC020",
                        f"Pipeline '{p.name}' uses logging exporter '{e}'; avoid in production.",
                        p.location,
                        pipeline=p.name,
                        exporter=e,
                    )
                )
                findings.append(
                    _mk(
                        "CC021",
                        f"Exporter '{e}' uses deprecated 'logging' type; migrate to 'debug'.",
                        p.location,
                        pipeline=p.name,
                        exporter=e,
                    )
                )

    ext_bases = {_component_base(x) for x in cfg.service_extensions}
    if cfg.pipelines and "health_check" not in ext_bases:
        findings.append(
            _mk(
                "CC022",
                "service.extensions does not include health_check.",
                f"{cfg.source}:service.extensions",
                extensions=cfg.service_extensions,
            )
        )
    return findings


def analyze_config(cfg: CollectorConfig) -> list[Finding]:
    findings: list[Finding] = []
    findings.extend(_check_shape(cfg))
    # If shape is fundamentally broken, still attempt deeper checks where safe.
    findings.extend(_check_pipelines(cfg))
    findings.extend(_check_dangling_refs(cfg))
    findings.extend(_check_unused(cfg))
    findings.extend(_check_processor_order(cfg))
    findings.extend(_check_security(cfg))
    findings.extend(_check_reliability(cfg))
    # Stable order for deterministic output.
    findings.sort(key=lambda f: (f.location, f.rule_id, f.message))
    return findings
