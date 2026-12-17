# Security Policy

**Baysöz Labs** (<baysozlabs@proton.me>)

## Scope

`baysoz-collectorcfg` is an offline static analyzer. It reads YAML files provided by the user and emits reports. It does not execute collector components, open network sockets, or contact external services.

## Reporting a vulnerability

Report security issues privately to **Baysöz Labs** at <baysozlabs@proton.me>. Include:
- affected version (`baysoz-collectorcfg --version`)
- reproduction input (sanitized config)
- impact assessment
- suggested fix if available

Please do not open public issues for undisclosed vulnerabilities.

## Security design

- YAML parsing uses `yaml.safe_load` (no arbitrary object deserialization).
- No `eval`, no shell execution, no network I/O.
- File reads are explicit user-provided paths.
- Secret-like values are masked in finding evidence/output previews.
- Deterministic output avoids leaking environment-specific metadata.

## Supported versions

| Version | Supported |
|---|---:|
| 0.1.x | yes |

## Hardening notes

- Run in CI with least privilege.
- Treat scanned configs as sensitive; reports may include locations and masked previews.
- Use alongside runtime `otelcol validate` for component-schema validation.

---
Built by **Baysöz Labs** (<baysozlabs@proton.me>).
