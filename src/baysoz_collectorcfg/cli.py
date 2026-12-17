"""CLI for baysoz-collectorcfg.

Built by Baysöz Labs <baysozlabs@proton.me>.
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from . import __version__
from .analyzer import analyze_config
from .model import Finding
from .parser import ConfigLoadError, load_config_file
from .render import render_json, render_sarif, render_text, summarize

BANNER = "baysoz-collectorcfg by Baysöz Labs <baysozlabs@proton.me>"


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="baysoz-collectorcfg",
        description=(
            "Offline OpenTelemetry Collector pipeline-graph, security and reliability "
            "conformance oracle with deterministic SARIF CI gates. "
            "Built by Baysöz Labs <baysozlabs@proton.me>."
        ),
        epilog="Baysöz Labs <baysozlabs@proton.me> | https://github.com/yazilimbaysoz-svg/baysoz-collectorcfg",
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"%(prog)s {__version__} (Baysöz Labs <baysozlabs@proton.me>)",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    scan = sub.add_parser(
        "scan",
        help="Scan one or more OpenTelemetry Collector config files.",
        description=(
            "Analyze collector config files for pipeline integrity, security, and "
            "reliability issues. Built by Baysöz Labs <baysozlabs@proton.me>."
        ),
    )
    scan.add_argument("paths", nargs="+", help="Config file path(s) (YAML).")
    scan.add_argument(
        "--format",
        choices=["text", "json", "sarif"],
        default="text",
        help="Output format (default: text).",
    )
    scan.add_argument(
        "--output",
        "-o",
        help="Write report to a file instead of stdout.",
    )
    scan.add_argument(
        "--fail-on",
        choices=["error", "warning", "never"],
        default="error",
        help="Exit non-zero threshold (default: error).",
    )
    return parser


def _should_fail(findings: list[Finding], fail_on: str) -> bool:
    summary = summarize(findings)
    if fail_on == "never":
        return False
    if fail_on == "warning":
        return (summary["error"] + summary["warning"]) > 0
    return summary["error"] > 0


def _render(findings: list[Finding], source: str, fmt: str) -> str:
    if fmt == "json":
        return render_json(findings, source)
    if fmt == "sarif":
        return render_sarif(findings, source)
    return render_text(findings, source)


def cmd_scan(args: argparse.Namespace) -> int:
    all_findings: list[Finding] = []
    sources: list[str] = []
    for raw_path in args.paths:
        path = Path(raw_path)
        source = str(path)
        sources.append(source)
        if not path.exists():
            # Represent missing file as a deterministic finding-like error output via load path.
            print(f"{BANNER}", file=sys.stderr)
            print(f"error: file not found: {source}", file=sys.stderr)
            return 2
        try:
            cfg = load_config_file(path)
        except ConfigLoadError as exc:
            print(f"{BANNER}", file=sys.stderr)
            print(f"error: {exc}", file=sys.stderr)
            return 2
        except OSError as exc:
            print(f"{BANNER}", file=sys.stderr)
            print(f"error: cannot read {source}: {exc}", file=sys.stderr)
            return 2
        all_findings.extend(analyze_config(cfg))

    # Use a stable multi-source label.
    source_label = sources[0] if len(sources) == 1 else ",".join(sources)
    report = _render(all_findings, source_label, args.format)

    if args.output:
        out_path = Path(args.output)
        out_path.write_text(report, encoding="utf-8")
    else:
        sys.stdout.write(report)

    return 1 if _should_fail(all_findings, args.fail_on) else 0


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.command == "scan":
        return cmd_scan(args)
    parser.print_help()
    return 2


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
