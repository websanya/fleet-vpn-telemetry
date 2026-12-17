"""Command-line interface for fleet-vpn-telemetry."""

from __future__ import annotations

import argparse
import sys
import time
from collections.abc import Sequence
from pathlib import Path

from . import __version__
from .collectors import CollectionReport, SourceStatus, collect_all
from .config import ConfigError, load_config
from .render import atomic_write, render_json, render_lld, render_prom

_FALLBACK_INTERFACE = "fleet"


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="fleet-vpn-telemetry",
        description=(
            "Unified per-client telemetry collector for WireGuard, AmneziaWG, Xray/VLESS and TrustTunnel VPN gateways."
        ),
    )
    parser.add_argument("--config", required=True, metavar="PATH", help="path to the TOML configuration file")
    parser.add_argument(
        "--format",
        choices=("json", "prom", "lld"),
        default="json",
        help="output format (default: json)",
    )
    parser.add_argument("--compact", action="store_true", help="compact JSON output (json format only)")
    parser.add_argument("--output", metavar="PATH", help="write the rendered result to PATH (atomic, mode 0640)")
    parser.add_argument(
        "--textfile",
        metavar="PATH",
        help="also write a Prometheus text-file collector snippet (atomic, mode 0644)",
    )
    parser.add_argument("--version", action="version", version=f"fleet-vpn-telemetry {__version__}")
    return parser


def _render_by_format(report: CollectionReport, fmt: str, compact: bool, prefix: str) -> str:
    if fmt == "json":
        return render_json(report, compact=compact)
    if fmt == "lld":
        return render_lld(report)
    return render_prom(report, prefix=prefix)


def main(argv: Sequence[str] | None = None) -> int:
    """CLI entry point.

    Exit codes: ``0`` when every source was collected, ``1`` when at least one
    source failed, ``2`` on configuration/argument/write errors. The ``--textfile``
    snippet is written first and independently of ``--output``; if the run dies
    before any metrics were produced, the text file still gets a
    ``collector_ok 0`` fallback so node_exporter never serves stale data.
    """
    parser = _build_parser()
    args = parser.parse_args(argv)
    textfile_path = Path(args.textfile) if args.textfile else None
    prefix = "vpn_telemetry"
    textfile_written = False

    def write_fallback_textfile() -> None:
        nonlocal textfile_written
        if textfile_path is None or textfile_written:
            return
        fallback = CollectionReport(
            collected_at=int(time.time()),
            sources=(
                SourceStatus(
                    protocol=_FALLBACK_INTERFACE,
                    interface="-",
                    path_kind="relay",
                    ok=False,
                    client_count=0,
                    online_count=0,
                    error="collection failed before any metrics were produced",
                ),
            ),
            clients=(),
        )
        try:
            atomic_write(textfile_path, render_prom(fallback, prefix=prefix), mode=0o644)
            textfile_written = True
        except Exception as exc:  # best effort: never mask the original error
            print(f"fleet-vpn-telemetry: fallback text file write failed: {exc}", file=sys.stderr)

    try:
        config = load_config(Path(args.config))
        prefix = config.metric_prefix
        report = collect_all(config)
        prom_content = render_prom(report, prefix=prefix)
        if textfile_path is not None:
            atomic_write(textfile_path, prom_content, mode=0o644)
            textfile_written = True
        rendered = _render_by_format(report, args.format, args.compact, prefix)
        if args.output is not None:
            atomic_write(Path(args.output), rendered, mode=0o640)
        else:
            sys.stdout.write(rendered)
            sys.stdout.flush()
        return 0 if report.ok else 1
    except (ConfigError, OSError, ValueError) as exc:
        write_fallback_textfile()
        print(f"fleet-vpn-telemetry: {exc}", file=sys.stderr)
        return 2
    except Exception as exc:  # CLI boundary: never crash with a traceback
        write_fallback_textfile()
        print(f"fleet-vpn-telemetry: unexpected error: {exc}", file=sys.stderr)
        return 2
