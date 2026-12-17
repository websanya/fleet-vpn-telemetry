"""Rendering helpers: JSON, Zabbix LLD and Prometheus text formats."""

from __future__ import annotations

import json
import os
import tempfile
from collections.abc import Sequence
from contextlib import suppress
from pathlib import Path

from . import __version__
from .collectors import ClientMetrics, CollectionReport
from .config import METRIC_PREFIX_RE


def render_json(report: CollectionReport, compact: bool = False) -> str:
    """Serialize a report to JSON (pretty by default, compact on demand)."""
    data = report.to_dict()
    if compact:
        return json.dumps(data, ensure_ascii=False, separators=(",", ":"))
    return json.dumps(data, ensure_ascii=False, indent=2) + "\n"


def render_lld(report: CollectionReport) -> str:
    """Render Zabbix low-level-discovery JSON (``{#CLIENT}`` macros)."""
    data = {
        "data": [
            {
                "{#CLIENT}": metric.client_id,
                "{#PROTOCOL}": metric.protocol,
                "{#INTERFACE}": metric.interface,
                "{#PATH}": metric.path_kind,
            }
            for metric in report.clients
        ]
    }
    return json.dumps(data, ensure_ascii=False, indent=2) + "\n"


def escape_prom_label(value: str) -> str:
    """Escape a Prometheus label value: drop CR, escape backslash, quote, LF."""
    cleaned = value.replace("\r", "")
    return cleaned.replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n")


def render_prom(report: CollectionReport, prefix: str = "vpn_telemetry") -> str:
    """Render Prometheus text exposition format.

    Family names follow ``<prefix>_<metric>``; per-client series carry
    ``client``, ``protocol``, ``interface`` and ``path`` labels. Families
    without samples (e.g. no clients at all) are omitted.
    """
    if not METRIC_PREFIX_RE.match(prefix):
        raise ValueError(f"invalid metric prefix: {prefix!r}")

    lines: list[str] = []

    def emit(name: str, kind: str, help_text: str, samples: list[str]) -> None:
        if not samples:
            return
        lines.append(f"# HELP {name} {help_text}")
        lines.append(f"# TYPE {name} {kind}")
        lines.extend(samples)

    def labels(pairs: Sequence[tuple[str, str]]) -> str:
        return ",".join(f'{key}="{escape_prom_label(value)}"' for key, value in pairs)

    def sample(name: str, label_pairs: Sequence[tuple[str, str]], value: int) -> str:
        if label_pairs:
            return f"{name}{{{labels(label_pairs)}}} {value}"
        return f"{name} {value}"

    def client_pairs(metric: ClientMetrics) -> list[tuple[str, str]]:
        return [
            ("client", metric.client_id),
            ("protocol", metric.protocol),
            ("interface", metric.interface),
            ("path", metric.path_kind),
        ]

    emit(
        f"{prefix}_collector_ok",
        "gauge",
        "Collection run health: 1 when every source was collected successfully, 0 otherwise",
        [f"{prefix}_collector_ok {1 if report.ok else 0}"],
    )
    emit(
        f"{prefix}_collected_timestamp_seconds",
        "gauge",
        "Unix time of the collection run",
        [f"{prefix}_collected_timestamp_seconds {report.collected_at}"],
    )
    emit(
        f"{prefix}_clients_count",
        "gauge",
        "Total number of collected clients",
        [f"{prefix}_clients_count {len(report.clients)}"],
    )
    emit(
        f"{prefix}_clients_online",
        "gauge",
        "Number of clients considered online",
        [f"{prefix}_clients_online {sum(1 for metric in report.clients if metric.online)}"],
    )
    emit(
        f"{prefix}_source_ok",
        "gauge",
        "Source collection health: 1 when the source was collected successfully",
        [
            sample(
                f"{prefix}_source_ok",
                [
                    ("protocol", source.protocol),
                    ("interface", source.interface),
                    ("path", source.path_kind),
                ],
                1 if source.ok else 0,
            )
            for source in report.sources
        ],
    )
    emit(
        f"{prefix}_client_online",
        "gauge",
        "Client is online: handshake or session activity inside the configured window",
        [
            sample(f"{prefix}_client_online", client_pairs(metric), 1 if metric.online else 0)
            for metric in report.clients
        ],
    )
    emit(
        f"{prefix}_client_rx_bytes_total",
        "counter",
        "Bytes received by the gateway from the client",
        [sample(f"{prefix}_client_rx_bytes_total", client_pairs(metric), metric.rx_bytes) for metric in report.clients],
    )
    emit(
        f"{prefix}_client_tx_bytes_total",
        "counter",
        "Bytes sent by the gateway to the client",
        [sample(f"{prefix}_client_tx_bytes_total", client_pairs(metric), metric.tx_bytes) for metric in report.clients],
    )
    emit(
        f"{prefix}_client_active_sessions",
        "gauge",
        "Active sessions reported for the client",
        [
            sample(f"{prefix}_client_active_sessions", client_pairs(metric), metric.active_sessions)
            for metric in report.clients
        ],
    )
    emit(
        f"{prefix}_client_last_seen_timestamp_seconds",
        "gauge",
        "Unix time of the client's last observed activity",
        [
            sample(
                f"{prefix}_client_last_seen_timestamp_seconds",
                client_pairs(metric),
                metric.last_seen,
            )
            for metric in report.clients
            if metric.last_seen is not None
        ],
    )
    emit(
        f"{prefix}_info",
        "gauge",
        "Build information",
        [f'{prefix}_info{{version="{escape_prom_label(__version__)}"}} 1'],
    )
    return "\n".join(lines) + "\n"


def atomic_write(path: Path, content: str, mode: int = 0o644) -> None:
    """Write *content* to *path* atomically.

    A temp file is created in ``path.parent``, flushed, fsync'ed, chmod'ed to
    *mode*, then ``os.replace``d over the target; the directory is fsync'ed
    afterwards. On any error the temp file is removed.
    """
    target = Path(path)
    parent = target.parent
    parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{target.name}.", suffix=".tmp", dir=str(parent))
    tmp_path = Path(tmp_name)
    try:
        try:
            os.fchmod(fd, mode)
            handle = os.fdopen(fd, "w", encoding="utf-8")
            fd = -1
        finally:
            if fd >= 0:
                os.close(fd)
        with handle:
            handle.write(content)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp_path, target)
        with suppress(OSError):
            dir_fd = os.open(str(parent), os.O_RDONLY)
            try:
                os.fsync(dir_fd)
            finally:
                os.close(dir_fd)
    finally:
        with suppress(FileNotFoundError):
            tmp_path.unlink()
