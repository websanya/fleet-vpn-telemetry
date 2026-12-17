"""Collectors: run protocol commands / read stats files and normalize results."""

from __future__ import annotations

import hashlib
import json
import os
import subprocess  # nosec B404
import time
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from typing import Any

from .config import DEFAULT_BINARY, SourceConfig, TelemetryConfig

Runner = Callable[[Sequence[str], int], str]
"""Injectable command runner (list argv + timeout -> stdout). Used by tests."""


@dataclass(frozen=True, kw_only=True)
class ClientMetrics:
    """Normalized per-client telemetry, identical across all protocols."""

    client_id: str
    protocol: str
    interface: str
    path_kind: str
    online: bool
    rx_bytes: int
    tx_bytes: int
    last_seen: int | None
    active_sessions: int
    known: bool

    def to_dict(self) -> dict[str, object]:
        return {
            "client_id": self.client_id,
            "protocol": self.protocol,
            "interface": self.interface,
            "path_kind": self.path_kind,
            "online": self.online,
            "rx_bytes": self.rx_bytes,
            "tx_bytes": self.tx_bytes,
            "last_seen": self.last_seen,
            "active_sessions": self.active_sessions,
            "known": self.known,
        }


@dataclass(frozen=True, kw_only=True)
class SourceStatus:
    """Per-source collection outcome."""

    protocol: str
    interface: str
    path_kind: str
    ok: bool
    client_count: int
    online_count: int
    error: str | None = None

    def to_dict(self) -> dict[str, object]:
        return {
            "protocol": self.protocol,
            "interface": self.interface,
            "path_kind": self.path_kind,
            "ok": self.ok,
            "client_count": self.client_count,
            "online_count": self.online_count,
            "error": self.error,
        }


@dataclass(frozen=True, kw_only=True)
class CollectionReport:
    """Full collection result: per-source statuses plus normalized client metrics.

    ``ok`` is always derived from the source statuses: True when every source
    was collected successfully.
    """

    schema_version: int = 1
    collected_at: int = 0
    sources: tuple[SourceStatus, ...] = ()
    clients: tuple[ClientMetrics, ...] = ()
    ok: bool = True

    def __post_init__(self) -> None:
        object.__setattr__(self, "ok", all(source.ok for source in self.sources))

    def to_dict(self) -> dict[str, object]:
        return {
            "schema_version": self.schema_version,
            "ok": self.ok,
            "collected_at": self.collected_at,
            "sources": [source.to_dict() for source in self.sources],
            "clients": [client.to_dict() for client in self.clients],
        }


def _sanitize_stderr(text: str | None, limit: int = 300) -> str:
    """Collapse whitespace and truncate stderr so errors stay one safe line."""
    if not text:
        return ""
    collapsed = " ".join(text.split())
    if len(collapsed) > limit:
        return collapsed[: limit - 3] + "..."
    return collapsed


def run_command(argv: Sequence[str], timeout: int) -> str:
    """Run *argv* without a shell and return its stdout.

    Raises ``RuntimeError`` on a non-zero exit code, timeout or spawn failure.
    """
    try:
        proc = subprocess.run(  # nosec B603
            list(argv),
            shell=False,
            capture_output=True,
            text=True,
            errors="replace",
            timeout=timeout,
        )
    except subprocess.TimeoutExpired as exc:
        raw = exc.stderr
        raw_text: str | None
        if isinstance(raw, bytes):
            raw_text = raw.decode("utf-8", errors="replace")
        elif isinstance(raw, str):
            raw_text = raw
        else:
            raw_text = None
        stderr = _sanitize_stderr(raw_text)
        suffix = f": {stderr}" if stderr else ""
        raise RuntimeError(f"command timed out after {timeout}s{suffix}") from exc
    except OSError as exc:
        raise RuntimeError(f"command could not be started: {exc}") from exc
    if proc.returncode != 0:
        stderr = _sanitize_stderr(proc.stderr)
        suffix = f": {stderr}" if stderr else ""
        raise RuntimeError(f"command exited with code {proc.returncode}{suffix}")
    return proc.stdout


def anonymize_id(raw_id: str) -> str:
    """Stable pseudonymous id for a raw identifier (public key, email, ...)."""
    digest = hashlib.sha256(raw_id.encode("utf-8")).hexdigest()
    return f"unknown-{digest[:12]}"


def _resolve_client_id(raw_id: str, source: SourceConfig) -> tuple[str, bool]:
    """Map a raw id to ``(client_id, known)`` using the configured [clients] table."""
    name = source.clients.get(raw_id)
    if name:
        return name, True
    return anonymize_id(raw_id), False


_FUTURE_SKEW_TOLERANCE_SECONDS = 5
_MAX_STATS_FILE_BYTES = 32 * 1024 * 1024


def _online_from_last_seen(last_seen: int | None, now_s: int, window: int) -> bool:
    if last_seen is None:
        return False
    age = now_s - last_seen
    return -_FUTURE_SKEW_TOLERANCE_SECONDS <= age <= window


def _merge_client_metrics(items: list[ClientMetrics]) -> list[ClientMetrics]:
    """Aggregate duplicate (protocol, interface, client_id) records inside a source.

    When multiple raw keys/accounts map to the same canonical client_id,
    summing counters prevents duplicate Prometheus series and duplicate Zabbix LLD keys.
    """
    merged: dict[str, ClientMetrics] = {}
    for item in items:
        existing = merged.get(item.client_id)
        if existing is None:
            merged[item.client_id] = item
            continue
        last_seen: int | None
        if existing.last_seen is None:
            last_seen = item.last_seen
        elif item.last_seen is None:
            last_seen = existing.last_seen
        else:
            last_seen = max(existing.last_seen, item.last_seen)
        merged[item.client_id] = ClientMetrics(
            client_id=existing.client_id,
            protocol=existing.protocol,
            interface=existing.interface,
            path_kind=existing.path_kind,
            online=existing.online or item.online,
            rx_bytes=existing.rx_bytes + item.rx_bytes,
            tx_bytes=existing.tx_bytes + item.tx_bytes,
            last_seen=last_seen,
            active_sessions=existing.active_sessions + item.active_sessions,
            known=existing.known or item.known,
        )
    return [merged[k] for k in sorted(merged)]


def parse_wg_dump(stdout: str, source: SourceConfig, now_s: int, include_unknown: bool) -> list[ClientMetrics]:
    """Parse ``wg show <iface> dump`` output (WireGuard and AmneziaWG share it).

    The first line (interface row, 4 columns) is skipped; peer rows need at
    least 8 tab-separated columns: pubkey, psk, endpoint, allowed_ips,
    latest_handshake, rx, tx, persistent_keepalive.
    """
    metrics: list[ClientMetrics] = []
    for line in stdout.splitlines()[1:]:
        if not line.strip():
            continue
        columns = line.split("\t")
        if len(columns) < 8:
            continue
        pubkey = columns[0].strip()
        if not pubkey:
            continue
        try:
            latest_handshake = int(columns[4])
            rx_bytes = int(columns[5])
            tx_bytes = int(columns[6])
        except ValueError:
            continue
        if latest_handshake < 0 or rx_bytes < 0 or tx_bytes < 0:
            continue
        client_id, known = _resolve_client_id(pubkey, source)
        if not known and not include_unknown:
            continue
        last_seen = latest_handshake if latest_handshake > 0 else None
        online = _online_from_last_seen(last_seen, now_s, source.online_window_seconds)
        metrics.append(
            ClientMetrics(
                client_id=client_id,
                protocol=source.protocol,
                interface=source.interface,
                path_kind=source.path_kind,
                online=online,
                rx_bytes=rx_bytes,
                tx_bytes=tx_bytes,
                last_seen=last_seen,
                active_sessions=1 if online else 0,
                known=known,
            )
        )
    return _merge_client_metrics(metrics)


def _coerce_int(value: Any, where: str) -> int:
    """``int | str`` -> ``int``; bools and anything else are rejected."""
    if isinstance(value, bool):
        raise ValueError(f"{where}: expected an integer, got a boolean")
    if isinstance(value, int):
        return value
    if isinstance(value, str):
        try:
            return int(value.strip())
        except ValueError:
            raise ValueError(f"{where}: expected an integer, got {value!r}") from None
    raise ValueError(f"{where}: expected an integer, got {type(value).__name__}")


def parse_xray_stats(stdout: str, source: SourceConfig, now_s: int, include_unknown: bool) -> list[ClientMetrics]:
    """Parse ``xray api statsquery`` JSON output.

    Expects ``{"stat": [{"name": "user>>><client>>>traffic>>>uplink|downlink",
    "value": <int|str>}, ...]}``. ``uplink`` counts as rx (client -> server),
    ``downlink`` as tx (server -> client). An empty or missing ``stat`` list
    yields no clients. Xray stats carry no timestamps, so ``now_s`` is unused
    and a client is online when its total traffic is non-zero.
    """
    text = (stdout or "").strip()
    if not text:
        return []
    try:
        payload = json.loads(text)
    except json.JSONDecodeError as exc:
        raise ValueError(f"xray stats: invalid JSON: {exc}") from exc
    if not isinstance(payload, dict):
        raise ValueError("xray stats: expected a JSON object")
    stat = payload.get("stat")
    if stat is None:
        stat = []
    if not isinstance(stat, list):
        raise ValueError("xray stats: 'stat' must be a list")
    rx: dict[str, int] = {}
    tx: dict[str, int] = {}
    for entry in stat:
        if not isinstance(entry, dict):
            continue
        name = entry.get("name")
        if not isinstance(name, str):
            continue
        parts = name.split(">>>")
        if len(parts) != 4 or parts[0] != "user" or parts[2] != "traffic":
            continue
        direction = parts[3]
        if direction not in ("uplink", "downlink"):
            continue
        raw_id = parts[1]
        if not raw_id:
            continue
        raw_val = entry.get("value")
        # protojson omits "value" when counter is 0
        value = 0 if raw_val is None else _coerce_int(raw_val, "xray stats.value")
        if value < 0:
            raise ValueError("xray stats.value: negative counter is not allowed")
        target = rx if direction == "uplink" else tx
        target[raw_id] = target.get(raw_id, 0) + value
    metrics: list[ClientMetrics] = []
    for raw_id in sorted(set(rx) | set(tx)):
        client_id, known = _resolve_client_id(raw_id, source)
        if not known and not include_unknown:
            continue
        rx_bytes = rx.get(raw_id, 0)
        tx_bytes = tx.get(raw_id, 0)
        online = (rx_bytes + tx_bytes) > 0
        metrics.append(
            ClientMetrics(
                client_id=client_id,
                protocol=source.protocol,
                interface=source.interface,
                path_kind=source.path_kind,
                online=online,
                rx_bytes=rx_bytes,
                tx_bytes=tx_bytes,
                last_seen=None,
                active_sessions=1 if online else 0,
                known=known,
            )
        )
    return _merge_client_metrics(metrics)


def _trusttunnel_entries(text: str) -> list[dict[str, Any]]:
    """Accept a ``{"clients": [...]}`` JSON object, JSON array, or NDJSON/JSONL lines.

    If the final non-empty line in a JSONL stream is truncated JSON (e.g. a
    concurrent writer is mid-append), it is skipped rather than failing the
    entire source.
    """
    try:
        parsed = json.loads(text)
    except json.JSONDecodeError:
        parsed = None
    if isinstance(parsed, dict) and isinstance(parsed.get("clients"), list):
        return [entry for entry in parsed["clients"] if isinstance(entry, dict)]
    if isinstance(parsed, list):
        return [entry for entry in parsed if isinstance(entry, dict)]
    raw_lines = [line.strip() for line in text.splitlines() if line.strip()]
    entries: list[dict[str, Any]] = []
    for idx, line in enumerate(raw_lines):
        lineno = idx + 1
        is_last = idx == len(raw_lines) - 1
        try:
            item = json.loads(line)
        except json.JSONDecodeError as exc:
            if is_last and entries:
                break
            raise ValueError(f"trusttunnel: invalid JSON on line {lineno}: {exc}") from exc
        if not isinstance(item, dict):
            raise ValueError(f"trusttunnel: line {lineno} is not a JSON object")
        entries.append(item)
    return entries


def _trusttunnel_int_field(entry: dict[str, Any], key: str) -> int:
    value = entry.get(key)
    if value is None:
        return 0
    num = _coerce_int(value, f"trusttunnel.{key}")
    if num < 0:
        raise ValueError(f"trusttunnel.{key}: negative value is not allowed")
    return num


def _trusttunnel_last_seen(entry: dict[str, Any]) -> int | None:
    for key in ("last_seen", "timestamp"):
        if key in entry and entry[key] is not None:
            ts = _coerce_int(entry[key], f"trusttunnel.{key}")
            if ts < 0:
                raise ValueError(f"trusttunnel.{key}: negative timestamp is not allowed")
            return ts
    return None


def parse_trusttunnel_stats(raw: str, source: SourceConfig, now_s: int, include_unknown: bool) -> list[ClientMetrics]:
    """Parse TrustTunnel client/session data.

    Accepts either a JSON object ``{"clients": [...]}`` or NDJSON/JSONL (one
    JSON object per line). JSONL events are aggregated per client: rx/tx and
    ``active_sessions`` are summed, ``last_seen`` (or ``timestamp``) takes the
    maximum. A client is online when its last_seen falls inside
    ``online_window_seconds``; without last_seen, active_sessions > 0 counts
    as online.
    """
    text = (raw or "").strip()
    if not text:
        return []
    entries = _trusttunnel_entries(text)
    aggregated: dict[str, dict[str, Any]] = {}
    for entry in entries:
        client = entry.get("client")
        if not isinstance(client, str) or not client:
            client = entry.get("username")
        if not isinstance(client, str) or not client:
            continue
        record = aggregated.setdefault(client, {"rx": 0, "tx": 0, "sessions": 0, "last_seen": None})
        record["rx"] += _trusttunnel_int_field(entry, "rx_bytes")
        record["tx"] += _trusttunnel_int_field(entry, "tx_bytes")
        record["sessions"] += _trusttunnel_int_field(entry, "active_sessions")
        last_seen = _trusttunnel_last_seen(entry)
        previous = record["last_seen"]
        if last_seen is not None and (previous is None or last_seen > previous):
            record["last_seen"] = last_seen
    metrics: list[ClientMetrics] = []
    for client in sorted(aggregated):
        record = aggregated[client]
        client_id, known = _resolve_client_id(client, source)
        if not known and not include_unknown:
            continue
        last_seen = record["last_seen"]
        sessions = record["sessions"]
        if last_seen is not None:
            online = _online_from_last_seen(last_seen, now_s, source.online_window_seconds)
        else:
            online = sessions > 0
        metrics.append(
            ClientMetrics(
                client_id=client_id,
                protocol=source.protocol,
                interface=source.interface,
                path_kind=source.path_kind,
                online=online,
                rx_bytes=record["rx"],
                tx_bytes=record["tx"],
                last_seen=last_seen,
                active_sessions=sessions,
                known=known,
            )
        )
    return _merge_client_metrics(metrics)


def _read_stats_file(source: SourceConfig) -> str:
    stats_file = source.stats_file
    if stats_file is None:  # pragma: no cover - config validation guarantees this
        raise ValueError(f"{source.protocol} source {source.interface!r} has no stats_file")
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(str(stats_file), flags)
    try:
        st = os.fstat(fd)
        if st.st_size > _MAX_STATS_FILE_BYTES:
            raise ValueError(f"stats_file exceeds {_MAX_STATS_FILE_BYTES} bytes limit")
        with os.fdopen(fd, "rb") as handle:
            fd = -1
            data = handle.read(_MAX_STATS_FILE_BYTES + 1)
    finally:
        if fd >= 0:
            os.close(fd)
    if len(data) > _MAX_STATS_FILE_BYTES:
        raise ValueError(f"stats_file exceeds {_MAX_STATS_FILE_BYTES} bytes limit")
    return data.decode("utf-8", errors="replace")


def _collect_source(config: TelemetryConfig, source: SourceConfig, now_s: int, runner: Runner) -> list[ClientMetrics]:
    if source.protocol in ("wireguard", "amneziawg"):
        argv = [source.binary or DEFAULT_BINARY[source.protocol], "show", source.interface, "dump"]
        stdout = runner(list(argv), config.timeout_seconds)
        return parse_wg_dump(stdout, source, now_s, config.include_unknown)
    if source.protocol == "vless":
        if source.api_server is not None:
            argv = [
                source.binary or DEFAULT_BINARY["vless"],
                "api",
                "statsquery",
                "--pattern",
                "user>>>",
                f"--server={source.api_server.strip()}",
            ]
            stdout = runner(list(argv), config.timeout_seconds)
            return parse_xray_stats(stdout, source, now_s, config.include_unknown)
        return parse_xray_stats(_read_stats_file(source), source, now_s, config.include_unknown)
    # trusttunnel: config validation guarantees stats_file is set
    return parse_trusttunnel_stats(_read_stats_file(source), source, now_s, config.include_unknown)


def collect_all(
    config: TelemetryConfig,
    now_s: int | None = None,
    runner: Runner | None = None,
) -> CollectionReport:
    """Collect every configured source.

    A failing source never aborts the run: it is reported as ``ok=False`` with
    a sanitized error while the remaining sources are collected normally. The
    overall ``report.ok`` becomes False as soon as one source fails. Clients
    are sorted by ``(protocol, interface, client_id)``.
    """
    if now_s is None:
        now_s = int(time.time())
    exec_runner: Runner = runner if runner is not None else run_command
    statuses: list[SourceStatus] = []
    clients: list[ClientMetrics] = []
    for source in config.sources:
        try:
            metrics = _collect_source(config, source, now_s, exec_runner)
        except Exception as exc:
            statuses.append(
                SourceStatus(
                    protocol=source.protocol,
                    interface=source.interface,
                    path_kind=source.path_kind,
                    ok=False,
                    client_count=0,
                    online_count=0,
                    error=_sanitize_stderr(str(exc)),
                )
            )
            continue
        statuses.append(
            SourceStatus(
                protocol=source.protocol,
                interface=source.interface,
                path_kind=source.path_kind,
                ok=True,
                client_count=len(metrics),
                online_count=sum(1 for metric in metrics if metric.online),
                error=None,
            )
        )
        clients.extend(metrics)
    clients.sort(key=lambda metric: (metric.protocol, metric.interface, metric.client_id))
    return CollectionReport(
        collected_at=now_s,
        sources=tuple(statuses),
        clients=tuple(clients),
    )
