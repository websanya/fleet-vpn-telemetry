"""Configuration loading and strict validation for fleet-vpn-telemetry."""

from __future__ import annotations

import re
import tomllib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

PROTOCOLS: tuple[str, ...] = ("wireguard", "amneziawg", "vless", "trusttunnel")
PATH_KINDS: tuple[str, ...] = ("direct", "relay")

METRIC_PREFIX_RE = re.compile(r"\A[a-zA-Z_:][a-zA-Z0-9_:]*\Z")
IFACE_RE = re.compile(r"\A[a-zA-Z0-9_][a-zA-Z0-9_.-]{0,31}\Z")
API_SERVER_RE = re.compile(r"\A(?:\[[0-9a-fA-F:]+\]|[a-zA-Z0-9._-]+):(\d{1,5})\Z")

DEFAULT_BINARY: dict[str, str] = {
    "wireguard": "wg",
    "amneziawg": "awg",
    "vless": "xray",
}

_TOP_LEVEL_KEYS = frozenset({"timeout_seconds", "metric_prefix", "include_unknown", "sources"})
_SOURCE_KEYS = frozenset(
    {
        "protocol",
        "interface",
        "path_kind",
        "binary",
        "api_server",
        "stats_file",
        "online_window_seconds",
        "clients",
    }
)


class ConfigError(ValueError):
    """Raised when the configuration file is missing, malformed or inconsistent."""


def _check_str(value: Any, where: str) -> str:
    if not isinstance(value, str):
        raise ConfigError(f"{where}: expected a string, got {type(value).__name__}")
    return value


def _check_optional_str(value: Any, where: str) -> str | None:
    if value is None:
        return None
    return _check_str(value, where)


def _check_int(value: Any, where: str, *, minimum: int) -> int:
    # ``bool`` is a subclass of ``int`` in Python, so it must be rejected explicitly.
    if isinstance(value, bool) or not isinstance(value, int):
        raise ConfigError(f"{where}: expected an integer, got {type(value).__name__}")
    if value < minimum:
        raise ConfigError(f"{where}: expected an integer >= {minimum}, got {value}")
    return value


def _check_bool(value: Any, where: str) -> bool:
    if not isinstance(value, bool):
        raise ConfigError(f"{where}: expected a boolean, got {type(value).__name__}")
    return value


def _check_clients(value: Any, where: str) -> dict[str, str]:
    if not isinstance(value, dict):
        raise ConfigError(f"{where}: expected a table, got {type(value).__name__}")
    result: dict[str, str] = {}
    for raw_id, name in value.items():
        if not isinstance(raw_id, str) or not raw_id:
            raise ConfigError(f"{where}: client ids must be non-empty strings")
        if not isinstance(name, str) or not name:
            raise ConfigError(f"{where}: canonical client name must be a non-empty string")
        result[raw_id] = name
    return result


def _normalize_stats_file(value: Any) -> Path:
    if isinstance(value, Path):
        candidate = value
    elif isinstance(value, str):
        if not value:
            raise ConfigError("stats_file must be a non-empty path")
        candidate = Path(value)
    else:
        raise ConfigError(f"stats_file must be a path string, got {type(value).__name__}")
    if not candidate.is_absolute():
        raise ConfigError(f"stats_file must be an absolute path, got {value!r}")
    if ".." in candidate.parts:
        raise ConfigError(f"stats_file must not contain '..' components, got {value!r}")
    return candidate


@dataclass(frozen=True)
class SourceConfig:
    """One VPN source: an interface/endpoint plus its raw-id -> name mapping."""

    protocol: str
    interface: str
    path_kind: str = "relay"
    binary: str | None = None
    api_server: str | None = None
    stats_file: Path | None = None
    online_window_seconds: int = 180
    clients: dict[str, str] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if self.protocol not in PROTOCOLS:
            raise ConfigError(f"protocol must be one of {', '.join(PROTOCOLS)}, got {self.protocol!r}")
        if not IFACE_RE.match(self.interface):
            raise ConfigError(f"interface {self.interface!r} must match {IFACE_RE.pattern}")
        if self.path_kind not in PATH_KINDS:
            raise ConfigError(f"path_kind must be one of {', '.join(PATH_KINDS)}, got {self.path_kind!r}")
        _check_int(self.online_window_seconds, "online_window_seconds", minimum=0)
        if self.binary is not None:
            if not self.binary.strip():
                raise ConfigError("binary must be a non-empty string")
            if self.protocol == "trusttunnel":
                raise ConfigError("binary is not used by trusttunnel sources")
        if self.api_server is not None:
            if self.protocol != "vless":
                raise ConfigError("api_server is only meaningful for vless sources")
            m = API_SERVER_RE.fullmatch(self.api_server.strip())
            if m is None or not (1 <= int(m.group(1)) <= 65535):
                raise ConfigError("api_server must be a valid host:port string")
        if self.stats_file is not None:
            if self.protocol not in ("vless", "trusttunnel"):
                raise ConfigError("stats_file is only meaningful for vless and trusttunnel sources")
            object.__setattr__(self, "stats_file", _normalize_stats_file(self.stats_file))
        if self.binary is None and self.protocol in DEFAULT_BINARY:
            object.__setattr__(self, "binary", DEFAULT_BINARY[self.protocol])
        if self.protocol == "vless" and self.api_server is None and self.stats_file is None:
            raise ConfigError("vless sources require either api_server or stats_file")
        if self.protocol == "trusttunnel" and self.stats_file is None:
            raise ConfigError("trusttunnel sources require stats_file")
        object.__setattr__(self, "clients", _check_clients(self.clients, "clients"))


@dataclass(frozen=True)
class TelemetryConfig:
    """Top-level telemetry collection settings."""

    sources: tuple[SourceConfig, ...]
    timeout_seconds: int = 15
    metric_prefix: str = "vpn_telemetry"
    include_unknown: bool = True

    def __post_init__(self) -> None:
        if len(self.sources) == 0:
            raise ConfigError("at least one [[sources]] entry is required")
        seen_sources: set[tuple[str, str]] = set()
        for source in self.sources:
            if not isinstance(source, SourceConfig):
                raise ConfigError("every source must be a SourceConfig")
            key = (source.protocol, source.interface)
            if key in seen_sources:
                raise ConfigError(f"duplicate source for ({source.protocol}, {source.interface})")
            seen_sources.add(key)
        _check_int(self.timeout_seconds, "timeout_seconds", minimum=1)
        if not METRIC_PREFIX_RE.match(self.metric_prefix):
            raise ConfigError(f"metric_prefix {self.metric_prefix!r} must match {METRIC_PREFIX_RE.pattern}")
        _check_bool(self.include_unknown, "include_unknown")


def load_config(path: Path) -> TelemetryConfig:
    """Parse a TOML config file into a validated :class:`TelemetryConfig`."""
    path = Path(path)
    try:
        raw = path.read_bytes()
    except OSError as exc:
        raise ConfigError(f"cannot read config file {path}: {exc}") from exc
    try:
        data = tomllib.loads(raw.decode("utf-8"))
    except UnicodeDecodeError as exc:
        raise ConfigError(f"config file {path} is not valid UTF-8: {exc}") from exc
    except tomllib.TOMLDecodeError as exc:
        raise ConfigError(f"invalid TOML in {path}: {exc}") from exc
    if not isinstance(data, dict):
        raise ConfigError("config root must be a table")
    unknown = sorted(set(data) - _TOP_LEVEL_KEYS)
    if unknown:
        raise ConfigError(f"unknown top-level keys: {', '.join(unknown)}")
    sources_raw = data.get("sources")
    if sources_raw is None:
        raise ConfigError("config requires a non-empty [[sources]] section")
    if not isinstance(sources_raw, list):
        raise ConfigError(f"sources must be an array of tables, got {type(sources_raw).__name__}")
    sources = tuple(_source_from_toml(item, idx) for idx, item in enumerate(sources_raw))
    if not sources:
        raise ConfigError("config requires at least one [[sources]] entry")
    timeout_seconds = _check_int(data.get("timeout_seconds", 15), "timeout_seconds", minimum=1)
    metric_prefix = data.get("metric_prefix", "vpn_telemetry")
    if not isinstance(metric_prefix, str) or not METRIC_PREFIX_RE.match(metric_prefix):
        raise ConfigError(f"metric_prefix {metric_prefix!r} must match {METRIC_PREFIX_RE.pattern}")
    include_unknown = _check_bool(data.get("include_unknown", True), "include_unknown")
    return TelemetryConfig(
        sources=sources,
        timeout_seconds=timeout_seconds,
        metric_prefix=metric_prefix,
        include_unknown=include_unknown,
    )


def _source_from_toml(raw: Any, idx: int) -> SourceConfig:
    where = f"sources[{idx}]"
    if not isinstance(raw, dict):
        raise ConfigError(f"{where}: expected a table, got {type(raw).__name__}")
    unknown = sorted(set(raw) - _SOURCE_KEYS)
    if unknown:
        raise ConfigError(f"{where}: unknown keys: {', '.join(unknown)}")
    protocol = _check_str(raw.get("protocol"), f"{where}.protocol")
    interface = _check_str(raw.get("interface"), f"{where}.interface")
    path_kind = _check_str(raw.get("path_kind", "relay"), f"{where}.path_kind")
    binary = _check_optional_str(raw.get("binary"), f"{where}.binary")
    api_server = _check_optional_str(raw.get("api_server"), f"{where}.api_server")
    stats_file = raw.get("stats_file")
    if stats_file is not None:
        stats_file = _normalize_stats_file(stats_file)
    online_window_seconds = _check_int(
        raw.get("online_window_seconds", 180), f"{where}.online_window_seconds", minimum=0
    )
    clients = _check_clients(raw.get("clients", {}), f"{where}.clients")
    return SourceConfig(
        protocol=protocol,
        interface=interface,
        path_kind=path_kind,
        binary=binary,
        api_server=api_server,
        stats_file=stats_file,
        online_window_seconds=online_window_seconds,
        clients=clients,
    )
