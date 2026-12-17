"""Tests for fleet-vpn-telemetry."""

from __future__ import annotations

import json
import re
import stat
import sys
import time
from pathlib import Path

import pytest

from fleet_vpn_telemetry import __version__
from fleet_vpn_telemetry import render as render_module
from fleet_vpn_telemetry.cli import main
from fleet_vpn_telemetry.collectors import (
    ClientMetrics,
    CollectionReport,
    SourceStatus,
    _sanitize_stderr,
    anonymize_id,
    collect_all,
    parse_trusttunnel_stats,
    parse_wg_dump,
    parse_xray_stats,
    run_command,
)
from fleet_vpn_telemetry.config import (
    IFACE_RE,
    METRIC_PREFIX_RE,
    ConfigError,
    SourceConfig,
    TelemetryConfig,
    load_config,
)
from fleet_vpn_telemetry.render import (
    atomic_write,
    escape_prom_label,
    render_json,
    render_lld,
    render_prom,
)

NOW = 1_700_000_000

PUBKEY_A = "pUBk...AAAA="
PUBKEY_B = "pUBk...AA="
PUBKEY_C = "pUBk...CCCC="

WG_DUMP_HEADER = "privkey\t" + PUBKEY_A + "\t51820\t0"


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def write_toml(tmp_path: Path, text: str) -> Path:
    path = tmp_path / "config.toml"
    path.write_text(text, encoding="utf-8")
    return path


def wg_source(**overrides: object) -> SourceConfig:
    kwargs: dict[str, object] = {
        "protocol": "wireguard",
        "interface": "wg0",
        "clients": {PUBKEY_A: "laptop-01", PUBKEY_B: "phone-01"},
    }
    kwargs.update(overrides)
    return SourceConfig(**kwargs)


def make_wg_dump(now: int) -> str:
    rows = [
        WG_DUMP_HEADER,
        f"{PUBKEY_A}\t\toff\t10.0.0.2/32\t{now - 30}\t1000\t2000\t25",
        f"{PUBKEY_B}\t\toff\t10.0.0.3/32\t{now - 300}\t300\t400\t25",
        f"{PUBKEY_C}\t\toff\t10.0.0.4/32\t0\t50\t60\t25",
    ]
    return "\n".join(rows) + "\n"


def tt_source(stats_file: Path = Path("/run/tt.json"), **overrides: object) -> SourceConfig:
    kwargs: dict[str, object] = {"protocol": "trusttunnel", "interface": "tt0", "stats_file": stats_file}
    kwargs.update(overrides)
    return SourceConfig(**kwargs)


def tt_toml(stats_file: Path) -> str:
    return (
        "[[sources]]\n"
        'protocol = "trusttunnel"\n'
        'interface = "tt0"\n'
        f'stats_file = "{stats_file}"\n'
        "[sources.clients]\n"
        '"alice@tt" = "alice-01"\n'
    )


def write_tt_stats(tmp_path: Path, last_seen_offset: int = -5) -> Path:
    stats = tmp_path / "tt.json"
    stats.write_text(
        json.dumps(
            {
                "clients": [
                    {
                        "client": "alice@tt",
                        "rx_bytes": 10,
                        "tx_bytes": 20,
                        "last_seen": int(time.time()) + last_seen_offset,
                        "active_sessions": 1,
                    }
                ]
            }
        ),
        encoding="utf-8",
    )
    return stats


def sample_report() -> CollectionReport:
    source = SourceStatus(
        protocol="wireguard",
        interface="wg0",
        path_kind="relay",
        ok=True,
        client_count=1,
        online_count=1,
        error=None,
    )
    client = ClientMetrics(
        client_id="laptop-01",
        protocol="wireguard",
        interface="wg0",
        path_kind="relay",
        online=True,
        rx_bytes=1000,
        tx_bytes=2000,
        last_seen=NOW,
        active_sessions=1,
        known=True,
    )
    return CollectionReport(collected_at=NOW + 60, sources=(source,), clients=(client,))


# ---------------------------------------------------------------------------
# load_config / SourceConfig / TelemetryConfig validation
# ---------------------------------------------------------------------------


def test_load_config_minimal_wireguard(tmp_path: Path) -> None:
    path = write_toml(tmp_path, '[[sources]]\nprotocol = "wireguard"\ninterface = "wg0"\n')
    config = load_config(path)
    assert len(config.sources) == 1
    source = config.sources[0]
    assert source.protocol == "wireguard"
    assert source.interface == "wg0"
    assert source.binary == "wg"
    assert source.path_kind == "relay"
    assert source.online_window_seconds == 180
    assert source.clients == {}
    assert config.timeout_seconds == 15
    assert config.metric_prefix == "vpn_telemetry"
    assert config.include_unknown is True


def test_load_config_all_four_protocols(tmp_path: Path) -> None:
    toml = (
        '[[sources]]\nprotocol = "wireguard"\ninterface = "wg0"\n'
        "\n"
        '[[sources]]\nprotocol = "amneziawg"\ninterface = "awg0"\n'
        "\n"
        '[[sources]]\nprotocol = "vless"\ninterface = "xray0"\napi_server = "127.0.0.1:10085"\n'
        "\n"
        '[[sources]]\nprotocol = "trusttunnel"\ninterface = "tt0"\nstats_file = "/run/tt.json"\n'
    )
    config = load_config(write_toml(tmp_path, toml))
    assert [s.protocol for s in config.sources] == ["wireguard", "amneziawg", "vless", "trusttunnel"]
    assert config.sources[0].binary == "wg"
    assert config.sources[1].binary == "awg"
    assert config.sources[2].binary == "xray"
    assert config.sources[3].binary is None
    assert config.sources[2].api_server == "127.0.0.1:10085"
    assert config.sources[3].stats_file == Path("/run/tt.json")


def test_load_config_explicit_binary_and_path_kind(tmp_path: Path) -> None:
    toml = '[[sources]]\nprotocol = "wireguard"\ninterface = "wg0"\nbinary = "/usr/sbin/wg"\npath_kind = "direct"\n'
    config = load_config(write_toml(tmp_path, toml))
    assert config.sources[0].binary == "/usr/sbin/wg"
    assert config.sources[0].path_kind == "direct"


def test_load_config_clients_mapping(tmp_path: Path) -> None:
    toml = (
        '[[sources]]\nprotocol = "wireguard"\ninterface = "wg0"\n'
        "[sources.clients]\n"
        f'"{PUBKEY_A}" = "laptop-01"\n'
        f'"{PUBKEY_B}" = "phone-01"\n'
    )
    config = load_config(write_toml(tmp_path, toml))
    assert config.sources[0].clients == {PUBKEY_A: "laptop-01", PUBKEY_B: "phone-01"}


def test_load_config_custom_top_level_values(tmp_path: Path) -> None:
    toml = (
        "timeout_seconds = 30\n"
        'metric_prefix = "vpn:edge"\n'
        "include_unknown = false\n"
        '[[sources]]\nprotocol = "wireguard"\ninterface = "wg0"\nonline_window_seconds = 60\n'
    )
    config = load_config(write_toml(tmp_path, toml))
    assert config.timeout_seconds == 30
    assert config.metric_prefix == "vpn:edge"
    assert config.include_unknown is False
    assert config.sources[0].online_window_seconds == 60


def test_load_config_rejects_unknown_top_level_key(tmp_path: Path) -> None:
    toml = 'bogus_key = 1\n[[sources]]\nprotocol = "wireguard"\ninterface = "wg0"\n'
    with pytest.raises(ConfigError, match="unknown top-level keys"):
        load_config(write_toml(tmp_path, toml))


def test_load_config_rejects_unknown_source_key(tmp_path: Path) -> None:
    toml = '[[sources]]\nprotocol = "wireguard"\ninterface = "wg0"\nbogus = 1\n'
    with pytest.raises(ConfigError, match="unknown keys"):
        load_config(write_toml(tmp_path, toml))


def test_load_config_rejects_relative_stats_file(tmp_path: Path) -> None:
    toml = '[[sources]]\nprotocol = "trusttunnel"\ninterface = "tt0"\nstats_file = "relative/tt.json"\n'
    with pytest.raises(ConfigError, match="absolute path"):
        load_config(write_toml(tmp_path, toml))


def test_load_config_rejects_dotdot_stats_file(tmp_path: Path) -> None:
    toml = '[[sources]]\nprotocol = "trusttunnel"\ninterface = "tt0"\nstats_file = "/run/../etc/tt.json"\n'
    with pytest.raises(ConfigError, match=r"\.\."):
        load_config(write_toml(tmp_path, toml))


def test_load_config_rejects_metric_prefix_newline(tmp_path: Path) -> None:
    toml = 'metric_prefix = "vpn\\ntelemetry"\n[[sources]]\nprotocol = "wireguard"\ninterface = "wg0"\n'
    with pytest.raises(ConfigError, match="metric_prefix"):
        load_config(write_toml(tmp_path, toml))


@pytest.mark.parametrize("prefix", ["vpn telemetry", "", "-x", "9prefix"])
def test_load_config_rejects_bad_metric_prefixes(tmp_path: Path, prefix: str) -> None:
    toml = f'metric_prefix = {json.dumps(prefix)}\n[[sources]]\nprotocol = "wireguard"\ninterface = "wg0"\n'
    with pytest.raises(ConfigError, match="metric_prefix"):
        load_config(write_toml(tmp_path, toml))


def test_load_config_rejects_bool_as_timeout(tmp_path: Path) -> None:
    toml = 'timeout_seconds = true\n[[sources]]\nprotocol = "wireguard"\ninterface = "wg0"\n'
    with pytest.raises(ConfigError, match="timeout_seconds"):
        load_config(write_toml(tmp_path, toml))


def test_load_config_rejects_int_as_include_unknown(tmp_path: Path) -> None:
    toml = 'include_unknown = 1\n[[sources]]\nprotocol = "wireguard"\ninterface = "wg0"\n'
    with pytest.raises(ConfigError, match="include_unknown"):
        load_config(write_toml(tmp_path, toml))


def test_load_config_rejects_missing_sources(tmp_path: Path) -> None:
    with pytest.raises(ConfigError, match="sources"):
        load_config(write_toml(tmp_path, "timeout_seconds = 5\n"))


def test_load_config_rejects_empty_sources_array(tmp_path: Path) -> None:
    with pytest.raises(ConfigError, match="at least one"):
        load_config(write_toml(tmp_path, "sources = []\n"))


def test_load_config_rejects_sources_not_a_list(tmp_path: Path) -> None:
    with pytest.raises(ConfigError, match="array of tables"):
        load_config(write_toml(tmp_path, 'sources = "wg0"\n'))


def test_load_config_rejects_negative_online_window(tmp_path: Path) -> None:
    toml = '[[sources]]\nprotocol = "wireguard"\ninterface = "wg0"\nonline_window_seconds = -5\n'
    with pytest.raises(ConfigError, match="online_window_seconds"):
        load_config(write_toml(tmp_path, toml))


def test_load_config_rejects_zero_timeout(tmp_path: Path) -> None:
    toml = 'timeout_seconds = 0\n[[sources]]\nprotocol = "wireguard"\ninterface = "wg0"\n'
    with pytest.raises(ConfigError, match="timeout_seconds"):
        load_config(write_toml(tmp_path, toml))


def test_load_config_rejects_bad_interface(tmp_path: Path) -> None:
    toml = '[[sources]]\nprotocol = "wireguard"\ninterface = "wg 0"\n'
    with pytest.raises(ConfigError, match="interface"):
        load_config(write_toml(tmp_path, toml))


def test_load_config_rejects_unknown_protocol(tmp_path: Path) -> None:
    toml = '[[sources]]\nprotocol = "openvpn"\ninterface = "wg0"\n'
    with pytest.raises(ConfigError, match="protocol"):
        load_config(write_toml(tmp_path, toml))


def test_load_config_missing_file(tmp_path: Path) -> None:
    with pytest.raises(ConfigError, match="cannot read config file"):
        load_config(tmp_path / "nope.toml")


def test_load_config_invalid_toml(tmp_path: Path) -> None:
    with pytest.raises(ConfigError, match="invalid TOML"):
        load_config(write_toml(tmp_path, "[[sources]\n"))


def test_load_config_vless_requires_api_or_stats(tmp_path: Path) -> None:
    toml = '[[sources]]\nprotocol = "vless"\ninterface = "xray0"\n'
    with pytest.raises(ConfigError, match="api_server or stats_file"):
        load_config(write_toml(tmp_path, toml))


def test_load_config_api_server_only_for_vless(tmp_path: Path) -> None:
    toml = '[[sources]]\nprotocol = "wireguard"\ninterface = "wg0"\napi_server = "127.0.0.1:1"\n'
    with pytest.raises(ConfigError, match="api_server"):
        load_config(write_toml(tmp_path, toml))


def test_load_config_stats_file_only_for_vless_trusttunnel(tmp_path: Path) -> None:
    toml = '[[sources]]\nprotocol = "wireguard"\ninterface = "wg0"\nstats_file = "/run/x.json"\n'
    with pytest.raises(ConfigError, match="stats_file"):
        load_config(write_toml(tmp_path, toml))


def test_source_config_defaults() -> None:
    source = SourceConfig(protocol="wireguard", interface="wg0")
    assert source.binary == "wg"
    assert source.path_kind == "relay"
    assert source.online_window_seconds == 180
    assert source.clients == {}


def test_source_config_amneziawg_default_binary() -> None:
    assert SourceConfig(protocol="amneziawg", interface="awg0").binary == "awg"


def test_source_config_trusttunnel_has_no_binary() -> None:
    source = SourceConfig(protocol="trusttunnel", interface="tt0", stats_file=Path("/run/tt.json"))
    assert source.binary is None


def test_source_config_trusttunnel_requires_stats_file() -> None:
    with pytest.raises(ConfigError, match="stats_file"):
        SourceConfig(protocol="trusttunnel", interface="tt0")


def test_source_config_rejects_binary_for_trusttunnel() -> None:
    with pytest.raises(ConfigError, match="binary"):
        SourceConfig(protocol="trusttunnel", interface="tt0", stats_file=Path("/run/tt.json"), binary="tt")


@pytest.mark.parametrize("iface", ["wg0", "wg-0", "wg_0", "wg.0", "A1"])
def test_iface_accepts_valid_forms(iface: str) -> None:
    assert IFACE_RE.match(iface)
    source = SourceConfig(protocol="wireguard", interface=iface)
    assert source.interface == iface


@pytest.mark.parametrize("iface", ["wg 0", "wg\n0", "wg/0", "wg#0", "x" * 33])
def test_iface_rejects_invalid_forms_negative(iface: str) -> None:
    assert not IFACE_RE.match(iface)
    with pytest.raises(ConfigError):
        SourceConfig(protocol="wireguard", interface=iface)


@pytest.mark.parametrize("prefix", ["vpn_telemetry", "vpn:telemetry:x", "a_b:0", "V2"])
def test_metric_prefix_valid_forms(prefix: str) -> None:
    config = TelemetryConfig(sources=(wg_source(),), metric_prefix=prefix)
    assert config.metric_prefix == prefix
    assert METRIC_PREFIX_RE.match(prefix)


def test_telemetry_config_rejects_empty_sources() -> None:
    with pytest.raises(ConfigError, match="at least one"):
        TelemetryConfig(sources=())


def test_telemetry_config_rejects_bad_prefix() -> None:
    with pytest.raises(ConfigError, match="metric_prefix"):
        TelemetryConfig(sources=(wg_source(),), metric_prefix="bad prefix")


def test_telemetry_config_rejects_bool_timeout() -> None:
    with pytest.raises(ConfigError, match="timeout_seconds"):
        TelemetryConfig(sources=(wg_source(),), timeout_seconds=True)  # type: ignore[arg-type]


# ---------------------------------------------------------------------------
# parse_wg_dump
# ---------------------------------------------------------------------------


def test_parse_wg_dump_known_and_unknown() -> None:
    source = wg_source()
    metrics = parse_wg_dump(make_wg_dump(NOW), source, NOW, include_unknown=True)
    by_id = {m.client_id: m for m in metrics}
    assert set(by_id) == {"laptop-01", "phone-01", anonymize_id(PUBKEY_C)}
    assert by_id["laptop-01"].known is True
    assert by_id["phone-01"].known is True
    assert by_id[anonymize_id(PUBKEY_C)].known is False
    assert by_id["laptop-01"].rx_bytes == 1000
    assert by_id["laptop-01"].tx_bytes == 2000
    assert by_id["laptop-01"].last_seen == NOW - 30
    assert by_id["laptop-01"].online is True
    assert by_id["laptop-01"].active_sessions == 1
    assert by_id["laptop-01"].protocol == "wireguard"
    assert by_id["laptop-01"].interface == "wg0"
    assert by_id["laptop-01"].path_kind == "relay"


def test_parse_wg_dump_include_unknown_false() -> None:
    metrics = parse_wg_dump(make_wg_dump(NOW), wg_source(), NOW, include_unknown=False)
    assert {m.client_id for m in metrics} == {"laptop-01", "phone-01"}
    assert all(m.known for m in metrics)


def test_parse_wg_dump_stale_handshake() -> None:
    metrics = parse_wg_dump(make_wg_dump(NOW), wg_source(), NOW, include_unknown=True)
    phone = next(m for m in metrics if m.client_id == "phone-01")
    assert phone.last_seen == NOW - 300
    assert phone.online is False
    assert phone.active_sessions == 0


def test_parse_wg_dump_zero_handshake() -> None:
    metrics = parse_wg_dump(make_wg_dump(NOW), wg_source(), NOW, include_unknown=True)
    unknown = next(m for m in metrics if m.known is False)
    assert unknown.last_seen is None
    assert unknown.online is False
    assert unknown.active_sessions == 0


def test_parse_wg_dump_future_handshake_guard() -> None:
    dump = WG_DUMP_HEADER + f"\n{PUBKEY_A}\t\toff\t10.0.0.2/32\t{NOW + 500}\t1\t2\t25\n"
    metrics = parse_wg_dump(dump, wg_source(), NOW, include_unknown=True)
    assert len(metrics) == 1
    assert metrics[0].online is False
    assert metrics[0].active_sessions == 0


def test_parse_wg_dump_window_boundaries() -> None:
    source = wg_source(online_window_seconds=180)
    exact = WG_DUMP_HEADER + f"\n{PUBKEY_A}\t\toff\t10.0.0.2/32\t{NOW - 180}\t1\t2\t25\n"
    metrics = parse_wg_dump(exact, source, NOW, include_unknown=True)
    assert metrics[0].online is True
    over = WG_DUMP_HEADER + f"\n{PUBKEY_A}\t\toff\t10.0.0.2/32\t{NOW - 181}\t1\t2\t25\n"
    metrics = parse_wg_dump(over, source, NOW, include_unknown=True)
    assert metrics[0].online is False


def test_parse_wg_dump_skips_malformed_rows() -> None:
    dump = (
        WG_DUMP_HEADER + "\n"
        "short\trow\n"
        f"{PUBKEY_B}\t\toff\t10.0.0.3/32\tnotanint\t300\t400\t25\n"
        f"{PUBKEY_A}\t\toff\t10.0.0.2/32\t{NOW - 10}\t1000\t2000\t25\n"
    )
    metrics = parse_wg_dump(dump, wg_source(), NOW, include_unknown=True)
    assert [m.client_id for m in metrics] == ["laptop-01"]


def test_parse_wg_dump_amneziawg_protocol_label() -> None:
    source = wg_source(protocol="amneziawg", interface="awg0", path_kind="direct")
    metrics = parse_wg_dump(make_wg_dump(NOW), source, NOW, include_unknown=True)
    assert all(m.protocol == "amneziawg" and m.interface == "awg0" for m in metrics)
    assert metrics[0].path_kind == "direct"


def test_parse_wg_dump_empty_output() -> None:
    assert parse_wg_dump("", wg_source(), NOW, include_unknown=True) == []


def test_parse_wg_dump_interface_line_only() -> None:
    assert parse_wg_dump(WG_DUMP_HEADER + "\n", wg_source(), NOW, include_unknown=True) == []


# ---------------------------------------------------------------------------
# parse_xray_stats
# ---------------------------------------------------------------------------


def xray_source(**overrides: object) -> SourceConfig:
    kwargs: dict[str, object] = {
        "protocol": "vless",
        "interface": "xray0",
        "api_server": "127.0.0.1:10085",
        "clients": {"alice": "alice-01", "bob@example.invalid": "bob-01"},
    }
    kwargs.update(overrides)
    return SourceConfig(**kwargs)


def test_parse_xray_stats_uplink_downlink() -> None:
    payload = json.dumps(
        {
            "stat": [
                {"name": "user>>>alice>>>traffic>>>uplink", "value": "1234"},
                {"name": "user>>>alice>>>traffic>>>downlink", "value": 5678},
            ]
        }
    )
    metrics = parse_xray_stats(payload, xray_source(), NOW, include_unknown=True)
    assert len(metrics) == 1
    alice = metrics[0]
    assert alice.client_id == "alice-01"
    assert alice.known is True
    assert alice.rx_bytes == 1234
    assert alice.tx_bytes == 5678
    assert alice.online is True
    assert alice.active_sessions == 1
    assert alice.last_seen is None
    assert alice.protocol == "vless"


def test_parse_xray_stats_unknown_client_anonymized() -> None:
    payload = json.dumps({"stat": [{"name": "user>>>carol>>>traffic>>>uplink", "value": 7}]})
    metrics = parse_xray_stats(payload, xray_source(), NOW, include_unknown=True)
    assert len(metrics) == 1
    assert metrics[0].client_id == anonymize_id("carol")
    assert metrics[0].known is False


def test_parse_xray_stats_include_unknown_false() -> None:
    payload = json.dumps(
        {
            "stat": [
                {"name": "user>>>alice>>>traffic>>>uplink", "value": 1},
                {"name": "user>>>carol>>>traffic>>>uplink", "value": 1},
            ]
        }
    )
    metrics = parse_xray_stats(payload, xray_source(), NOW, include_unknown=False)
    assert [m.client_id for m in metrics] == ["alice-01"]


def test_parse_xray_stats_missing_stat_key() -> None:
    assert parse_xray_stats('{"other": 1}', xray_source(), NOW, include_unknown=True) == []


def test_parse_xray_stats_null_stat() -> None:
    assert parse_xray_stats('{"stat": null}', xray_source(), NOW, include_unknown=True) == []


def test_parse_xray_stats_empty_stat_list() -> None:
    assert parse_xray_stats('{"stat": []}', xray_source(), NOW, include_unknown=True) == []


def test_parse_xray_stats_empty_stdout() -> None:
    assert parse_xray_stats("", xray_source(), NOW, include_unknown=True) == []


def test_parse_xray_stats_invalid_json() -> None:
    with pytest.raises(ValueError, match="invalid JSON"):
        parse_xray_stats("{not json", xray_source(), NOW, include_unknown=True)


def test_parse_xray_stats_zero_traffic_is_offline() -> None:
    payload = json.dumps(
        {
            "stat": [
                {"name": "user>>>alice>>>traffic>>>uplink", "value": 0},
                {"name": "user>>>alice>>>traffic>>>downlink", "value": 0},
            ]
        }
    )
    metrics = parse_xray_stats(payload, xray_source(), NOW, include_unknown=True)
    assert metrics[0].online is False
    assert metrics[0].active_sessions == 0


def test_parse_xray_stats_aggregates_multiple_entries() -> None:
    payload = json.dumps(
        {
            "stat": [
                {"name": "user>>>alice>>>traffic>>>uplink", "value": 100},
                {"name": "user>>>alice>>>traffic>>>uplink", "value": "50"},
                {"name": "user>>>bob@example.invalid>>>traffic>>>downlink", "value": 25},
            ]
        }
    )
    metrics = {m.client_id: m for m in parse_xray_stats(payload, xray_source(), NOW, True)}
    assert metrics["alice-01"].rx_bytes == 150
    assert metrics["bob-01"].tx_bytes == 25


def test_parse_xray_stats_bool_value_rejected() -> None:
    payload = json.dumps({"stat": [{"name": "user>>>alice>>>traffic>>>uplink", "value": True}]})
    with pytest.raises(ValueError, match="boolean"):
        parse_xray_stats(payload, xray_source(), NOW, include_unknown=True)


def test_parse_xray_stats_skips_foreign_stat_names() -> None:
    payload = json.dumps(
        {
            "stat": [
                {"name": "server>>>other>>>traffic>>>uplink", "value": 9},
                {"name": "user>>>alice>>>time>>>uplink", "value": 9},
                {"name": "user>>>alice>>>traffic>>>uplink", "value": 3},
            ]
        }
    )
    metrics = parse_xray_stats(payload, xray_source(), NOW, include_unknown=True)
    assert len(metrics) == 1
    assert metrics[0].rx_bytes == 3


# ---------------------------------------------------------------------------
# parse_trusttunnel_stats
# ---------------------------------------------------------------------------


def test_parse_trusttunnel_json_object() -> None:
    raw = json.dumps(
        {
            "clients": [
                {
                    "client": "alice@tt",
                    "rx_bytes": 100,
                    "tx_bytes": 200,
                    "last_seen": NOW - 10,
                    "active_sessions": 2,
                }
            ]
        }
    )
    metrics = parse_trusttunnel_stats(raw, tt_source(clients={"alice@tt": "alice-01"}), NOW, True)
    assert len(metrics) == 1
    alice = metrics[0]
    assert alice.client_id == "alice-01"
    assert alice.known is True
    assert alice.rx_bytes == 100
    assert alice.tx_bytes == 200
    assert alice.last_seen == NOW - 10
    assert alice.active_sessions == 2
    assert alice.online is True


def test_parse_trusttunnel_jsonl_aggregates_events() -> None:
    raw = "\n".join(
        json.dumps(event)
        for event in [
            {"client": "alice@tt", "rx_bytes": 10, "tx_bytes": 20, "timestamp": NOW - 50, "active_sessions": 1},
            {"client": "alice@tt", "rx_bytes": 5, "tx_bytes": 5, "timestamp": NOW - 5, "active_sessions": 1},
            {"client": "bob@tt", "rx_bytes": 1, "tx_bytes": 2, "last_seen": NOW - 1},
        ]
    )
    metrics = {m.client_id: m for m in parse_trusttunnel_stats(raw, tt_source(), NOW, True)}
    alice = metrics[anonymize_id("alice@tt")]
    assert alice.known is False
    assert alice.rx_bytes == 15
    assert alice.tx_bytes == 25
    assert alice.active_sessions == 2
    assert alice.last_seen == NOW - 5
    assert alice.online is True
    bob = metrics[anonymize_id("bob@tt")]
    assert bob.rx_bytes == 1
    assert bob.last_seen == NOW - 1


def test_parse_trusttunnel_username_alias() -> None:
    raw = json.dumps({"clients": [{"username": "alice@tt", "rx_bytes": 3, "last_seen": NOW}]})
    metrics = parse_trusttunnel_stats(raw, tt_source(clients={"alice@tt": "alice-01"}), NOW, True)
    assert metrics[0].client_id == "alice-01"
    assert metrics[0].rx_bytes == 3


def test_parse_trusttunnel_online_window_stale() -> None:
    raw = json.dumps({"clients": [{"client": "alice@tt", "last_seen": NOW - 1000, "active_sessions": 1}]})
    source = tt_source(online_window_seconds=180)
    metrics = parse_trusttunnel_stats(raw, source, NOW, True)
    assert metrics[0].online is False


def test_parse_trusttunnel_sessions_online_without_last_seen() -> None:
    raw = json.dumps({"clients": [{"client": "alice@tt", "active_sessions": 2}]})
    metrics = parse_trusttunnel_stats(raw, tt_source(), NOW, True)
    assert metrics[0].online is True
    assert metrics[0].last_seen is None
    raw = json.dumps({"clients": [{"client": "alice@tt", "active_sessions": 0}]})
    metrics = parse_trusttunnel_stats(raw, tt_source(), NOW, True)
    assert metrics[0].online is False


def test_parse_trusttunnel_include_unknown_false() -> None:
    raw = json.dumps({"clients": [{"client": "alice@tt"}, {"client": "carol@tt"}]})
    metrics = parse_trusttunnel_stats(raw, tt_source(clients={"alice@tt": "alice-01"}), NOW, False)
    assert [m.client_id for m in metrics] == ["alice-01"]


def test_parse_trusttunnel_invalid_jsonl_middle_line() -> None:
    raw = '{"client": "a"}\n{broken\n{"client": "b"}\n'
    with pytest.raises(ValueError, match="invalid JSON on line 2"):
        parse_trusttunnel_stats(raw, tt_source(), NOW, True)


def test_parse_trusttunnel_truncated_last_line_skipped() -> None:
    raw = '{"client": "a", "rx_bytes": 10}\n{"client": "b", "rx_b'
    metrics = parse_trusttunnel_stats(raw, tt_source(clients={"a": "alice"}), NOW, True)
    assert len(metrics) == 1
    assert metrics[0].client_id == "alice"
    assert metrics[0].rx_bytes == 10


def test_parse_trusttunnel_empty() -> None:
    assert parse_trusttunnel_stats("", tt_source(), NOW, True) == []
    assert parse_trusttunnel_stats("  \n ", tt_source(), NOW, True) == []


def test_parse_trusttunnel_entries_without_client_skipped() -> None:
    raw = json.dumps({"clients": [{"rx_bytes": 5}, {"client": "alice@tt", "rx_bytes": 1}]})
    metrics = parse_trusttunnel_stats(raw, tt_source(), NOW, True)
    assert len(metrics) == 1


# ---------------------------------------------------------------------------
# collect_all
# ---------------------------------------------------------------------------


def test_collect_all_isolates_source_failure(tmp_path: Path) -> None:
    stats = write_tt_stats(tmp_path)
    config = TelemetryConfig(
        sources=(
            wg_source(binary="wg"),
            tt_source(stats_file=stats, clients={"alice@tt": "alice-01"}),
        )
    )

    def fake_runner(argv: list[str], timeout: int) -> str:
        if argv[0] == "wg":
            raise RuntimeError("wg died:\n  multiple   lines")
        raise AssertionError("trusttunnel must not run commands")

    report = collect_all(config, now_s=NOW, runner=fake_runner)
    assert report.ok is False
    wg_status, tt_status = report.sources
    assert wg_status.ok is False
    assert wg_status.error is not None
    assert "\n" not in wg_status.error
    assert "wg died: multiple lines" in wg_status.error
    assert tt_status.ok is True
    assert tt_status.client_count == 1
    assert len(report.clients) == 1


def test_collect_all_sorts_clients(tmp_path: Path) -> None:
    stats_file = tmp_path / "tt.json"
    stats_file.write_text(
        json.dumps({"clients": [{"client": "alice@tt", "last_seen": NOW, "rx_bytes": 1}]}),
        encoding="utf-8",
    )
    config = TelemetryConfig(
        sources=(
            wg_source(interface="wg0", clients={PUBKEY_B: "bob"}),
            wg_source(interface="wg1", clients={PUBKEY_A: "amy"}),
            tt_source(stats_file=stats_file, clients={"alice@tt": "alice-01"}),
        ),
        include_unknown=False,
    )

    def fake_runner(argv: list[str], timeout: int) -> str:
        if argv[2] == "wg0":
            return make_wg_dump(NOW)
        return WG_DUMP_HEADER + f"\n{PUBKEY_A}\t\toff\t10.0.0.9/32\t{NOW - 5}\t1\t2\t25\n"

    report = collect_all(config, now_s=NOW, runner=fake_runner)
    order = [(m.protocol, m.interface, m.client_id) for m in report.clients]
    assert order == sorted(order)
    assert order == [
        ("trusttunnel", "tt0", "alice-01"),
        ("wireguard", "wg0", "bob"),
        ("wireguard", "wg1", "amy"),
    ]


def test_collect_all_runner_receives_argv_and_timeout() -> None:
    config = TelemetryConfig(sources=(wg_source(),), timeout_seconds=7)
    calls: list[tuple[list[str], int]] = []

    def fake_runner(argv: list[str], timeout: int) -> str:
        calls.append((list(argv), timeout))
        return make_wg_dump(NOW)

    collect_all(config, now_s=NOW, runner=fake_runner)
    assert calls == [(["wg", "show", "wg0", "dump"], 7)]


def test_collect_all_amneziawg_argv() -> None:
    config = TelemetryConfig(sources=(wg_source(protocol="amneziawg", interface="awg0"),))
    calls: list[list[str]] = []

    def fake_runner(argv: list[str], timeout: int) -> str:
        calls.append(list(argv))
        return make_wg_dump(NOW)

    collect_all(config, now_s=NOW, runner=fake_runner)
    assert calls == [["awg", "show", "awg0", "dump"]]


def test_collect_all_vless_live_api() -> None:
    config = TelemetryConfig(sources=(xray_source(),))
    calls: list[list[str]] = []

    def fake_runner(argv: list[str], timeout: int) -> str:
        calls.append(list(argv))
        return json.dumps({"stat": [{"name": "user>>>alice>>>traffic>>>uplink", "value": 5}]})

    report = collect_all(config, now_s=NOW, runner=fake_runner)
    assert calls == [["xray", "api", "statsquery", "--pattern", "user>>>", "--server=127.0.0.1:10085"]]
    assert report.ok is True
    assert report.clients[0].client_id == "alice-01"


def test_collect_all_vless_offline_stats_file(tmp_path: Path) -> None:
    stats = tmp_path / "xray.json"
    stats.write_text(
        json.dumps({"stat": [{"name": "user>>>alice>>>traffic>>>downlink", "value": 42}]}),
        encoding="utf-8",
    )
    config = TelemetryConfig(sources=(xray_source(api_server=None, binary=None, stats_file=stats),))

    def never(argv: list[str], timeout: int) -> str:
        raise AssertionError("offline mode must not run commands")

    report = collect_all(config, now_s=NOW, runner=never)
    assert report.ok is True
    assert report.clients[0].tx_bytes == 42


def test_collect_all_now_s_default() -> None:
    config = TelemetryConfig(sources=(tt_source(stats_file=Path("/run/none.json")),))

    def never(argv: list[str], timeout: int) -> str:
        raise AssertionError("must not run")

    report = collect_all(config, runner=never)
    assert abs(report.collected_at - int(time.time())) <= 5


def test_collect_all_error_sanitized() -> None:
    config = TelemetryConfig(sources=(wg_source(),))
    long_message = "x" * 250 + "\n" + "y" * 250

    def fake_runner(argv: list[str], timeout: int) -> str:
        raise RuntimeError(long_message)

    report = collect_all(config, now_s=NOW, runner=fake_runner)
    error = report.sources[0].error
    assert error is not None
    assert len(error) <= 300
    assert "\n" not in error
    assert error.endswith("...")


# ---------------------------------------------------------------------------
# run_command / anonymize_id / models
# ---------------------------------------------------------------------------


def test_run_command_stdout() -> None:
    out = run_command([sys.executable, "-c", "print('hello')"], 30)
    assert out == "hello\n"


def test_run_command_nonzero_exit() -> None:
    argv = [sys.executable, "-c", "import sys; sys.stderr.write('bad stuff\\n'); sys.exit(3)"]
    with pytest.raises(RuntimeError, match="exited with code 3"):
        run_command(argv, 30)


def test_run_command_timeout() -> None:
    argv = [sys.executable, "-c", "import time; time.sleep(30)"]
    with pytest.raises(RuntimeError, match="timed out"):
        run_command(argv, 1)


def test_run_command_missing_binary() -> None:
    with pytest.raises(RuntimeError, match="could not be started"):
        run_command(["fleet-vpn-telemetry-definitely-missing"], 5)


def test_sanitize_stderr_collapses_and_truncates() -> None:
    text = "line1\n   line2\ttab\n" + "y" * 400
    out = _sanitize_stderr(text)
    assert "\n" not in out
    assert "\t" not in out
    assert len(out) <= 300
    assert out.endswith("...")


def test_anonymize_id_format() -> None:
    result = anonymize_id("secret-pubkey")
    assert re.fullmatch(r"unknown-[0-9a-f]{12}", result)


def test_anonymize_id_deterministic() -> None:
    assert anonymize_id("abc") == anonymize_id("abc")


def test_anonymize_id_differs_per_input() -> None:
    assert anonymize_id("abc") != anonymize_id("abd")


def test_anonymize_id_does_not_leak_raw() -> None:
    raw = "sup3r-s3cret-pubkey"
    result = anonymize_id(raw)
    assert raw not in result
    assert "s3cret" not in result


def test_client_metrics_to_dict() -> None:
    client = ClientMetrics(
        client_id="c1",
        protocol="wireguard",
        interface="wg0",
        path_kind="relay",
        online=True,
        rx_bytes=1,
        tx_bytes=2,
        last_seen=None,
        active_sessions=0,
        known=True,
    )
    assert client.to_dict() == {
        "client_id": "c1",
        "protocol": "wireguard",
        "interface": "wg0",
        "path_kind": "relay",
        "online": True,
        "rx_bytes": 1,
        "tx_bytes": 2,
        "last_seen": None,
        "active_sessions": 0,
        "known": True,
    }


def test_source_status_to_dict() -> None:
    status = SourceStatus(
        protocol="vless",
        interface="xray0",
        path_kind="direct",
        ok=False,
        client_count=0,
        online_count=0,
        error="boom",
    )
    assert status.to_dict() == {
        "protocol": "vless",
        "interface": "xray0",
        "path_kind": "direct",
        "ok": False,
        "client_count": 0,
        "online_count": 0,
        "error": "boom",
    }


def test_collection_report_ok_derivation() -> None:
    ok_source = SourceStatus(
        protocol="wireguard",
        interface="wg0",
        path_kind="relay",
        ok=True,
        client_count=0,
        online_count=0,
        error=None,
    )
    bad_source = SourceStatus(
        protocol="wireguard",
        interface="wg1",
        path_kind="relay",
        ok=False,
        client_count=0,
        online_count=0,
        error="boom",
    )
    assert CollectionReport(sources=(ok_source,)).ok is True
    assert CollectionReport(sources=(ok_source, bad_source)).ok is False
    assert CollectionReport(sources=()).ok is True


def test_collection_report_to_dict() -> None:
    report = sample_report()
    data = report.to_dict()
    assert data["schema_version"] == 1
    assert data["ok"] is True
    assert data["collected_at"] == NOW + 60
    assert len(data["sources"]) == 1
    assert len(data["clients"]) == 1


# ---------------------------------------------------------------------------
# render_json / render_lld
# ---------------------------------------------------------------------------


def test_render_json_golden() -> None:
    report = sample_report()
    expected = {
        "schema_version": 1,
        "ok": True,
        "collected_at": NOW + 60,
        "sources": [
            {
                "protocol": "wireguard",
                "interface": "wg0",
                "path_kind": "relay",
                "ok": True,
                "client_count": 1,
                "online_count": 1,
                "error": None,
            }
        ],
        "clients": [
            {
                "client_id": "laptop-01",
                "protocol": "wireguard",
                "interface": "wg0",
                "path_kind": "relay",
                "online": True,
                "rx_bytes": 1000,
                "tx_bytes": 2000,
                "last_seen": NOW,
                "active_sessions": 1,
                "known": True,
            }
        ],
    }
    assert json.loads(render_json(report)) == expected
    assert render_json(report) == json.dumps(expected, ensure_ascii=False, indent=2) + "\n"


def test_render_json_compact_golden() -> None:
    report = sample_report()
    rendered = render_json(report, compact=True)
    assert "\n" not in rendered
    assert rendered == json.dumps(report.to_dict(), ensure_ascii=False, separators=(",", ":"))


def test_render_json_roundtrip() -> None:
    report = sample_report()
    assert json.loads(render_json(report, compact=True)) == report.to_dict()


def test_render_lld_golden() -> None:
    report = sample_report()
    expected = {
        "data": [
            {
                "{#CLIENT}": "laptop-01",
                "{#PROTOCOL}": "wireguard",
                "{#INTERFACE}": "wg0",
                "{#PATH}": "relay",
            }
        ]
    }
    assert json.loads(render_lld(report)) == expected
    assert render_lld(report) == json.dumps(expected, ensure_ascii=False, indent=2) + "\n"


def test_render_lld_empty_clients() -> None:
    report = CollectionReport(collected_at=NOW, sources=(), clients=())
    assert json.loads(render_lld(report)) == {"data": []}


# ---------------------------------------------------------------------------
# render_prom
# ---------------------------------------------------------------------------

_PROM_GOLDEN_LINES = [
    "# HELP vpn_telemetry_collector_ok Collection run health: 1 when every source was collected successfully, 0 otherwise",  # noqa: E501
    "# TYPE vpn_telemetry_collector_ok gauge",
    "vpn_telemetry_collector_ok 1",
    "# HELP vpn_telemetry_collected_timestamp_seconds Unix time of the collection run",
    "# TYPE vpn_telemetry_collected_timestamp_seconds gauge",
    "vpn_telemetry_collected_timestamp_seconds 1700000060",
    "# HELP vpn_telemetry_clients_count Total number of collected clients",
    "# TYPE vpn_telemetry_clients_count gauge",
    "vpn_telemetry_clients_count 1",
    "# HELP vpn_telemetry_clients_online Number of clients considered online",
    "# TYPE vpn_telemetry_clients_online gauge",
    "vpn_telemetry_clients_online 1",
    "# HELP vpn_telemetry_source_ok Source collection health: 1 when the source was collected successfully",
    "# TYPE vpn_telemetry_source_ok gauge",
    'vpn_telemetry_source_ok{protocol="wireguard",interface="wg0",path="relay"} 1',
    "# HELP vpn_telemetry_client_online Client is online: handshake or session activity inside the configured window",
    "# TYPE vpn_telemetry_client_online gauge",
    'vpn_telemetry_client_online{client="laptop-01",protocol="wireguard",interface="wg0",path="relay"} 1',
    "# HELP vpn_telemetry_client_rx_bytes_total Bytes received by the gateway from the client",
    "# TYPE vpn_telemetry_client_rx_bytes_total counter",
    'vpn_telemetry_client_rx_bytes_total{client="laptop-01",protocol="wireguard",interface="wg0",path="relay"} 1000',
    "# HELP vpn_telemetry_client_tx_bytes_total Bytes sent by the gateway to the client",
    "# TYPE vpn_telemetry_client_tx_bytes_total counter",
    'vpn_telemetry_client_tx_bytes_total{client="laptop-01",protocol="wireguard",interface="wg0",path="relay"} 2000',
    "# HELP vpn_telemetry_client_active_sessions Active sessions reported for the client",
    "# TYPE vpn_telemetry_client_active_sessions gauge",
    'vpn_telemetry_client_active_sessions{client="laptop-01",protocol="wireguard",interface="wg0",path="relay"} 1',
    "# HELP vpn_telemetry_client_last_seen_timestamp_seconds Unix time of the client's last observed activity",
    "# TYPE vpn_telemetry_client_last_seen_timestamp_seconds gauge",
    'vpn_telemetry_client_last_seen_timestamp_seconds{client="laptop-01",protocol="wireguard",interface="wg0",path="relay"} 1700000000',  # noqa: E501
    "# HELP vpn_telemetry_info Build information",
    "# TYPE vpn_telemetry_info gauge",
    'vpn_telemetry_info{version="0.1.0"} 1',
]
PROM_GOLDEN = "\n".join(_PROM_GOLDEN_LINES) + "\n"


def test_render_prom_golden() -> None:
    assert render_prom(sample_report()) == PROM_GOLDEN


def test_render_prom_counter_vs_gauge() -> None:
    prom = render_prom(sample_report())
    assert "# TYPE vpn_telemetry_client_rx_bytes_total counter" in prom
    assert "# TYPE vpn_telemetry_client_tx_bytes_total counter" in prom
    assert "# TYPE vpn_telemetry_client_online gauge" in prom
    assert "# TYPE vpn_telemetry_client_active_sessions gauge" in prom
    assert "# TYPE vpn_telemetry_client_last_seen_timestamp_seconds gauge" in prom
    assert "# TYPE vpn_telemetry_collector_ok gauge" in prom


def test_render_prom_label_escaping() -> None:
    client = ClientMetrics(
        client_id='we"ird\\path\nname',
        protocol="wireguard",
        interface="wg0",
        path_kind="relay",
        online=False,
        rx_bytes=0,
        tx_bytes=0,
        last_seen=None,
        active_sessions=0,
        known=False,
    )
    report = CollectionReport(collected_at=NOW, sources=(), clients=(client,))
    prom = render_prom(report)
    assert 'client="we\\"ird\\\\path\\nname"' in prom


def test_escape_prom_label_basics() -> None:
    assert escape_prom_label("plain") == "plain"
    assert escape_prom_label('a"b') == 'a\\"b'
    assert escape_prom_label("a\\b") == "a\\\\b"
    assert escape_prom_label("a\nb") == "a\\nb"
    assert escape_prom_label("a\rb") == "ab"


def test_render_prom_no_clients_omits_client_families() -> None:
    report = CollectionReport(collected_at=NOW, sources=(), clients=())
    prom = render_prom(report)
    assert "vpn_telemetry_client_online" not in prom
    assert "vpn_telemetry_client_rx_bytes_total" not in prom
    assert "vpn_telemetry_collector_ok 1" in prom
    assert "vpn_telemetry_clients_count 0" in prom


def test_render_prom_info_metric() -> None:
    prom = render_prom(sample_report())
    assert f'version="{__version__}"' in prom
    assert "vpn_telemetry_info" in prom


def test_render_prom_custom_prefix() -> None:
    prom = render_prom(sample_report(), prefix="edge:vpn")
    assert "edge:vpn_collector_ok 1" in prom
    assert "edge:vpn_client_rx_bytes_total" in prom


def test_render_prom_invalid_prefix() -> None:
    with pytest.raises(ValueError, match="invalid metric prefix"):
        render_prom(sample_report(), prefix="bad prefix")


def test_render_prom_last_seen_omitted_when_none() -> None:
    client = ClientMetrics(
        client_id="c1",
        protocol="vless",
        interface="xray0",
        path_kind="relay",
        online=True,
        rx_bytes=1,
        tx_bytes=1,
        last_seen=None,
        active_sessions=1,
        known=True,
    )
    report = CollectionReport(collected_at=NOW, sources=(), clients=(client,))
    prom = render_prom(report)
    assert "client_last_seen_timestamp_seconds" not in prom
    assert "client_online" in prom


def test_render_prom_source_ok_zero() -> None:
    status = SourceStatus(
        protocol="wireguard",
        interface="wg0",
        path_kind="relay",
        ok=False,
        client_count=0,
        online_count=0,
        error="boom",
    )
    report = CollectionReport(collected_at=NOW, sources=(status,), clients=())
    prom = render_prom(report)
    assert 'vpn_telemetry_source_ok{protocol="wireguard",interface="wg0",path="relay"} 0' in prom
    assert "vpn_telemetry_collector_ok 0" in prom


# ---------------------------------------------------------------------------
# atomic_write
# ---------------------------------------------------------------------------


def test_atomic_write_default_mode(tmp_path: Path) -> None:
    target = tmp_path / "out.txt"
    atomic_write(target, "hello")
    assert target.read_text(encoding="utf-8") == "hello"
    assert stat.S_IMODE(target.stat().st_mode) == 0o644


def test_atomic_write_custom_mode(tmp_path: Path) -> None:
    target = tmp_path / "out.txt"
    atomic_write(target, "hello", mode=0o640)
    assert stat.S_IMODE(target.stat().st_mode) == 0o640


def test_atomic_write_replaces_existing(tmp_path: Path) -> None:
    target = tmp_path / "out.txt"
    target.write_text("old", encoding="utf-8")
    atomic_write(target, "new", mode=0o600)
    assert target.read_text(encoding="utf-8") == "new"
    assert stat.S_IMODE(target.stat().st_mode) == 0o600
    assert [p.name for p in tmp_path.iterdir()] == ["out.txt"]


def test_atomic_write_creates_parent_dirs(tmp_path: Path) -> None:
    target = tmp_path / "a" / "b" / "out.txt"
    atomic_write(target, "x")
    assert target.read_text(encoding="utf-8") == "x"


def test_atomic_write_utf8_content(tmp_path: Path) -> None:
    target = tmp_path / "out.txt"
    # "\u043f\u0440\u0438\u0432\u0435\u0442" = "privet" in Cyrillic, kept as escapes so the
    # test source stays ASCII (RUF001-friendly) while still exercising UTF-8 round-trip.
    atomic_write(target, "\u043f\u0440\u0438\u0432\u0435\u0442 brother")
    assert target.read_text(encoding="utf-8") == "\u043f\u0440\u0438\u0432\u0435\u0442 brother"


def test_atomic_write_cleans_tmp_on_replace_error(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    target = tmp_path / "out.txt"
    target.write_text("old", encoding="utf-8")

    def boom(src: object, dst: object) -> None:
        raise OSError("replace failed")

    monkeypatch.setattr(render_module.os, "replace", boom)
    with pytest.raises(OSError, match="replace failed"):
        atomic_write(target, "new")
    assert target.read_text(encoding="utf-8") == "old"
    assert [p.name for p in tmp_path.iterdir()] == ["out.txt"]


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------


def test_cli_version(capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit) as excinfo:
        main(["--version"])
    assert excinfo.value.code == 0
    assert __version__ in capsys.readouterr().out


def test_cli_exit_code_zero_on_success(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    stats = write_tt_stats(tmp_path)
    config = write_toml(tmp_path, tt_toml(stats))
    rc = main(["--config", str(config)])
    assert rc == 0
    out = capsys.readouterr().out
    data = json.loads(out)
    assert data["ok"] is True
    assert data["clients"][0]["client_id"] == "alice-01"
    assert data["clients"][0]["known"] is True
    assert data["clients"][0]["online"] is True


def test_cli_exit_code_one_on_partial_failure(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    stats = write_tt_stats(tmp_path)
    toml = (
        '[[sources]]\nprotocol = "wireguard"\ninterface = "wg0"\n'
        'binary = "fleet-vpn-telemetry-missing-binary"\n'
        "\n" + tt_toml(stats)
    )
    config = write_toml(tmp_path, toml)
    rc = main(["--config", str(config)])
    assert rc == 1
    data = json.loads(capsys.readouterr().out)
    assert data["ok"] is False
    wg_status, tt_status = data["sources"]
    assert wg_status["ok"] is False
    assert wg_status["error"]
    assert tt_status["ok"] is True


def test_cli_exit_code_two_bad_config(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    config = write_toml(tmp_path, 'bogus = 1\n[[sources]]\nprotocol = "wireguard"\ninterface = "wg0"\n')
    rc = main(["--config", str(config)])
    assert rc == 2
    assert "unknown top-level keys" in capsys.readouterr().err


def test_cli_exit_code_two_missing_config(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    rc = main(["--config", str(tmp_path / "nope.toml")])
    assert rc == 2
    assert "cannot read config file" in capsys.readouterr().err


def test_cli_bad_format_choice(tmp_path: Path) -> None:
    stats = write_tt_stats(tmp_path)
    config = write_toml(tmp_path, tt_toml(stats))
    with pytest.raises(SystemExit) as excinfo:
        main(["--config", str(config), "--format", "xml"])
    assert excinfo.value.code == 2


def test_cli_output_and_textfile_together(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    stats = write_tt_stats(tmp_path)
    config = write_toml(tmp_path, tt_toml(stats))
    output = tmp_path / "result.json"
    textfile = tmp_path / "telemetry.prom"
    rc = main(["--config", str(config), "--output", str(output), "--textfile", str(textfile)])
    assert rc == 0
    capsys.readouterr()
    assert json.loads(output.read_text(encoding="utf-8"))["ok"] is True
    assert stat.S_IMODE(output.stat().st_mode) == 0o640
    prom = textfile.read_text(encoding="utf-8")
    assert "vpn_telemetry_collector_ok 1" in prom
    assert stat.S_IMODE(textfile.stat().st_mode) == 0o644


def test_cli_textfile_written_even_when_output_fails(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    stats = write_tt_stats(tmp_path)
    config = write_toml(tmp_path, tt_toml(stats))
    textfile = tmp_path / "telemetry.prom"
    # An existing directory cannot be replaced by a file -> --output write fails.
    rc = main(["--config", str(config), "--output", str(tmp_path), "--textfile", str(textfile)])
    assert rc == 2
    capsys.readouterr()
    prom = textfile.read_text(encoding="utf-8")
    assert "vpn_telemetry_collector_ok 1" in prom


def test_cli_textfile_fallback_collector_ok_zero(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    config = write_toml(tmp_path, 'bogus = 1\n[[sources]]\nprotocol = "wireguard"\ninterface = "wg0"\n')
    textfile = tmp_path / "telemetry.prom"
    rc = main(["--config", str(config), "--textfile", str(textfile)])
    assert rc == 2
    capsys.readouterr()
    prom = textfile.read_text(encoding="utf-8")
    assert "vpn_telemetry_collector_ok 0" in prom


def test_cli_format_lld(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    stats = write_tt_stats(tmp_path)
    config = write_toml(tmp_path, tt_toml(stats))
    rc = main(["--config", str(config), "--format", "lld"])
    assert rc == 0
    data = json.loads(capsys.readouterr().out)
    assert data["data"][0]["{#CLIENT}"] == "alice-01"
    assert data["data"][0]["{#PROTOCOL}"] == "trusttunnel"


def test_cli_format_prom(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    stats = write_tt_stats(tmp_path)
    config = write_toml(tmp_path, tt_toml(stats))
    rc = main(["--config", str(config), "--format", "prom"])
    assert rc == 0
    prom = capsys.readouterr().out
    assert "# TYPE vpn_telemetry_client_rx_bytes_total counter" in prom


def test_cli_compact_json(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    stats = write_tt_stats(tmp_path)
    config = write_toml(tmp_path, tt_toml(stats))
    rc = main(["--config", str(config), "--compact"])
    assert rc == 0
    out = capsys.readouterr().out
    assert "\n" not in out
    assert json.loads(out)["ok"] is True


def test_cli_format_prom_to_output(tmp_path: Path) -> None:
    stats = write_tt_stats(tmp_path)
    config = write_toml(tmp_path, tt_toml(stats))
    output = tmp_path / "result.prom"
    rc = main(["--config", str(config), "--format", "prom", "--output", str(output)])
    assert rc == 0
    assert "# TYPE vpn_telemetry_collector_ok gauge" in output.read_text(encoding="utf-8")


def test_p0_merge_duplicate_mapped_clients_in_wg() -> None:
    dump = (
        "priv\tpub\t51820\toff\n"
        f"keyA\t(none)\t1.2.3.4:1\t10.0.0.2/32\t{NOW - 10}\t100\t200\t25\n"
        f"keyB\t(none)\t1.2.3.5:1\t10.0.0.3/32\t{NOW - 5}\t300\t400\t25\n"
    )
    src = SourceConfig(protocol="wireguard", interface="wg0", clients={"keyA": "alice", "keyB": "alice"})
    metrics = parse_wg_dump(dump, src, NOW, True)
    assert len(metrics) == 1
    assert metrics[0].client_id == "alice"
    assert metrics[0].rx_bytes == 400
    assert metrics[0].tx_bytes == 600
    assert metrics[0].active_sessions == 2
    assert metrics[0].last_seen == NOW - 5


def test_p0_config_rejects_duplicate_protocol_interface() -> None:
    s1 = SourceConfig(protocol="wireguard", interface="wg0")
    s2 = SourceConfig(protocol="wireguard", interface="wg0")
    with pytest.raises(ConfigError, match="duplicate source"):
        TelemetryConfig(sources=(s1, s2))


def test_p0_xray_omitted_zero_value_defaults_to_zero() -> None:
    raw = json.dumps({"stat": [{"name": "user>>>alice>>>traffic>>>uplink"}]})
    src = SourceConfig(
        protocol="vless", interface="xray-main", api_server="127.0.0.1:10085", clients={"alice": "alice"}
    )
    metrics = parse_xray_stats(raw, src, NOW, True)
    assert len(metrics) == 1
    assert metrics[0].rx_bytes == 0
    assert metrics[0].tx_bytes == 0
    assert metrics[0].online is False


def test_p2_config_rejects_leading_dash_interface_and_bad_api_server() -> None:
    with pytest.raises(ConfigError, match="interface"):
        SourceConfig(protocol="wireguard", interface="-h")
    with pytest.raises(ConfigError, match="api_server"):
        SourceConfig(protocol="vless", interface="xray-main", api_server="--evil")
