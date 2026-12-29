# fleet-vpn-telemetry

[Русская версия](README.ru.md) | [Project page](https://websanya.github.io/fleet-vpn-telemetry/) | [Telemetry contract (SPEC.md)](SPEC.md)

[![CI](https://github.com/websanya/fleet-vpn-telemetry/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/websanya/fleet-vpn-telemetry/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/websanya/fleet-vpn-telemetry)](https://github.com/websanya/fleet-vpn-telemetry/releases/latest)
[![License: MIT](https://img.shields.io/badge/License-MIT-green)](LICENSE)
[![Python: 3.12+](https://img.shields.io/badge/Python-3.12%2B-3776AB)](pyproject.toml)

A zero-dependency Python 3.12+ collector that normalizes per-client VPN telemetry across WireGuard, AmneziaWG, Xray/VLESS, and TrustTunnel into a single schema.

Multi-protocol gateways usually end up with four incompatible scripts: `wg show` tables, Xray gRPC queries, ad-hoc log parsers, and raw public keys leaking into monitoring labels. `fleet-vpn-telemetry` maps every peer to a logical client name, splits `direct` and `relay` paths, isolates per-source failures, and writes JSON, Zabbix LLD, and Prometheus textfile metrics in one pass.

## Supported sources

1. WireGuard (`wg show <iface> dump`). Parses handshakes, rx/tx counters, and online state within `online_window_seconds`.
2. AmneziaWG (`awg show <iface> dump`). Same dump parser with a dedicated `amneziawg` protocol label.
3. Xray / VLESS (`xray api statsquery --pattern user>>> --server <addr>` or a JSON stats file). Normalizes `uplink` to `rx_bytes` and `downlink` to `tx_bytes`.
4. TrustTunnel (JSON snapshot or JSONL event log). Aggregates per-client `rx_bytes`, `tx_bytes`, `last_seen`, and `active_sessions`.

Unmapped peers never expose raw public keys or usernames in metrics. By default they appear as `unknown-<sha256[:12]>` (`known: false`), or can be dropped with `include_unknown = false`.

## Non-goals

- `fleet-vpn-telemetry` is a read-only telemetry collector. It does not create peers, rotate keys, or reload VPN daemons.
- It does not run an HTTP listener; Prometheus scraping goes through `node_exporter`'s textfile collector, and Zabbix reads the atomic JSON output or `--format lld`.
- Targets Linux gateways with Python 3.12+ and zero third-party runtime dependencies.

## Installation

Install from a release wheel into an isolated virtual environment:

```bash
python3 -m venv /opt/fleet-vpn-telemetry/venv
/opt/fleet-vpn-telemetry/venv/bin/pip install fleet_vpn_telemetry-0.1.0-py3-none-any.whl
```

For local development:

```bash
python3 -m venv .venv
.venv/bin/pip install -e ".[dev]"
make check
```

## Configuration

Copy [`fleet-vpn-telemetry.example.toml`](fleet-vpn-telemetry.example.toml) to `/etc/fleet-vpn-telemetry/config.toml` (`chmod 0640`):

```toml
timeout_seconds = 15
metric_prefix = "vpn_telemetry"
include_unknown = true

[[sources]]
protocol = "wireguard"
interface = "wg0"
path_kind = "direct"
online_window_seconds = 180

[sources.clients]
"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=" = "laptop-01"
```

## Usage

Write structured JSON for Zabbix and Prometheus metrics for `node_exporter` in a single pass:

```bash
fleet-vpn-telemetry \
  --config /etc/fleet-vpn-telemetry/config.toml \
  --format json \
  --output /var/lib/fleet-vpn-telemetry/clients.json \
  --textfile /var/lib/node_exporter/textfile_collector/vpn_telemetry.prom
```

Emit Zabbix Low-Level Discovery JSON:

```bash
fleet-vpn-telemetry --config /etc/fleet-vpn-telemetry/config.toml --format lld
```

Exit codes:

- `0` when all configured sources succeeded
- `1` when one or more sources failed (healthy sources are still written to `--output` and `--textfile`)
- `2` when the TOML config, CLI arguments, or output paths fail

## Systemd integration

Hardened service and 1-minute timer templates live in [`systemd/fleet-vpn-telemetry.service`](systemd/fleet-vpn-telemetry.service) and [`systemd/fleet-vpn-telemetry.timer`](systemd/fleet-vpn-telemetry.timer). The unit grants only `CAP_NET_ADMIN` when querying `wg`/`awg` as an unprivileged user and locks down filesystem writes with `ProtectSystem=strict`.

---

[Support fleet-vpn-telemetry on Boosty](https://boosty.to/websanya)

## License

MIT. See [LICENSE](LICENSE).
