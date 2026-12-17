# Changelog

All notable changes to `fleet-vpn-telemetry` are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project uses [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.1.0] - 2026-12-18

### Added

- Unified per-client VPN telemetry collector (`fleet-vpn-telemetry`) on Python 3.12+ standard library with zero runtime dependencies.
- Collectors for WireGuard (`wg show dump`), AmneziaWG (`awg show dump`), Xray/VLESS (`xray api statsquery` or JSON file), and TrustTunnel (JSON or JSONL stats).
- Canonical client identity mapping (`[sources.clients]`) with automatic SHA-256 anonymization for unknown peers and `direct`/`relay` path separation.
- Fault-isolated multi-source collection so one failing protocol never blocks telemetry from healthy protocols.
- Output renderers for structured JSON (`schema_version = 1`), Prometheus textfile exposition (`--textfile`), and Zabbix Low-Level Discovery (`--format lld`).
- Formal telemetry contract (`SPEC.md`), example TOML configuration, and hardened systemd service/timer templates.
