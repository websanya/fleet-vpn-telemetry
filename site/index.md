# fleet-vpn-telemetry

Zero-dependency Python 3.12+ collector for unified per-client telemetry across WireGuard, AmneziaWG, Xray/VLESS, and TrustTunnel.

- Project page: https://websanya.github.io/fleet-vpn-telemetry/
- Repository: https://github.com/websanya/fleet-vpn-telemetry
- Version: 0.1.0
- License: MIT

## Capabilities

1. Multi-protocol collection with per-source fault isolation.
2. Canonical client identity mapping with SHA-256 anonymization for unknown peers.
3. Explicit `direct` and `relay` path labeling.
4. Single-pass JSON, Zabbix LLD, and Prometheus textfile output.
