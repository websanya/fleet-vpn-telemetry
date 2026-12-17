# Telemetry contract (schema v1)

This document defines the normalized JSON, Zabbix LLD, and Prometheus textfile schemas emitted by `fleet-vpn-telemetry`.

## Canonical client identity

Each configured source maps raw protocol identifiers (`public_key` for WireGuard/AmneziaWG, `email` for Xray/VLESS, `client` or `username` for TrustTunnel) to a logical `client_id` such as `laptop-01`, `phone-01`, or `site-east`.

If a peer or session is not listed in `[sources.clients]`:

- When `include_unknown = true` (default), `client_id` is set to `unknown-<sha256[:12]>` and `known` is `false`. Raw public keys are never emitted in JSON or Prometheus labels.
- When `include_unknown = false`, unmapped peers are omitted from `clients`.

## Traffic direction convention

Traffic counters are normalized from the VPN gateway perspective:

- `rx_bytes`: bytes received by the gateway from the client (uplink).
- `tx_bytes`: bytes sent by the gateway to the client (downlink).

## JSON report (`--format json`)

```json
{
  "schema_version": 1,
  "ok": true,
  "collected_at": 1765944000,
  "sources": [
    {
      "protocol": "wireguard",
      "interface": "wg0",
      "path_kind": "direct",
      "ok": true,
      "client_count": 2,
      "online_count": 1,
      "error": null
    }
  ],
  "clients": [
    {
      "client_id": "laptop-01",
      "protocol": "wireguard",
      "interface": "wg0",
      "path_kind": "direct",
      "online": true,
      "rx_bytes": 1048576,
      "tx_bytes": 8388608,
      "last_seen": 1765943980,
      "active_sessions": 1,
      "known": true
    }
  ]
}
```

## Zabbix Low-Level Discovery (`--format lld`)

```json
{
  "data": [
    {
      "{#CLIENT}": "laptop-01",
      "{#PROTOCOL}": "wireguard",
      "{#INTERFACE}": "wg0",
      "{#PATH}": "direct"
    }
  ]
}
```

## Prometheus exposition (`--format prom` / `--textfile`)

All metric names use `{prefix}` (default `vpn_telemetry`):

| Metric | Type | Labels | Meaning |
|---|---|---|---|
| `{prefix}_collector_ok` | gauge | none | `1` if all sources succeeded, `0` if any source failed |
| `{prefix}_collected_timestamp_seconds` | gauge | none | Unix time of collection |
| `{prefix}_clients_count` | gauge | none | Total client records emitted |
| `{prefix}_clients_online` | gauge | none | Total clients currently online |
| `{prefix}_source_ok` | gauge | `protocol`, `interface`, `path` | `1` if source succeeded, `0` on error |
| `{prefix}_client_online` | gauge | `client`, `protocol`, `interface`, `path` | `1` if client is online, `0` otherwise |
| `{prefix}_client_rx_bytes_total` | counter | `client`, `protocol`, `interface`, `path` | Cumulative bytes received from client |
| `{prefix}_client_tx_bytes_total` | counter | `client`, `protocol`, `interface`, `path` | Cumulative bytes sent to client |
| `{prefix}_client_active_sessions` | gauge | `client`, `protocol`, `interface`, `path` | Active sessions for client |
| `{prefix}_client_last_seen_timestamp_seconds` | gauge | `client`, `protocol`, `interface`, `path` | Last handshake or activity timestamp (omitted when unknown) |
| `{prefix}_info` | gauge | `version` | Static build version (`1`) |
