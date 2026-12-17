# Security policy

## Supported versions

Security fixes apply to the latest `0.x` release of `fleet-vpn-telemetry`.

## Reporting a vulnerability

Do not open a public GitHub issue for a security vulnerability.

Use GitHub Private Vulnerability Reporting in the repository Security tab (`Report a vulnerability`). If you cannot use that form, send a note through the contact link on https://websanya.ru with the subject `fleet-vpn-telemetry security report`.

Include steps to reproduce, the affected version, and a sanitized configuration snippet. I aim to acknowledge reports within 72 hours and publish a fix once verified.

## Security design notes

- External binaries (`wg`, `awg`, `xray`) are invoked via strict `argv` lists with `shell=False` and an enforced subprocess timeout.
- Unmapped peer public keys or client identifiers are hashed (`unknown-<sha256[:12]>`) before entering JSON or Prometheus labels, preventing raw key exposure in metrics.
- `--output` files are written atomically with mode `0640`; Prometheus `--textfile` files are written atomically with mode `0644` before and independently of `--output`.
- Keep peer mapping configs readable only by the collector user (`0640`).
