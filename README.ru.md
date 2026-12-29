# fleet-vpn-telemetry

[English version](README.md) | [Страница проекта](https://websanya.github.io/fleet-vpn-telemetry/ru/) | [Контракт телеметрии (SPEC.md)](SPEC.md)

[![CI](https://github.com/websanya/fleet-vpn-telemetry/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/websanya/fleet-vpn-telemetry/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/websanya/fleet-vpn-telemetry)](https://github.com/websanya/fleet-vpn-telemetry/releases/latest)
[![License: MIT](https://img.shields.io/badge/License-MIT-green)](LICENSE)
[![Python: 3.12+](https://img.shields.io/badge/Python-3.12%2B-3776AB)](pyproject.toml)

Python 3.12+ сборщик без сторонних зависимостей, который приводит поклиентскую телеметрию WireGuard, AmneziaWG, Xray/VLESS и TrustTunnel к единой схеме.

На шлюзах с несколькими VPN-протоколами обычно живет зоопарк из несовместимых скриптов: разбор `wg show`, запросы к gRPC Xray, парсеры логов и сырые публичные ключи в лейблах мониторинга. `fleet-vpn-telemetry` переводит каждого пира в логическое имя клиента, разделяет прямой трафик (`direct`) и релейный (`relay`), изолирует сбои отдельных источников и в один проход пишет JSON, Zabbix LLD и файл метрик Prometheus.

## Поддерживаемые источники

1. WireGuard (`wg show <iface> dump`). Разбирает handshake, счетчики rx/tx и статус онлайн в окне `online_window_seconds`.
2. AmneziaWG (`awg show <iface> dump`). Тот же парсер с отдельным лейблом протокола `amneziawg`.
3. Xray / VLESS (`xray api statsquery --pattern user>>> --server <addr>` или JSON-файл статистики). Переводит `uplink` в `rx_bytes`, а `downlink` в `tx_bytes`.
4. TrustTunnel (JSON-снимок или JSONL-лог событий). Агрегирует `rx_bytes`, `tx_bytes`, `last_seen` и `active_sessions` по каждому клиенту.

Неописанные в конфиге пиры никогда не отдают сырые публичные ключи в метрики. По умолчанию они попадают как `unknown-<sha256[:12]>` (`known: false`), либо полностью отбрасываются при `include_unknown = false`.

## Чего утилита не делает

- Это только сборщик телеметрии в режиме чтения. Он не заводит пиров, не крутит ключи и не перезапускает VPN-демоны.
- Утилита не открывает HTTP-порт. Prometheus забирает метрики через textfile collector `node_exporter`, а Zabbix читает атомарный JSON или `--format lld`.
- Рассчитана на Linux-шлюзы с Python 3.12+ без сторонних runtime-зависимостей.

## Установка

Установка из релизного wheel в отдельное виртуальное окружение:

```bash
python3 -m venv /opt/fleet-vpn-telemetry/venv
/opt/fleet-vpn-telemetry/venv/bin/pip install fleet_vpn_telemetry-0.1.0-py3-none-any.whl
```

Для локальной разработки:

```bash
python3 -m venv .venv
.venv/bin/pip install -e ".[dev]"
make check
```

## Конфигурация

Скопируйте [`fleet-vpn-telemetry.example.toml`](fleet-vpn-telemetry.example.toml) в `/etc/fleet-vpn-telemetry/config.toml` (`chmod 0640`):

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

## Запуск

Запись JSON для Zabbix и метрик Prometheus для `node_exporter` за один проход:

```bash
fleet-vpn-telemetry \
  --config /etc/fleet-vpn-telemetry/config.toml \
  --format json \
  --output /var/lib/fleet-vpn-telemetry/clients.json \
  --textfile /var/lib/node_exporter/textfile_collector/vpn_telemetry.prom
```

Вывод Zabbix Low-Level Discovery:

```bash
fleet-vpn-telemetry --config /etc/fleet-vpn-telemetry/config.toml --format lld
```

Коды возврата:

- `0` если все источники отработали без ошибок
- `1` если один или несколько источников упали (данные от исправных источников при этом все равно записываются)
- `2` при ошибке конфига, аргументов или записи файлов

## Интеграция с systemd

Готовые юниты лежат в [`systemd/fleet-vpn-telemetry.service`](systemd/fleet-vpn-telemetry.service) и [`systemd/fleet-vpn-telemetry.timer`](systemd/fleet-vpn-telemetry.timer). Юнит запускается от непривилегированного пользователя с `CAP_NET_ADMIN` (для `wg`/`awg`) и `ProtectSystem=strict`.

---

[Поддержать разработку fleet-vpn-telemetry на Boosty](https://boosty.to/websanya)

## Лицензия

MIT, см. [LICENSE](LICENSE).
