# fleet-vpn-telemetry

Python 3.12+ сборщик без сторонних зависимостей для единой поклиентской телеметрии WireGuard, AmneziaWG, Xray/VLESS и TrustTunnel.

- Страница проекта: https://websanya.github.io/fleet-vpn-telemetry/ru/
- Репозиторий: https://github.com/websanya/fleet-vpn-telemetry
- Версия: 0.1.0
- Лицензия: MIT

## Возможности

1. Сбор по четырем протоколам с изоляцией сбоев по каждому источнику.
2. Маппинг сырых ключей и логинов в канонические имена клиентов и анонимизация неизвестных пиров.
3. Разделение маршрутов `direct` и `relay`.
4. Вывод в JSON, Zabbix LLD и Prometheus textfile за один запуск.
