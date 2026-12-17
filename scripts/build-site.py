#!/usr/bin/env python3
"""Generate and verify static SEO/GEO pages for fleet-vpn-telemetry."""

from __future__ import annotations

import argparse
import html
import json
import pathlib
import sys
from typing import Any

ROOT = pathlib.Path(__file__).resolve().parent.parent
SITE = ROOT / "site"

BASE_URL = "https://websanya.github.io/fleet-vpn-telemetry"
HUB_URL = "https://websanya.github.io/"
REPO_URL = "https://github.com/websanya/fleet-vpn-telemetry"
RELEASE_URL = f"{REPO_URL}/releases"
VERSION = "0.1.0"
LASTMOD = "2026-12-18"

CSP = (
    "default-src 'self'; "
    "img-src 'self' data:; "
    "style-src 'self'; "
    "script-src 'self'; "
    "font-src 'self'; "
    "base-uri 'self'; "
    "form-action 'none';"
)

PERSON_LD: dict[str, Any] = {
    "@type": "Person",
    "@id": "https://websanya.ru/#/schema/person/d2396e7429f1981ab0b746873ae3a117",
    "name": "Alexander Goncharov",
    "alternateName": "websanya",
    "url": "https://websanya.ru",
    "sameAs": [
        "https://github.com/websanya",
        "https://websanya.github.io/",
        "https://t.me/websanya_echo",
    ],
}


def _json_ld(data: dict[str, Any]) -> str:
    raw = json.dumps(data, ensure_ascii=False, indent=2)
    return raw.replace("</", "<\\/")


def _render_page(lang: str) -> str:
    is_ru = lang == "ru"
    prefix = "../" if is_ru else ""
    canonical = f"{BASE_URL}/ru/" if is_ru else f"{BASE_URL}/"
    alt_href = f"{prefix}index.html" if is_ru else "ru/"
    alt_label = "EN" if is_ru else "RU"
    og_image = f"{BASE_URL}/og-image-ru.png" if is_ru else f"{BASE_URL}/og-image.png"
    og_locale = "ru_RU" if is_ru else "en_US"
    og_alt = "en_US" if is_ru else "ru_RU"

    if is_ru:
        title = "fleet-vpn-telemetry · Единая телеметрия WireGuard, AmneziaWG, VLESS и TrustTunnel"
        desc = (
            "Python 3.12+ сборщик без сторонних зависимостей для поклиентского учета "
            "WireGuard, AmneziaWG, Xray/VLESS и TrustTunnel с разделением direct/relay, "
            "JSON, Zabbix LLD и Prometheus textfile."
        )
        skip_text = "Перейти к содержимому"
        hub_label = "Все проекты"
        theme_labels = ("Тема: авто", "Тема: светлая", "Тема: темная")
        eyebrow = f"Python 3.12+ · Stdlib only · v{VERSION}"
        h1 = "Единый учет клиентов VPN по четырем протоколам"
        lead = (
            "Собирает онлайн-статус, трафик rx/tx и активные сессии с WireGuard, "
            "AmneziaWG, Xray/VLESS и TrustTunnel в одну схему. Разделяет прямой и "
            "релейный маршруты, прячет сырые ключи и пишет JSON, Zabbix LLD и Prometheus."
        )
        cta_repo = "Открыть на GitHub"
        cta_release = "Релизы и SHA256"
        meta_items = (
            "4 VPN-протокола",
            "JSON + Zabbix LLD + Prometheus",
            "Анонимизация неизвестных пиров",
            "Лицензия MIT",
        )
        sec_sources = "Поддерживаемые источники"
        sources = (
            (
                "wireguard",
                "WireGuard",
                "Читает wg show <iface> dump, вычисляет онлайн по окну handshake и сопоставляет "
                "публичный ключ с логическим именем клиента.",
            ),
            (
                "amneziawg",
                "AmneziaWG",
                "Тот же разбор dump для awg show <iface> dump с отдельным лейблом amneziawg "
                "и явной пометкой маршрута direct или relay.",
            ),
            (
                "vless",
                "Xray / VLESS",
                "Опрашивает xray api statsquery --pattern user>>> или читает JSON-файл статистики, "
                "нормализуя uplink в rx_bytes и downlink в tx_bytes.",
            ),
            (
                "trusttunnel",
                "TrustTunnel",
                "Разбирает JSON-снимок или JSONL-лог событий, агрегируя счетчики трафика, "
                "время последней активности и число активных сессий.",
            ),
        )
        sec_quick = "Быстрый старт"
        copy_lbl = "Копировать"
        copied_lbl = "Скопировано"
        code_install_title = "Сбор JSON и Prometheus textfile в один проход"
        code_install = (
            "python3 -m venv /opt/fleet-vpn-telemetry/venv\n"
            "/opt/fleet-vpn-telemetry/venv/bin/pip install fleet_vpn_telemetry-0.1.0-py3-none-any.whl\n\n"
            "/opt/fleet-vpn-telemetry/venv/bin/fleet-vpn-telemetry \\\n"
            "  --config /etc/fleet-vpn-telemetry/config.toml \\\n"
            "  --format json \\\n"
            "  --output /var/lib/fleet-vpn-telemetry/clients.json \\\n"
            "  --textfile /var/lib/node_exporter/textfile_collector/vpn_telemetry.prom"
        )
        code_cfg_title = "/etc/fleet-vpn-telemetry/config.toml"
        code_cfg = (
            "timeout_seconds = 15\n"
            'metric_prefix = "vpn_telemetry"\n'
            "include_unknown = true\n\n"
            "[[sources]]\n"
            'protocol = "amneziawg"\n'
            'interface = "awg0"\n'
            'path_kind = "relay"\n'
            "online_window_seconds = 180\n\n"
            "[sources.clients]\n"
            '"CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC=" = "site-east"'
        )
        sec_outputs = "Форматы вывода"
        th_fmt = "Флаг"
        th_target = "Куда идет"
        th_desc = "Что внутри"
        rows = (
            (
                "--format json",
                "stdout / --output (0640)",
                "Полный отчет schema_version=1 со статусами источников и списком клиентов.",
            ),
            (
                "--textfile <path>",
                "node_exporter (0644)",
                "Метрики Prometheus: collector_ok, source_ok, client_online, rx/tx counter, last_seen.",
            ),
            ("--format lld", "Zabbix LLD", 'JSON {"data": [{"{#CLIENT}", "{#PROTOCOL}", "{#INTERFACE}", "{#PATH}"}]}'),
        )
        sec_faq = "Частые вопросы"
        faqs = (
            (
                "Что происходит, если один из VPN-демонов недоступен?",
                "Ошибка изолируется на уровне источника: для него пишется source_ok=0 и текст ошибки, "
                "а клиенты остальных исправных протоколов продолжают собираться штатно.",
            ),
            (
                "Попадают ли публичные ключи WireGuard в Prometheus?",
                "Нет. Описанные пиры получают логическое имя из [sources.clients], а неизвестные "
                "хешируются в unknown-<sha256[:12]> или скрываются через include_unknown = false.",
            ),
            (
                "Зачем разделять path_kind на direct и relay?",
                "Когда один и тот же клиент подключается и напрямую, и через реле, отдельный лейбл "
                "позволяет сравнивать нагрузку и доступность обоих маршрутов на одном графике.",
            ),
        )
        footer_note = "Автор: Александр Гончаров (websanya). Лицензия MIT."
        footer_links = (
            (HUB_URL, "Хаб проектов"),
            (REPO_URL, "GitHub"),
            (f"{BASE_URL}/ru/index.md", "Markdown"),
            (f"{BASE_URL}/llms.txt", "llms.txt"),
        )
    else:
        title = "fleet-vpn-telemetry · Unified WireGuard, AmneziaWG, VLESS, and TrustTunnel telemetry"
        desc = (
            "Zero-dependency Python 3.12+ collector normalizing per-client VPN telemetry across "
            "WireGuard, AmneziaWG, Xray/VLESS, and TrustTunnel with direct/relay path labels, "
            "JSON, Zabbix LLD, and Prometheus textfile outputs."
        )
        skip_text = "Skip to content"
        hub_label = "All projects"
        theme_labels = ("Theme: auto", "Theme: light", "Theme: dark")
        eyebrow = f"Python 3.12+ · Stdlib only · v{VERSION}"
        h1 = "Unified per-client VPN telemetry across four protocols"
        lead = (
            "Collects online state, rx/tx byte counters, and active sessions from WireGuard, "
            "AmneziaWG, Xray/VLESS, and TrustTunnel into one normalized schema. Separates direct "
            "and relay paths, hashes unknown peers, and writes JSON, Zabbix LLD, and Prometheus."
        )
        cta_repo = "View on GitHub"
        cta_release = "Releases & SHA256"
        meta_items = (
            "4 VPN protocols",
            "JSON + Zabbix LLD + Prometheus",
            "No raw keys in metrics",
            "MIT License",
        )
        sec_sources = "Supported sources"
        sources = (
            (
                "wireguard",
                "WireGuard",
                "Parses wg show <iface> dump, evaluates online status against online_window_seconds, "
                "and maps public keys to logical client names.",
            ),
            (
                "amneziawg",
                "AmneziaWG",
                "Runs the same dump parser against awg show <iface> dump with a dedicated amneziawg "
                "protocol label and direct/relay path tagging.",
            ),
            (
                "vless",
                "Xray / VLESS",
                "Queries xray api statsquery --pattern user>>> or reads a JSON stats snapshot, "
                "normalizing uplink to rx_bytes and downlink to tx_bytes.",
            ),
            (
                "trusttunnel",
                "TrustTunnel",
                "Reads JSON snapshots or JSONL event streams, aggregating per-client byte counters, "
                "latest activity timestamps, and active sessions.",
            ),
        )
        sec_quick = "Quick start"
        copy_lbl = "Copy"
        copied_lbl = "Copied"
        code_install_title = "Write JSON and Prometheus textfile in one pass"
        code_install = (
            "python3 -m venv /opt/fleet-vpn-telemetry/venv\n"
            "/opt/fleet-vpn-telemetry/venv/bin/pip install fleet_vpn_telemetry-0.1.0-py3-none-any.whl\n\n"
            "/opt/fleet-vpn-telemetry/venv/bin/fleet-vpn-telemetry \\\n"
            "  --config /etc/fleet-vpn-telemetry/config.toml \\\n"
            "  --format json \\\n"
            "  --output /var/lib/fleet-vpn-telemetry/clients.json \\\n"
            "  --textfile /var/lib/node_exporter/textfile_collector/vpn_telemetry.prom"
        )
        code_cfg_title = "/etc/fleet-vpn-telemetry/config.toml"
        code_cfg = (
            "timeout_seconds = 15\n"
            'metric_prefix = "vpn_telemetry"\n'
            "include_unknown = true\n\n"
            "[[sources]]\n"
            'protocol = "amneziawg"\n'
            'interface = "awg0"\n'
            'path_kind = "relay"\n'
            "online_window_seconds = 180\n\n"
            "[sources.clients]\n"
            '"CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC=" = "site-east"'
        )
        sec_outputs = "Output formats"
        th_fmt = "Flag"
        th_target = "Consumer"
        th_desc = "Payload"
        rows = (
            (
                "--format json",
                "stdout / --output (0640)",
                "Full schema_version=1 report with per-source status and normalized client list.",
            ),
            (
                "--textfile <path>",
                "node_exporter (0644)",
                "Prometheus metrics: collector_ok, source_ok, client_online, rx/tx counters, last_seen.",
            ),
            ("--format lld", "Zabbix LLD", 'JSON {"data": [{"{#CLIENT}", "{#PROTOCOL}", "{#INTERFACE}", "{#PATH}"}]}'),
        )
        sec_faq = "FAQ"
        faqs = (
            (
                "What happens if one VPN daemon fails or times out?",
                "Failures are isolated per source. The failing source emits source_ok=0 with a sanitized "
                "error string, while healthy sources still write complete client telemetry.",
            ),
            (
                "Do raw WireGuard public keys appear in Prometheus labels?",
                "No. Mapped peers use canonical names from [sources.clients], and unmapped peers are "
                "hashed to unknown-<sha256[:12]> or omitted when include_unknown = false.",
            ),
            (
                "Why track path_kind as direct vs relay?",
                "When a client has both direct and relay profiles across protocols, a dedicated path "
                "label lets dashboards compare throughput and uptime side by side.",
            ),
        )
        footer_note = "Built by Alexander Goncharov (websanya). MIT License."
        footer_links = (
            (HUB_URL, "Project hub"),
            (REPO_URL, "GitHub"),
            (f"{BASE_URL}/index.md", "Markdown"),
            (f"{BASE_URL}/llms.txt", "llms.txt"),
        )

    ld_graph: dict[str, Any] = {
        "@context": "https://schema.org",
        "@graph": [
            {
                "@type": "SoftwareApplication",
                "name": "fleet-vpn-telemetry",
                "applicationCategory": "DeveloperApplication",
                "operatingSystem": "Linux",
                "softwareVersion": VERSION,
                "license": "https://opensource.org/licenses/MIT",
                "url": canonical,
                "codeRepository": REPO_URL,
                "description": desc,
                "author": {"@id": PERSON_LD["@id"]},
                "inLanguage": lang,
            },
            PERSON_LD,
            {
                "@type": "BreadcrumbList",
                "itemListElement": [
                    {"@type": "ListItem", "position": 1, "name": "websanya OSS", "item": HUB_URL},
                    {"@type": "ListItem", "position": 2, "name": "fleet-vpn-telemetry", "item": canonical},
                ],
            },
            {
                "@type": "FAQPage",
                "mainEntity": [
                    {
                        "@type": "Question",
                        "name": q,
                        "acceptedAnswer": {"@type": "Answer", "text": a},
                    }
                    for q, a in faqs
                ],
            },
        ],
    }

    sources_html = "\n".join(
        f"""        <article class="card">
          <span class="status-tag">{html.escape(tag)}</span>
          <h3>{html.escape(heading)}</h3>
          <p>{html.escape(body)}</p>
        </article>"""
        for tag, heading, body in sources
    )

    rows_html = "\n".join(
        f"""            <tr>
              <td><code>{html.escape(fmt)}</code></td>
              <td>{html.escape(target)}</td>
              <td>{html.escape(meaning)}</td>
            </tr>"""
        for fmt, target, meaning in rows
    )

    faq_html = "\n".join(
        f"""        <details class="faq">
          <summary>{html.escape(q)}</summary>
          <p>{html.escape(a)}</p>
        </details>"""
        for q, a in faqs
    )

    meta_html = "\n".join(f"        <span>{html.escape(m)}</span>" for m in meta_items)
    footer_links_html = "\n".join(
        f'          <a href="{html.escape(href)}">{html.escape(label)}</a>' for href, label in footer_links
    )

    return f"""<!DOCTYPE html>
<html lang="{lang}">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <meta http-equiv="Content-Security-Policy" content="{CSP}">
  <meta name="referrer" content="no-referrer">
  <meta id="meta-theme-color" name="theme-color" content="#f4ede0">
  <title>{html.escape(title)}</title>
  <meta name="description" content="{html.escape(desc)}">
  <link rel="canonical" href="{canonical}">
  <link rel="alternate" hreflang="en" href="{BASE_URL}/">
  <link rel="alternate" hreflang="ru" href="{BASE_URL}/ru/">
  <link rel="alternate" hreflang="x-default" href="{BASE_URL}/">
  <link rel="icon" href="{prefix}favicon.svg" type="image/svg+xml">
  <link rel="icon" href="{prefix}favicon-48x48.png" sizes="48x48" type="image/png">
  <link rel="apple-touch-icon" href="{prefix}apple-touch-icon.png">
  <link rel="manifest" href="{prefix}site.webmanifest">
  <meta property="og:type" content="website">
  <meta property="og:site_name" content="fleet-vpn-telemetry">
  <meta property="og:title" content="{html.escape(title)}">
  <meta property="og:description" content="{html.escape(desc)}">
  <meta property="og:url" content="{canonical}">
  <meta property="og:image" content="{og_image}">
  <meta property="og:image:width" content="1200">
  <meta property="og:image:height" content="630">
  <meta property="og:locale" content="{og_locale}">
  <meta property="og:locale:alternate" content="{og_alt}">
  <meta name="twitter:card" content="summary_large_image">
  <meta name="twitter:title" content="{html.escape(title)}">
  <meta name="twitter:description" content="{html.escape(desc)}">
  <meta name="twitter:image" content="{og_image}">
  <script src="{prefix}theme-init.js"></script>
  <link rel="stylesheet" href="{prefix}styles.css">
  <script type="application/ld+json">
{_json_ld(ld_graph)}
  </script>
</head>
<body>
  <a class="skip-link" href="#main">{html.escape(skip_text)}</a>
  <header class="topbar">
    <div class="wrap topbar-inner">
      <a class="brand" href="{canonical}">
        <img class="brand-mark" src="{prefix}favicon.svg" alt="" width="28" height="28">
        <span>fleet-vpn-telemetry</span>
      </a>
      <nav class="nav-controls" aria-label="Site navigation">
        <a class="pill-link" href="{HUB_URL}">{html.escape(hub_label)}</a>
        <a class="pill-link" href="{REPO_URL}">GitHub</a>
        <a class="pill-link" href="{alt_href}" hreflang="{alt_label.lower()}">{alt_label}</a>
        <button
          id="theme-toggle"
          class="theme-btn"
          type="button"
          data-label-system="{html.escape(theme_labels[0])}"
          data-label-light="{html.escape(theme_labels[1])}"
          data-label-dark="{html.escape(theme_labels[2])}"
        >{html.escape(theme_labels[0])}</button>
      </nav>
    </div>
  </header>

  <main id="main" class="wrap">
    <div class="hero">
      <p class="eyebrow">{html.escape(eyebrow)}</p>
      <h1>{html.escape(h1)}</h1>
      <p class="lead">{html.escape(lead)}</p>
      <div class="cta-row">
        <a class="btn btn-primary" href="{REPO_URL}">{html.escape(cta_repo)}</a>
        <a class="btn btn-secondary" href="{RELEASE_URL}">{html.escape(cta_release)}</a>
      </div>
      <div class="meta-strip">
{meta_html}
      </div>
    </div>

    <section aria-labelledby="sec-sources">
      <h2 id="sec-sources">{html.escape(sec_sources)}</h2>
      <div class="grid-2">
{sources_html}
      </div>
    </section>

    <section aria-labelledby="sec-quick">
      <h2 id="sec-quick">{html.escape(sec_quick)}</h2>
      <div class="code-card">
        <div class="code-head">
          <span>{html.escape(code_install_title)}</span>
          <button
            class="copy-btn"
            type="button"
            data-copy-target="code-install"
            data-copy-label="{html.escape(copy_lbl)}"
            data-copied-label="{html.escape(copied_lbl)}"
          >{html.escape(copy_lbl)}</button>
        </div>
        <pre><code id="code-install">{html.escape(code_install)}</code></pre>
      </div>
      <div class="code-card">
        <div class="code-head">
          <span>{html.escape(code_cfg_title)}</span>
          <button
            class="copy-btn"
            type="button"
            data-copy-target="code-cfg"
            data-copy-label="{html.escape(copy_lbl)}"
            data-copied-label="{html.escape(copied_lbl)}"
          >{html.escape(copy_lbl)}</button>
        </div>
        <pre><code id="code-cfg">{html.escape(code_cfg)}</code></pre>
      </div>
    </section>

    <section aria-labelledby="sec-outputs">
      <h2 id="sec-outputs">{html.escape(sec_outputs)}</h2>
      <div class="table-wrap">
        <table>
          <thead>
            <tr>
              <th>{html.escape(th_fmt)}</th>
              <th>{html.escape(th_target)}</th>
              <th>{html.escape(th_desc)}</th>
            </tr>
          </thead>
          <tbody>
{rows_html}
          </tbody>
        </table>
      </div>
    </section>

    <section aria-labelledby="sec-faq">
      <h2 id="sec-faq">{html.escape(sec_faq)}</h2>
      <div class="faq-list">
{faq_html}
      </div>
    </section>
  </main>

  <footer>
    <div class="wrap footer-inner">
      <span>{html.escape(footer_note)}</span>
      <div class="footer-links">
{footer_links_html}
      </div>
    </div>
  </footer>
  <script src="{prefix}app.js" defer></script>
</body>
</html>
"""


def _render_404() -> str:
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <meta http-equiv="Content-Security-Policy" content="{CSP}">
  <meta name="robots" content="noindex, follow">
  <meta id="meta-theme-color" name="theme-color" content="#f4ede0">
  <title>404 · fleet-vpn-telemetry</title>
  <link rel="icon" href="/fleet-vpn-telemetry/favicon.svg" type="image/svg+xml">
  <script src="/fleet-vpn-telemetry/theme-init.js"></script>
  <link rel="stylesheet" href="/fleet-vpn-telemetry/styles.css">
</head>
<body>
  <main class="wrap hero">
    <p class="eyebrow">HTTP 404</p>
    <h1>Page not found</h1>
    <p class="lead">The requested path does not exist on this site.</p>
    <div class="cta-row">
      <a class="btn btn-primary" href="/fleet-vpn-telemetry/">English home</a>
      <a class="btn btn-secondary" href="/fleet-vpn-telemetry/ru/">Русская версия</a>
    </div>
  </main>
</body>
</html>
"""


def _render_llms_txt() -> str:
    return f"""# fleet-vpn-telemetry

> Zero-dependency Python 3.12+ collector normalizing per-client VPN telemetry across WireGuard, AmneziaWG, Xray/VLESS, and TrustTunnel.

## Canonical pages

- English overview: {BASE_URL}/
- Russian overview: {BASE_URL}/ru/
- Markdown (EN): {BASE_URL}/index.md
- Markdown (RU): {BASE_URL}/ru/index.md
- Source repository: {REPO_URL}
- Project hub: {HUB_URL}

## Supported sources

- WireGuard (`wg show <iface> dump`)
- AmneziaWG (`awg show <iface> dump`)
- Xray / VLESS (`xray api statsquery --pattern user>>>` or JSON file)
- TrustTunnel (JSON snapshot or JSONL event log)

## Output formats

- Structured JSON (`--format json`, `--output`, `schema_version = 1`)
- Prometheus textfile (`--format prom`, `--textfile`)
- Zabbix Low-Level Discovery (`--format lld`)
"""


def _render_index_md(lang: str) -> str:
    if lang == "ru":
        return f"""# fleet-vpn-telemetry

Python 3.12+ сборщик без сторонних зависимостей для единой поклиентской телеметрии WireGuard, AmneziaWG, Xray/VLESS и TrustTunnel.

- Страница проекта: {BASE_URL}/ru/
- Репозиторий: {REPO_URL}
- Версия: {VERSION}
- Лицензия: MIT

## Возможности

1. Сбор по четырем протоколам с изоляцией сбоев по каждому источнику.
2. Маппинг сырых ключей и логинов в канонические имена клиентов и анонимизация неизвестных пиров.
3. Разделение маршрутов `direct` и `relay`.
4. Вывод в JSON, Zabbix LLD и Prometheus textfile за один запуск.
"""
    return f"""# fleet-vpn-telemetry

Zero-dependency Python 3.12+ collector for unified per-client telemetry across WireGuard, AmneziaWG, Xray/VLESS, and TrustTunnel.

- Project page: {BASE_URL}/
- Repository: {REPO_URL}
- Version: {VERSION}
- License: MIT

## Capabilities

1. Multi-protocol collection with per-source fault isolation.
2. Canonical client identity mapping with SHA-256 anonymization for unknown peers.
3. Explicit `direct` and `relay` path labeling.
4. Single-pass JSON, Zabbix LLD, and Prometheus textfile output.
"""


def _render_sitemap() -> str:
    return f"""<?xml version="1.0" encoding="UTF-8"?>
<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9"
        xmlns:xhtml="http://www.w3.org/1999/xhtml">
  <url>
    <loc>{BASE_URL}/</loc>
    <lastmod>{LASTMOD}</lastmod>
    <xhtml:link rel="alternate" hreflang="en" href="{BASE_URL}/"/>
    <xhtml:link rel="alternate" hreflang="ru" href="{BASE_URL}/ru/"/>
    <xhtml:link rel="alternate" hreflang="x-default" href="{BASE_URL}/"/>
  </url>
  <url>
    <loc>{BASE_URL}/ru/</loc>
    <lastmod>{LASTMOD}</lastmod>
    <xhtml:link rel="alternate" hreflang="en" href="{BASE_URL}/"/>
    <xhtml:link rel="alternate" hreflang="ru" href="{BASE_URL}/ru/"/>
    <xhtml:link rel="alternate" hreflang="x-default" href="{BASE_URL}/"/>
  </url>
</urlset>
"""


def _render_robots() -> str:
    return f"""User-agent: *
Allow: /

Sitemap: {BASE_URL}/sitemap.xml
"""


def build_artifacts() -> dict[pathlib.Path, str]:
    return {
        SITE / "index.html": _render_page("en"),
        SITE / "ru" / "index.html": _render_page("ru"),
        SITE / "404.html": _render_404(),
        SITE / "llms.txt": _render_llms_txt(),
        SITE / "index.md": _render_index_md("en"),
        SITE / "ru" / "index.md": _render_index_md("ru"),
        SITE / "sitemap.xml": _render_sitemap(),
        SITE / "robots.txt": _render_robots(),
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Build or verify fleet-vpn-telemetry static site files.")
    parser.add_argument("--check", action="store_true", help="Fail if generated files differ from disk.")
    args = parser.parse_args(argv)

    artifacts = build_artifacts()
    if args.check:
        mismatches: list[str] = []
        for path, expected in artifacts.items():
            if not path.exists() or path.read_text(encoding="utf-8") != expected:
                mismatches.append(str(path.relative_to(ROOT)))
        if mismatches:
            print("Site artifacts out of date:", ", ".join(mismatches), file=sys.stderr)
            return 1
        print(f"OK: {len(artifacts)} site artifacts match build-site.py")
        return 0

    for path, content in artifacts.items():
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")
    print(f"Built {len(artifacts)} site artifacts")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
