# A-mikrotik-mcp

Полнофункциональный мульти-роутерный **MCP-шлюз (`mikrotik-mcp-server` 3.0.6, Rust `FROM scratch` Edition)** для **MikroTik RouterOS 7.24+** по протоколам **REST API** (`/rest`) и **Binary API** (`8728`/`8729`), без использования SSH.

- Репозиторий кода и плагинов: [`aligorov/mikrotik-mcp-server`](https://github.com/aligorov/mikrotik-mcp-server)
- Образ: `ghcr.io/aligorov/routeros-aligorov/mikrotik-mcp-server:3.0.6` (`linux/arm64`, `linux/amd64`)
- Образ в App Store: `ghcr.io/aligorov/routeros-aligorov/mikrotik-mcp-server:3` (релизы `3.x`)
- База образа: `FROM scratch` + статический `musl`-бинарник с аллокатором `mimalloc`
- Алиас последней версии: `ghcr.io/aligorov/routeros-aligorov/mikrotik-mcp-server:latest`
- Web-интерфейс доступен по пути `/dashboard` на HTTPS-адресе приложения RouterOS.
- MCP Endpoint (Streamable HTTP) доступен по пути `/mcp` на том же адресе.

## Первый запуск через WinBox

1. В WinBox откройте **Files**, найдите папку `mcp-data` установленного приложения и скачайте `setup-code.txt`. Например, при установке на `usb2` файл находится в `usb2/apps/A-mikrotik-mcp/mcp-data/setup-code.txt`. Откройте его и скопируйте одноразовый код.
2. Откройте `/dashboard` по HTTPS-адресу приложения и вставьте одноразовый код в поле **One-time setup code**. Укажите IP-адрес управления роутером, имя и пароль пользователя RouterOS. Если адрес шлюза по умолчанию в контейнере принадлежит нужному роутеру, можно указать `auto`.
3. Нажмите **Test connection**, затем **Save setup**. Скопируйте выданный Admin Bearer токен. При следующем входе вставьте его в верхнее поле **MCP Bearer Token** и нажмите **Connect**. Этот же токен используется для подключения к `/mcp`.
4. В **Settings & Routers** можно управлять роутерами, токенами и IP-фильтрами.

## Сброс утерянного Admin Bearer-токена

Настроенные роутеры и параметры шлюза в `gateway.db` при сбросе сохраняются:

- **Через WinBox → Files (без shell, подходит для `FROM scratch` на RouterOS `/app`)**: создайте или загрузите пустой файл `reset-admin-token` в папку `mcp-data` приложения (`mcp-data/reset-admin-token`). В течение ~2 секунд (или сразу при открытии `/dashboard`) шлюз удалит триггер и запишет одноразовый код в `reset-code.txt`. Скачайте `reset-code.txt`, откройте `/dashboard` и задайте новый Admin Bearer-токен.
- **Через Docker CLI**: `docker exec -it <container> /mikrotik-mcp-gateway --reset-admin-token` (живой контейнер подхватит новый токен автоматически без перезапуска; `--revoke-other-admins` отключает прочие admin-токены; `--token-stdin` читает токен из stdin).

## Данные и обновление

**Apps → Update** загружает образ, указанный в YAML установленного приложения. Установки с образом `:3` получают релизы `3.x` после их публикации в этот тег. Файлы `release-*.yaml` сохраняют точную версию каждого релиза. [Руководство MikroTik](https://manual.mikrotik.com/docs/containers/apps/#update-restart-and-stop-apps)

Установка с закреплённым образом `:3.0.0`, `:3.0.1`, `:3.0.2`, `:3.0.3`, `:3.0.4`, `:3.0.5` или `:3.0.6` продолжает обновляться из этого тега, пока RouterOS не применит YAML с `:3` из каталога.

Профили роутеров, настройки шлюза и хеши Bearer-токенов сохраняются в `/app/data/gateway.db`. При обновлении сохраните тома `mcp-data` и `mcp-config`. Настроенный шлюз продолжит принимать действующий Admin Bearer токен. Если в `3.0.0` был только автоматически созданный токен и ни одного роутера, после обновления откроется мастер настройки.

Контейнерная сборка из текущих исходников загружает прикладные параметры из `/app/data/gateway.db`. На пустом томе она использует HTTP на порту 3000, путь `/mcp` и мастер начальной настройки. Перед переходом перенесите настройки, заданные только в конфигурации старого контейнера, в SQLite через панель.

Для локальной сборки из исходников используйте следующую команду.

```bash
./apps/mikrotik-mcp/build-image.sh ../mcp_mikrotik --load -t local/mikrotik-mcp:3.0.6
```

## Основные возможности v3.0.6

- **Сброс Admin Bearer-токена при доступе к контейнеру или `mcp-data`**: CLI-команды `--reset-admin-token` / `--reset-token-code` с live reload работающего шлюза через `PRAGMA data_version` и zero-shell триггер `reset-admin-token` → `reset-code.txt` для восстановления через `/dashboard`.

- **56 MCP-инструментов**: полное управление RouterOS 7.24+ через REST API и Binary API, аудит безопасности (0-100), автодискавери, снапшоты и откат, диагностика `/routing/route`, BGP/OSPF и STP/LACP, анализ changelog прошивок, управление `/app` и контейнерами, а также IDS-ремедиация (`mikrotik_ids_remediate`).
- **Гранулярный RBAC (6 ролей)**: наряду с `admin`, `readonly` и `ingest` поддерживаются узкоспециализированные роли `operator` (повседневная настройка сети/VPN/FW без доступа к политикам шлюза, пользователям RouterOS, PKI и AAA), `firewall-admin` (чтение флота + запись только firewall/IDS/incidents/snapshots/sniffer/safe-mode) и `vpn-operator` (чтение флота + запись только WireGuard/PPP/IPsec/ZeroTier/snapshots/sniffer/safe-mode) с автоматическим маскированием секретов для всех не-`admin` ролей и миграцией `gateway.db`.
- **MCP Elicitation и стриминг прогресса (`notifications/progress`)**: интерактивное подтверждение рискованных изменений (`elicitation/create` для `mikrotik_fleet_execute`, `mikrotik_execute_script`, удаления правил firewall/маршрутизации/интерфейсов, действий питания, отзыва токенов и профилей; управляется флагами `elicitationEnabled` и `requireElicitationForRisky` в `/dashboard`) и уведомления о прогрессе долгих операций (`mikrotik_fleet_execute`, `mikrotik_packet_capture`, `mikrotik_export_config`, `mikrotik_security_audit`, `mikrotik_topology_map`, `mikrotik_torch`, `mikrotik_monitor_traffic`, `mikrotik_watch_logs`), включая доставку в `GET /mcp` SSE-поток.
- **Опциональный OpenTelemetry OTLP/HTTP-трейсинг**: встроенный асинхронный экспортёр без внешних SDK-зависимостей (`POST .../v1/traces`) с поддержкой W3C `traceparent` (HTTP-заголовок и `_meta.traceparent`), SSRF-валидацией и настройкой эндпоинта/заголовков прямо в `/dashboard` и `mikrotik_manage_gateway_policy`.
- **Guarded Auto-Ban и интеграция с Suricata / CrowdSec / EveBox**: выделенная SQLite-база `/app/data/incidents.db`, эндпоинт `POST /api/ingest/alerts` (токен с ролью `ingest` и `ingestAllowedIps`), дедупликация всплесков, автопровижининг цепочек `mcp-ids-raw` / `Suricata_Quarantine` (IPv4 + IPv6) и опциональный автономный auto-ban (`idsAutoBanEnabled`) с двусторонней проверкой UDP-потока или верифицированного решения CrowdSec, защитой `My_IP` / `BF_Allowlist` и очисткой FastTrack-соединений после добавления `Suricata_Drop`.
- **SQLite SSOT (`gateway.db`) и устойчивость шлюза**: хранение профилей роутеров (включая раздельную учётную запись чтения), политик доступа, rate-limiting и CSP-защищённого `/dashboard`, буферизация аудита/инцидентов с повторами при сбоях, идемпотентные повторы webhook и безопасное переподключение Binary API после таймаута записи.
- **Подключение плагинами за одну команду**: в репозитории шлюза поставляется бандл `plugins/mikrotik-mcp/` для Claude Code, Codex, Google Antigravity, Cursor и Gemini CLI (включая remote Streamable HTTP с scoped Bearer-токеном).
- **Graceful shutdown**: корректная обработка `SIGTERM` как PID 1, сброс отложенных OTLP-спанов/вебхуков и закрытие SQLite WAL без повреждения базы при обновлении контейнера в RouterOS.

## Подготовка RouterOS перед запуском

Создайте в RouterOS выделенного пользователя для шлюза (и при необходимости отдельного read-only пользователя) с правами `api,rest-api` (плюс `read,write,policy,test,sensitive` для администрирования или только `read,api,rest-api` для read-only профиля) и включите `/ip/service/www-ssl` или `/ip/service/api-ssl`.
