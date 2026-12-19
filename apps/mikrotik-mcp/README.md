# A-mikrotik-mcp

Полнофункциональный мульти-роутерный **MCP-шлюз (`mikrotik-mcp-server` 3.0.4, Rust `FROM scratch` Edition)** для **MikroTik RouterOS 7.24+** по протоколам **REST API** (`/rest`) и **Binary API** (`8728`/`8729`), без использования SSH.

- Образ: `ghcr.io/aligorov/routeros-aligorov/mikrotik-mcp-server:3.0.4` (`linux/arm64`, `linux/amd64`)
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

## Данные и обновление

**Apps → Update** загружает образ, указанный в YAML установленного приложения. Установки с образом `:3` получают релизы `3.x` после их публикации в этот тег. Файлы `release-*.yaml` сохраняют точную версию каждого релиза. [Руководство MikroTik](https://manual.mikrotik.com/docs/containers/apps/#update-restart-and-stop-apps)

Установка с закреплённым образом `:3.0.0`, `:3.0.1`, `:3.0.2`, `:3.0.3` или `:3.0.4` продолжает обновляться из этого тега, пока RouterOS не применит YAML с `:3` из каталога.

Профили роутеров, настройки шлюза и хеши Bearer-токенов сохраняются в `/app/data/gateway.db`. При обновлении сохраните тома `mcp-data` и `mcp-config`. Настроенный шлюз продолжит принимать действующий Admin Bearer токен. Если в `3.0.0` был только автоматически созданный токен и ни одного роутера, после обновления откроется мастер настройки.

Контейнерная сборка из текущих исходников загружает прикладные параметры из `/app/data/gateway.db`. На пустом томе она использует HTTP на порту 3000, путь `/mcp` и мастер начальной настройки. Перед переходом перенесите настройки, заданные только в конфигурации старого контейнера, в SQLite через панель.

Для локальной сборки из исходников используйте следующую команду.

```bash
./apps/mikrotik-mcp/build-image.sh ../mcp_mikrotik --load -t local/mikrotik-mcp:db-local
```

## Основные возможности v3.0.4

- **56 MCP-инструментов**: полное управление RouterOS 7.24+ через REST API и Binary API, аудит безопасности (0-100), автодискавери, снапшоты и откат, диагностика `/routing/route`, BGP/OSPF и STP/LACP, анализ changelog прошивок, управление `/app` и контейнерами, а также IDS-ремедиация (`mikrotik_ids_remediate`).
- **Guarded Auto-Ban и интеграция с Suricata / CrowdSec / EveBox**: выделенная SQLite-база `/app/data/incidents.db`, эндпоинт `POST /api/ingest/alerts` (токен с ролью `ingest` и `ingestAllowedIps`), дедупликация всплесков, автопровижининг цепочек `mcp-ids-raw` / `Suricata_Quarantine` (IPv4 + IPv6) и опциональный автономный auto-ban (`idsAutoBanEnabled`) с fail-closed проверками (`My_IP`, `BF_Allowlist`, анти-спуфинг UDP, удаление активных FastTrack-соединений строго после добавления RAM-TTL правила `Suricata_Drop`).
- **SQLite SSOT (`gateway.db`)**: хранение профилей роутеров (включая раздельную учётную запись чтения), политик доступа (`admin` / `readonly` / `ingest`) и состояния шлюза. Аудит пишется в отдельный журнал.
- **Контроль прав и аудит**: проверка Bearer-политики перед мутациями, выделенная очередь REST-запросов, опциональные маркеры `[MCP]` в логах RouterOS и отдельный `mcpdisk` лог.
- **Graceful shutdown**: корректная обработка `SIGTERM` как PID 1, закрытие SQLite WAL без повреждения базы при обновлении контейнера в RouterOS.

## Подготовка RouterOS перед запуском

Создайте в RouterOS выделенного пользователя для шлюза (и при необходимости отдельного read-only пользователя) с правами `api,rest-api` (плюс `read,write,policy,test,sensitive` для администрирования или только `read,api,rest-api` для read-only профиля) и включите `/ip/service/www-ssl` или `/ip/service/api-ssl`.
