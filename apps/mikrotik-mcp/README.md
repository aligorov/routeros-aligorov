# A-mikrotik-mcp

Полнофункциональный мульти-роутерный **MCP-шлюз (`mikrotik-mcp-server` 3.0.0, Rust `FROM scratch` Edition)** для **MikroTik RouterOS 7.24+** по протоколам **REST API** (`/rest`) и **Binary API** (`8728`/`8729`), без использования SSH.

- Образ: `ghcr.io/aligorov/routeros-aligorov/mikrotik-mcp-server:3.0.0` (`linux/arm64`, `linux/amd64`)
- База образа: `FROM scratch` + статический `musl`-бинарник (`mimalloc`, сжатый download ~3.74 MB, ~10 MiB RAM в простое)
- Алиас последней версии: `ghcr.io/aligorov/routeros-aligorov/mikrotik-mcp-server:latest`
- Web-интерфейс и bootstrap-настройка: `http://<router>:3000/dashboard`
- MCP Endpoint (Streamable HTTP): `http://<router>:3000/mcp`

## Настройки в SQLite (`gateway.db`) и нулевая конфигурация при обновлении

Манифест каталога больше не хранит пароли, токены и переменные окружения в `/app`. Единый источник истины — SQLite-база `/app/data/gateway.db`:

1. При первом чистом запуске без `gateway.db` контейнер сразу стартует с веб-интерфейсом `/dashboard`, где доступен мастер первичной настройки (создание admin-токена и добавление роутеров).
2. При обновлении с прежних версий или наличии `container-runtime.db` / унаследованных переменных окружения шлюз автоматически мигрирует профили роутеров, политики доступа и настройки в `gateway.db` без ручного входа в shell контейнера.
3. При наличии `/app/config/ca.pem` или клиентских TLS-настроек они сохраняются в томах `mcp-config` и `mcp-data` между пересборками контейнера.

Для локальной сборки из исходников используйте:

```bash
./apps/mikrotik-mcp/build-image.sh ../mcp_mikrotik --load -t local/mikrotik-mcp:3.0.0
```

## Основные возможности v3.0.0

- **56 MCP-инструментов**: полное управление RouterOS 7.24+ через REST API и Binary API, аудит безопасности (0-100), автодискавери, снапшоты и откат, диагностика `/routing/route`, BGP/OSPF и STP/LACP, анализ changelog прошивок, управление `/app` и контейнерами, а также IDS-ремедиация (`mikrotik_ids_remediate`).
- **Guarded Auto-Ban и интеграция с Suricata / CrowdSec / EveBox**: выделенная SQLite-база `/app/data/incidents.db`, эндпоинт `POST /api/ingest/alerts` (токен с ролью `ingest` и `ingestAllowedIps`), дедупликация всплесков, автопровижининг цепочек `mcp-ids-raw` / `Suricata_Quarantine` (IPv4 + IPv6) и опциональный автономный auto-ban (`idsAutoBanEnabled`) с fail-closed проверками (`My_IP`, `BF_Allowlist`, анти-спуфинг UDP, удаление активных FastTrack-соединений строго после добавления RAM-TTL правила `Suricata_Drop`).
- **SQLite SSOT (`gateway.db`)**: хранение профилей роутеров (включая раздельную учётную запись чтения), политик доступа (`admin` / `readonly` / `ingest`), audit log и состояния шлюза.
- **Контроль прав и аудит**: проверка Bearer-политики перед мутациями, выделенная очередь REST-запросов, опциональные маркеры `[MCP]` в логах RouterOS и отдельный `mcpdisk` лог.
- **Graceful shutdown**: корректная обработка `SIGTERM` как PID 1, закрытие SQLite WAL без повреждения базы при обновлении контейнера в RouterOS.

## Подготовка RouterOS перед запуском

Создайте в RouterOS выделенного пользователя для шлюза (и при необходимости отдельного read-only пользователя) с правами `api,rest-api` (плюс `read,write,policy,test,sensitive` для администрирования или только `read,api,rest-api` для read-only профиля) и включите `/ip/service/www-ssl` или `/ip/service/api-ssl`.
