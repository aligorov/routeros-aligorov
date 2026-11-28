# routeros-aligorov — личный app-store для MikroTik RouterOS

Собственный каталог контейнерных приложений в формате RouterOS 7.21+ (раздел **App** в Winbox).
Репозиторий публичный, каталог публикуется на GitHub Pages:

```
https://aligorov.github.io/routeros-aligorov/store.yaml
```

## Подключение стора на роутере

Требования: RouterOS 7.21+ (лучше 7.22+, **ARM64** и **CHR x86_64**), установленный пакет `container`, у роутера есть
интернет и рабочий DNS (нужны доступ к `github.io` — стор, и к registry образов — `docker.io` / `ghcr.io`).
Тома контейнеров пишутся на диск: на роутерах без USB это NAND — рекомендуется USB-накопитель.

**Winbox:** App → Settings → поле **App Store Urls** → добавить
`https://aligorov.github.io/routeros-aligorov/store.yaml` → OK. Список приложений обновится.

**CLI:** `/app/settings print` — посмотреть текущие настройки, затем
`/app/settings set app-store-urls="https://aligorov.github.io/routeros-aligorov/store.yaml"`
(имя поля сверяйте по `print` в вашей версии RouterOS).

## Как добавить свой контейнер

1. Создать заготовку:
   ```sh
   ./scripts/new-app.sh my-app "Моё приложение"
   ```
2. Отредактировать порты и тома в `apps/my-app/app.yaml`. Для настроек приложения подключить постоянный том с приватной БД. Формат БД и способ первичной записи задаёт само приложение.
3. Положить `apps/my-app/icon.png` (квадратная, от 128×128; плейсхолдер уже там).
4. Пересобрать каталог и проверить:
   ```sh
   ./scripts/build.sh      # пересобирает store.yaml / default.yaml / index.html
   ./scripts/validate.sh   # проверка по официальной JSON-схеме RouterOS
   ```
5. Закоммитить и запушить:
   ```sh
   git add -- apps/my-app/app.yaml apps/my-app/README.md apps/my-app/icon.png store.yaml default.yaml index.html
   git diff --cached --stat
   git commit -m "add my-app"
   git push
   ```
   Через ~1 минуту GitHub Pages обновится — приложение появится в App Store на роутере.

## store-combine: добавление контейнеров через Telegram-бота / MCP / CLI

В `service/` живёт комбайн: проверяет Docker-образ (arm64 / amd64 для CHR, размер, порты),
генерирует манифест по официальной схеме, валидирует
и публикует в стор одной командой:

```sh
cd service && npm install
npm run cli -- add docker.io/library/redis:7-alpine --port 6390:6379 --commit
```

Интерфейсы: **Telegram-бот** (`/add <образ>` → YAML + кнопка «Опубликовать»),
**MCP-сервер** (`npm run mcp` — инструменты `check_image`, `add_docker_image`, …
для ИИ-агента), **CLI** (dry-run по умолчанию, `--commit` для публикации).
Настройки хранятся в приватной SQLite-БД. [Запуск сервиса и миграция настроек](service/README.md).

## Свои образы (GHCR)

Стор ссылается на образы в registry. Для своих контейнеров используйте GHCR:

1. Разово войти в registry (токен с правом `write:packages`:
   https://github.com/settings/tokens):
   ```sh
   echo <GHCR_TOKEN> | docker login ghcr.io -u aligorov --password-stdin
   ```
2. Собрать и запушить (мульти-арх `linux/arm64` + `linux/amd64` для ARM-роутеров и CHR):
   ```sh
   ./scripts/ghcr-push.sh /путь/к/исходникам my-app 1.0.0
   # -> ghcr.io/aligorov/routeros-aligorov/my-app:1.0.0
   ```
3. Указать образ в `apps/my-app/app.yaml`:
   ```yaml
   image: ghcr.io/aligorov/routeros-aligorov/my-app:1.0.0
   ```

Образы публично скачиваемы — собирайте Dockerfile так, чтобы внутрь не попадали
`.env`, ключи и дампы.

## Безопасность

- Репозиторий **публичный**: никаких паролей, ключей, внутренних IP и доменов
  в `app.yaml`, README и иконках.
- Храните настройки и секреты новых образов в приватной БД на постоянном томе. Держите БД и резервные копии вне дерева публичного репозитория.
- Карточки приложений используют образы с настройками в БД. Порядок переноса существующего тома указан в README каждого приложения.
- `auto-update: false` — обновления контролируемо, тегом образа.

## Структура

```
store.yaml                 # СГЕНЕРИРОВАН build.sh — каталог для RouterOS (не редактировать)
apps/<имя>/app.yaml        # манифест приложения (источник истины)
apps/<имя>/icon.png        # иконка в каталоге Winbox
apps/<имя>/README.md       # заметки по приложению
apps/_template/            # шаблон нового приложения (в стор не попадает)
schemas/…schema.json       # официальная JSON-схема манифеста RouterOS-приложения
scripts/build.sh           # сборка store.yaml + default.yaml + index.html из apps/*/
scripts/validate.sh        # валидация всех манифестов по схеме
scripts/new-app.sh         # создать новое приложение из шаблона
scripts/ghcr-push.sh       # сборка arm64+amd64 образа (ARM64 + CHR) и пуш в GHCR
```

## Что уже есть в сторе

| Приложение | Что это | Проверка |
|---|---|---|
| `A-amneziawg-mikrotik` | AmneziaWG 3.1 (`amneziawg-go` + `awg-quick`) с WebUI, QR, DNS-форвардером, Netwatch и REST-синком RouterOS | `http://<ip-роутера>:8092`, порт `51821:51820/udp` |
| `A-openchat-node-server` | OpenChat Sovereign Mesh Node: STUN Rendezvous, Blind Mailbox, No-Exit Relay, MediaRelay и ShadowTLS v3 | порты `4433/udp`, `8443/tcp`, см. `apps/openchat-node-server/README.md` |
| `A-openchat-push-gateway` | OpenChat Blind Push Gateway выдаёт обезличенные PushCapability и поддерживает APNs HTTP/2. В версии протокола v1 запросы FCM записываются в журнал | `http://<ip-роутера>:8088/health`, см. `apps/openchat-push-gateway/README.md` |
| `A-ligament-ice` | Ligament ICE (`coturn` + `certbot`): WebRTC STUN/TURN/TURNS TLS с автовыпуском Let's Encrypt | порты `80/tcp`, `443`, `3478`, `5349`, см. `apps/ligament-ice/README.md` |
| `A-ligament-relay` | Ligament Relay: edge-узел филиала Ligament 2FA (RADIUS 1812, HTTP/WS 8082, LDAP/LDAPS, offline TOTP) | порты `1812/udp`, `8082/tcp`, см. `apps/ligament-relay/README.md` |
| `A-mikrotik-mcp` | Мульти-роутерный MCP-шлюз для RouterOS 7.24+ (REST API + Binary API over Streamable HTTP) | `http://<ip-роутера>:3000/healthz`, endpoint `/mcp` |

## Полезное

- Схема манифеста: `schemas/routeros-app-yaml.schema.json` (взята с
  https://tikoci.github.io/restraml/routeros-app-yaml-schema.latest.json)
- Пример чужого стора: https://routeros.horza.org
- Человекочитаемый вид своего стора: https://aligorov.github.io/routeros-aligorov/
