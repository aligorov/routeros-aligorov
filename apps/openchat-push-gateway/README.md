# A-openchat-push-gateway

Автономный шлюз слепых push-уведомлений **OpenChat Blind Push Gateway** (`push-gateway`) для RouterOS `/app`: выдаёт обезличенные токены `PushCapability` (XChaCha20-Poly1305) и доставляет пустые wakeup-уведомления через Apple APNs HTTP/2 без знания публичных ключей, ID очередей и графа контактов.

- Образ: `ghcr.io/aligorov/routeros-aligorov/openchat-node-server:push-gateway-1.1.0` (`linux/arm64`, `linux/amd64`). Шлюз опубликован отдельным тегом в публичном пакете OpenChat Node.
- Порт: `8088/tcp` (`/health`, `/api/v1/push/issue`, `/api/v1/push/capability`, `/api/v1/push/dispatch`).
- Тома:
  - `push-data` → `/var/lib/openchat-push` (содержит SQLite с настройками и ключом PushCapability).
  - `push-keys` → `/app/keys` (опциональные ключи провайдеров: `apns.p8` или `*.p8`, `fcm-service-account.json`).

## Версия 1.1.0 и обновление

Версия 1.1.0 использует конфигурацию SQLite и сохраняет протокол PushCapability v1. Для локальной сборки используйте `./build-binary.sh /path/to/openchat arm64 image/push-gateway-linux-arm64` и повторите для `amd64`. Используется точная ревизия исходников прежнего образа `:1`. Затем соберите `image/Dockerfile`.

Перед обновлением сохраните оба тома. Запустите новый образ с ними и с прежними настройками один раз. Импорт переносит ключ из `.push_cap_key` или явно заданный прежний ключ, данные провайдеров, порт и часовой пояс в `/var/lib/openchat-push/gateway-settings.db`. После успешного `/health` используйте карточку без переменных. Ключ PushCapability читается сервером из БД и сохраняет действие старых capability. В БД таблица `settings` содержит одну запись `id=1` с JSON-профилем. Для изменения профиля подготовьте защищённый JSON, затем запустите `/app/push-gateway import < profile.json` и перезапустите сервис. При обновлении профиля сохраните прежний `CapKey`.

В старом образе `:1` FCM регистрирует запрос в журнале, а поле `has_fcm` отражает наличие конфигурации. В версии 1.1.0 FCM возвращает `503 Service Unavailable`, `has_fcm=false`. APNs без учётных данных также возвращает 503. При настроенном APNs доставка использует прежний протокол.

## Установка и настройка

1. В **Winbox → App → App** нажмите **Update** (обновить каталог) и включите **`A-openchat-push-gateway`**.
2. Для Apple VoIP/Push подготовьте защищённый JSON с полями `APNsKey` (содержимое PEM-ключа `.p8`), `KeyID`, `TeamID`, `BundleID` и при необходимости `Sandbox`. В оболочке контейнера выполните `/app/push-gateway import < /защищённый/путь/profile.json` и перезапустите сервис. Импорт обновляет указанные поля существующего профиля, сохраняя ключ PushCapability. Ограничьте доступ к входному файлу и удалите его после проверки.
3. При настройке OpenChat Node 1.2.1 добавьте `-push-gateway https://push.example.org:443` в полную команду `configure` из README узла. Укажите фактический доступный клиентам адрес шлюза.

## Настройки прежнего образа `:1`

Таблица описывает прежние настройки для однократного импорта при обновлении. В версии 1.1.0 профиль хранится в SQLite.

| Переменная | Назначение | По умолчанию |
|---|---|---|
| `PUSH_GATEWAY_PORT` | TCP-порт HTTP API шлюза | `"8088"` |
| `PUSH_CAP_KEY` | 64-символьный hex-ключ XChaCha20-Poly1305 (`auto` — генерация и сохранение в `/var/lib/openchat-push/.push_cap_key`) | `auto` |
| `APNS_KEY_PATH` | Путь к `.p8` ключу Apple (`auto` — ищет `/app/keys/apns.p8` или `*.p8`, `none` — отключить) | `auto` |
| `APNS_KEY_ID` / `APNS_TEAM_ID` | Key ID и Team ID в Apple Developer (`none` — не задано) | `none` |
| `APNS_BUNDLE_ID` | Bundle ID iOS-приложения (`ios-voip` добавляет суффикс `.voip`) | `org.openchat.ios` |
| `APNS_SANDBOX` | Использовать `api.sandbox.push.apple.com` (`"true"` / `"false"`) | `"false"` |
| `FCM_KEY_PATH` | Сохранённый путь к прежней конфигурации FCM, отправка на Android отсутствует (`auto` — ищет в `/app/keys/`, `none` — отключить) | `auto` |
| `TZ` | Часовой пояс | `UTC` |

## Проверка

- `GET http://<ip-роутера>:8088/health` → `{"has_apns":...,"has_fcm":...,"service":"openchat-blind-push-gateway","status":"healthy",...}`
- В логах контейнера должна быть строка `Starting OpenChat Blind Push Gateway on :8088...`.
