# A-ligament-ice

WebRTC STUN / TURN / TURNS TLS сервер (`coturn` + автоматический выпуск и продление сертификатов Let's Encrypt через `certbot`) для экосистемы **Ligament 2FA**, адаптированный под RouterOS `/app`.

- Образы (`linux/arm64`, `linux/amd64` для CHR):
  - `ghcr.io/aligorov/routeros-aligorov/ligament-ice-certbot:1.1.0` (`certbot`)
  - `ghcr.io/aligorov/routeros-aligorov/ligament-ice:1.1.0` (`coturn` + встроенный `turnserver.conf`)
- Порты:
  - `80/tcp` — HTTP-01 валидация Let's Encrypt (`certbot`)
  - `443/tcp`, `443/udp` — основной TURNS TLS / TURN UDP
  - `3478/tcp`, `3478/udp` — резервный STUN / TURN
  - `5349/tcp`, `5349/udp` — альтернативный TURNS TLS
- Тома:
  - `certs` → `/etc/letsencrypt` (в `certbot`) и `/etc/coturn/certs` (в `ice`)
  - `ice-config` → `/etc/coturn` (`turnserver.conf` копируется при первом старте и сохраняется между обновлениями)

## Настройки SQLite и обновление до 1.1.0

Образы ICE и Certbot версии 1.1.0 опубликованы. Перед миграцией сохраните тома сертификатов и настроек и подготовьте общую `ice-settings.db` из полного прежнего профиля. После этого новые сервисы смогут прочитать её без переменных окружения.

Для подготовки переноса без переменных окружения оба образа версии 1.1.0 содержат команду `/usr/local/bin/ice-settings import`: она принимает полный JSON-профиль из стандартного ввода и атомарно создаёт записи в пустой `ice-settings.db`. Профиль должен содержать все ключи из таблицы ниже, включая прежний `TURN_PASSWORD`; пропущенные или недопустимые значения и повторный импорт в непустую БД отклоняются. Запускайте импорт на защищённой копии тома до первого старта новых сервисов.

В новом образе у обоих сервисов одна БД в корне тома `certs`. В контейнере Certbot ключи можно записать командой `python3 /usr/local/bin/ice-settings /etc/letsencrypt/ice-settings.db set < settings.json`; защищённый входной JSON — объект с нужными ключами из таблицы ниже. В ICE та же БД доступна в `/etc/coturn/certs/ice-settings.db`. Изменения вступают в силу после перезапуска обоих сервисов. Для новой установки генерируется уникальный пароль TURN; администратор может извлечь его командой `python3 /usr/local/bin/ice-settings /etc/coturn/certs/ice-settings.db get TURN_PASSWORD`. Ранее установленный приватный пароль сохраняется.

Для реального домена ICE ждёт сертификат. Certbot повторяет первый выпуск при временном отказе. Ротация обновляет сертификат работающего coturn. Для демонстрационного домена доступен локальный STUN/TURN без TLS.

## Установка и настройка

1. Создайте A-запись в DNS, указывающую на публичный IPv4 роутера (например `edge.example.com`).
2. **Освободите порт `80/tcp` и `443/tcp` на самом роутере** (если на них висят `/ip/service` `www`/`www-ssl` — перенесите их на другие порты или отключите).
3. В **Winbox → App → App** включите **`A-ligament-ice`**.
4. В защищённый JSON запишите `REALM`, `ACME_EMAIL` и при необходимости `EXTERNAL_IP`. Передайте его на стандартный ввод команды `python3 /usr/local/bin/ice-settings /etc/letsencrypt/ice-settings.db set < settings.json` внутри контейнера Certbot, затем перезапустите оба сервиса. Пример полей и значения по умолчанию указаны ниже.
5. Получите созданный пароль командой `python3 /usr/local/bin/ice-settings /etc/coturn/certs/ice-settings.db get TURN_PASSWORD` внутри контейнера ICE и передайте его клиентам по защищённому каналу.

## Проброс диапазона UDP-портов релея (`49152-49250`)

Схема RouterOS `/app` не поддерживает диапазоны портов в `ports:`. Для входящего UDP-трафика WebRTC-релея (если пиры не пробивают исходящую conntrack-сессию) добавьте dst-nat правило на MikroTik (подставив IP `veth`-интерфейса контейнера из `/container print`):

```routeros
/ip/firewall/nat/add chain=dstnat in-interface-list=WAN protocol=udp dst-port=49152-49250 action=dst-nat to-addresses=<IP_КОНТЕЙНЕРА> comment="ligament-ice media relay"
```

## Ключи настроек SQLite

| Сервис | Переменная | Назначение | По умолчанию |
|---|---|---|---|
| `certbot`, `ice` | `REALM` | Доменное имя TURN-сервера (совпадает с DNS A-записью) | `turn.example.com` |
| `certbot` | `ACME_EMAIL` | Email для регистрации Let's Encrypt | `admin@example.com` |
| `ice` | `EXTERNAL_IP` | Внешний IPv4 (`auto` = автоопределение через `detect-external-ip`) | `auto` |
| `ice` | `TURN_USER` | Логин TURN | `ligament` |
| `ice` | `TURN_PASSWORD` | Пароль TURN | автоматически создаётся уникальный |
| `ice` | `TURN_MIN_PORT` / `TURN_MAX_PORT` | Диапазон UDP-портов медиа-релея | `"49152"` / `"49250"` |
| `certbot`, `ice` | `TZ` | Часовой пояс | `UTC` |
