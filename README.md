# Gorizont Launcher

Лаунчер Minecraft 1.21.1 (NeoForge 266) на **Tauri v2 + React + Rust** и серверный плагин авторизации на **Java / Paper API**.

- Репозиторий и релизы: <https://github.com/YaroslavPetrushenko/GorizontLauncher>
- Публикация сборок: [docs/MODPACK.md](docs/MODPACK.md)
- Безопасность и реакция на взлом: [docs/SECURITY.md](docs/SECURITY.md)
- Настройка сервера и протокол проверки безопасности: [docs/SERVER-SETUP.md](docs/SERVER-SETUP.md)

## Возможности

### Лаунчер

- Автоматически устанавливает и обновляет сборку из подписанных GitHub Releases (`pack-X.Y.Z`).
- Проверяет Ed25519-подпись `modpack.zip` публичным ключом, вшитым в лаунчер.
- Проверяет обновления при запуске, при нажатии «Играть», раз в 5 минут и сразу после выхода из Minecraft.
- Сам обновляется из релизов `launcher-vX.Y.Z` (Windows, macOS Intel/Apple Silicon, Linux).
- Авторизация на игровом сервере через `GorizontAuthPlugin`: пароль и токены передаются по HTTPS с certificate pinning.
- Если сервер или его API недоступны, Minecraft всё равно запускается — без автоматического входа; если сервер явно
  отклонил токен, лаунчер попросит войти заново.
- Удаляет оставшиеся от старых сборок Xray-ресурспаки; лишние моды убирает в `mods-old` / `mods-removed`.
- Discord Rich Presence: при игре — `Играет на сервере Gorizont` и адрес сервера; в меню — статус лаунчера.
- Русский и английский интерфейс.

### Серверный плагин `GorizontAuthPlugin`

- Аккаунты с BCrypt cost 12; регистрация/вход через подписанный API лаунчера и команды `/login`, `/register`.
- Блокировка IP после **5 неудачных попыток**: 15 минут → 30 минут → 1 час → … → 24 часа. Состояние хранится в
  `bruteforce.json` и переживает перезапуск.
- Атомарная резервация попытки до BCrypt: гонка одновременных запросов не позволяет проверить больше пяти паролей
  и не создаёт несколько аккаунтов с одним ником.
- IPv6 считается по `/64`; общий лимит для `/login`, `/changepassword`, `/auth/login`, `/auth/register`, `/auth/refresh`,
  `/mods/moderate`.
- HTTPS на порту `22754` (`auth-tls.p12` только на сервере), в лаунчере закреплён только публичный корневой CA.
- Пароли новых аккаунтов от 8 символов; тело HTTP-запроса ограничено 16 КиБ; nonce запоминается только после
  проверки HMAC.
- `/gorizontauth revoke <ник>` — отзыв сессий/токена и кик; `/gorizontauth unlock <IP|ник>` — снять блокировку.
- Золотой префикс `[Gorizont]` в табе, над головой и в чате виден только игрокам, авторизованным токеном лаунчера,
  и только на других таких же игроках; версия плагина 2.0.1 содержит эту возможность.

## Актуальные релизы

На 25.12.2026 опубликованы:

| Компонент | Версия | Тег релиза | Что скачивать |
|---|---|---|---|
| Лаунчер | **1.5.0** | `launcher-v1.5.0` | Windows `*-setup.exe` / `.msi`, Linux AppImage/`.deb`, macOS Intel `.dmg` |
| Серверный плагин | **2.0.1** | `plugin-v2.0.1` | `gorizont-auth-plugin-2.0.1.jar` |
| Сборка | **4.2.2** | `pack-4.2.2` | `modpack.zip` + `modpack.sig` (лаунчер скачивает сам) |

> Для macOS Apple Silicon сборка 1.5.0 может отсутствовать, если GitHub отменил job из-за очереди runner'ов.
> Для сервера обязательны новые лаунчер 1.5.0+ и плагин 2.0.1: старые лаунчеры не умеют HTTPS с pinning и с
> плагином 2.0.x не войдут. Подробная инструкция по установке TLS-файла — в [docs/SECURITY.md](docs/SECURITY.md).

## Как выпускаются обновления

### Сборка Minecraft (`pack-X.Y.Z`)

Сборка — релиз с тегом `pack-X.Y.Z`, содержащий ровно `modpack.zip` и `modpack.sig`. Внутри `modpack.zip` в корне лежит
`manifest.json`:

```json
{
  "schema_version": 1,
  "pack_id": "gorizont",
  "pack_version": "4.2.2",
  "minecraft_version": "1.21.1",
  "loader": { "type": "neoforge", "version": "266" }
}
```

Новая версия всегда выше предыдущей. Подписью Ed25519 занимается GitHub Actions в защищённом окружении
`modpack-release`; владелец подтверждает запуск. Сопровождающему с правом Write не нужен приватный ключ:

```powershell
.\tools\Publish-Modpack.ps1 -Source "C:\путь\к\папке-или.zip" -Version 4.3.0 -Notes "Что изменилось"
.\tools\Publish-Modpack.ps1 -Source "C:\путь\к\папке-или.zip" -Version 4.3.0 -DryRun   # без публикации
```

Полная инструкция, ручной способ через сайт GitHub, параметры, проверки и troubleshooting — в
[docs/MODPACK.md](docs/MODPACK.md).

### Лаунчер (`launcher-vX.Y.Z`)

Версия задаётся в `package.json`, `src-tauri/Cargo.toml`, `src-tauri/tauri.conf.json`, `src-tauri/Cargo.lock` и
`src/App.tsx` (значение по умолчанию до `getVersion()`). После коммита:

```powershell
git tag launcher-v1.5.1
git push origin launcher-v1.5.1
```

Workflow `.github/workflows/build.yml` создаёт черновик релиза, собирает платформы и публикует его после загрузки
installer'ов. Если отдельная job отменена GitHub из-за очереди runner'а, готовый черновик можно опубликовать вручную:
`gh release edit launcher-v1.5.0 --draft=false`.

### Плагин (`plugin-vX.Y.Z`)

```powershell
mvn -f bukkit-plugin\pom.xml clean package
git tag plugin-v2.0.1
git push origin plugin-v2.0.1
gh release create plugin-v2.0.1 bukkit-plugin\target\gorizont-auth-plugin-2.0.1.jar --title "Gorizont Auth Plugin 2.0.1" --notes "..."
```

Перед выпуском поднять версию в `bukkit-plugin/pom.xml` и `bukkit-plugin/src/main/resources/plugin.yml`. Плагин
собирается shaded jar; приватный `auth-tls.p12` в него не входит и в GitHub не загружается.

## Безопасность

Кратко о текущей модели:

- **Пароли в сети**: только HTTPS. Лаунчер 1.5.0 доверяет только вшитому корневому CA Gorizont и хосту
  `mc.gorizont.fun`; встроенные корни, HTTP и редиректы отключены. Приватный ключ сервера — `auth-tls.p12` — есть
  только на сервере (у владельца локально `%USERPROFILE%\.gorizont-keys\auth-tls.p12`, пароль в
  `auth-tls-password.txt`).
- **Пароли на диске**: только BCrypt cost 12; пароль не пишется в лог (фильтр команд).
- **Подбор**: атомарные попытки и блокировки IP, сохраняются после рестарта; 10 автотестов плагина.
- **HMAC-секрет лаунчера** вшит в exe и может быть извлечён; он не является секретом сервера. После перехода на HTTPS
  он не защищает конфиденциальность — её даёт TLS. При подозрении на утечку ключ можно сменить в `config.yml` плагина
  и GitHub secret `GORIZONT_HMAC_SECRET` с выпуском нового лаунчера.
- **Копия старого плагина/rLogin**: официальный лаунчер 1.5.0 не подключится к HTTP или серверу с другим сертификатом;
  без `auth-tls.p12` копия плагина 2.x не завершит TLS. Изменённый (пересобранный) лаунчер технически возможен, но это
  уже не официальный клиент. Не устанавливайте сторонние плагины рядом с auth-плагином: в одном JVM они могут
  перехватывать `/login`/память; не давайте посторонним доступ к панели/SFTP/папке плагина.
- **Остаточный риск**: лимит по IP обходится сменой IPv4 (VPN/ботнет). Red-team сценарий `ip-rotation` демонстрирует
  это на loopback. Нужны лимит по аккаунту/устройству и 2FA для админов; на 25.12.2026 они ещё не реализованы.
- Инцидент (взлом админа): установить 2.0.1+TLS, `/gorizontauth revoke <ник>`, сменить пароли, проверить `ops.json`,
  консоль, RCON/SFTP/панель и секреты. Полный чек-лист — [docs/SECURITY.md](docs/SECURITY.md).

### Red-team ветка

Ветка **`security/redteam-auth`** (не в `main`, в релизы не входит) содержит локальный стенд атаки:

- `security-tests/redteam/auth_attack.py` — имитирует вредоносную копию лаунчера с известным HMAC, подписывает
  запросы, проверяет TLS по закреплённому CA и работает **только с loopback**;
- сценарии `register-race`, `register-takeover`, `login-race`, `ip-rotation`;
- результаты прогона 25.12.2026 на локальном Paper с плагином 2.0.1 — в `security-tests/RESULTS.md` этой ветки.

Фактические результаты: `register-race` — `registered=1, already_exists=4, locked=3`; `register-takeover` —
`already_exists=4, locked=4` и оригинальный пароль с чистого IP работает; `login-race` —
`invalid_password=4, locked=4`, верный пароль с заблокированного IP получает `locked`; `ip-rotation` — ожидаемый
обход IP-лимита при смене адреса источника. Подробности в [docs/SECURITY.md](docs/SECURITY.md).

## Конфигурация лаунчера

`launcher.config.json` встраивается в Rust-приложение при компиляции (`include_str!`), поэтому после изменения нужна
пересборка. Во время работы файл рядом с exe не подменяет настройки.

```json
{
  "github_owner": "YaroslavPetrushenko",
  "github_repo": "GorizontLauncher",
  "modpack_asset": "modpack.zip",
  "expected_manifest": "manifest.json",
  "pack_id": "gorizont",
  "release_mode": "modpack-only",
  "minecraft_version": "1.21.1",
  "server_address": "mc.gorizont.fun",
  "server_port": 20054,
  "extra_mods_catalog_url": "",
  "extra_mods_catalog_asset": "extra-mods.json",
  "server_api_url": "https://mc.gorizont.fun:22754",
  "launcher_api_port": 22754
}
```

`server_api_url` обязан начинаться с `https://`; клиент использует только закреплённый сертификат
`src-tauri/certs/gorizont-auth.der`. Тип и версия загрузчика берутся из `manifest.json` сборки. Сам лаунчер ищет Java:
если в `JAVA_HOME`/`PATH` нет Java 21, скачивает и кэширует её в `%LOCALAPPDATA%\GorizontLauncher\runtime`. Для
Minecraft 1.21.1 нужна Java 21.

## Разработка и проверка

Требования: Node.js 20+, Rust (stable), Java 21, Maven 3.9+, Python 3.

```powershell
npm install
npm run build                         # TypeScript + Vite
npm run tauri dev                     # запуск лаунчера в dev-режиме

cargo test --release --manifest-path src-tauri\Cargo.toml   # 28 тестов лаунчера
mvn -f bukkit-plugin\pom.xml test                          # 10 тестов плагина
```

Плагин для локального Paper: `mvn -f bukkit-plugin\pom.xml package` →
`bukkit-plugin\target\gorizont-auth-plugin-<версия>.jar`. Для HTTPS локальному серверу тоже нужен `auth-tls.p12` и
`tlsKeyPassword` в `config.yml` (см. [docs/SECURITY.md](docs/SECURITY.md)).

## Структура репозитория

| Путь | Назначение |
|---|---|
| `src/`, `src-tauri/` | React-интерфейс и Rust-бэкенд лаунчера; `src-tauri/src/discord_presence.rs` — Discord RPC |
| `src-tauri/certs/` | Только публичный сертификат корневого CA Gorizont (приватного ключа здесь нет) |
| `bukkit-plugin/` | `GorizontAuthPlugin` (Paper 1.21.1), Java-исходники, JUnit security-тесты |
| `tools/` | Сборка/подпись модпаков, валидатор, `Publish-Modpack.ps1`, legacy `Build-ClientPack.ps1` |
| `.github/workflows/` | `build.yml` (релизы лаунчера), `publish-modpack.yml` (защищённая подпись сборок), `ci.yml` |
| `docs/MODPACK.md` | Подробная инструкция по публикации сборок для владельца и сопровождающих |
| `docs/SECURITY.md` | Модель безопасности, установка HTTPS-плагина, действия при взломе, ограничения |
| `docs/SERVER-SETUP.md` | Пошаговая настройка сервера, проверка API/логов и полный отчёт о безопасности |
| `modpack-manifest.example.json` | Пример `manifest.json` |

Каталоги `test-server/`, `dist/`, `target/`, `node_modules/` — локальные/сборочные и не коммитятся. Приватные
`*.p12`, `accounts.json`, `launcher_sessions.json`, `bruteforce.json` и signing keys в репозиторий не попадают.
