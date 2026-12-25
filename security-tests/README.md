# Локальный red-team стенд авторизации Gorizont

Ветка `security/redteam-auth` содержит **только тестовую атаку**. В `main` она не входит и в релизы не публикуется.

Программа [`redteam/auth_attack.py`](redteam/auth_attack.py) имитирует вредоносную копию лаунчера: у неё есть
извлечённый общий HMAC-секрет, она умеет подписывать запросы и ходить по HTTPS с закреплённым сертификатом. При этом
приватного TLS-ключа сервера у неё нет. Атака разрешена **только против loopback-адресов** (`127.0.0.0/8`, `::1`) —
скрипт откажется работать с внешним хостом.

## Что нужно для локального стенда

1. Изолированный Paper 1.21.1 в `test-server/` (папка в `.gitignore`, не коммитится).
2. В `test-server/plugins/` — `gorizont-auth-plugin-2.0.1.jar`.
3. В `test-server/plugins/GorizontAuthPlugin/`:
   - `auth-tls.p12` — серверный приватный ключ (боевой из `%USERPROFILE%\.gorizont-keys\auth-tls.p12`, никуда не публиковать);
   - `config.yml` с локальными настройками:

     ```yaml
     auth:
       enableAuth: true
       apiHost: 127.0.0.1
       apiPort: 22754
       hmacSecret: "local-redteam-only-hmac-secret-not-for-production"
       tlsKeyStore: auth-tls.p12
       tlsKeyPassword: "<пароль из %USERPROFILE%\.gorizont-keys\auth-tls-password.txt>"
       rateLimitPerMinute: 1000   # только локальный стенд: чтобы проверять именно BruteForceGuard, а не частотный лимит
       passwordMinLength: 8
       maxLoginAttempts: 5
       lockoutDurationMinutes: 15
       maxLockoutMinutes: 1440
     ```

4. Запуск сервера из `test-server/`:

   ```powershell
   java -Xms512M -Xmx1G -jar paper.jar nogui
   ```

   В логе должны быть строки:

   ```text
   [GorizontAuthPlugin] Loading server plugin GorizontAuthPlugin v2.0.1
   [GorizontAuthPlugin] Auth API listening on https://127.0.0.1:22754 (TLS; certificate pinned in launcher)
   ```

## Запуск атаки

Из корня репозитория (ветка `security/redteam-auth`):

```powershell
$env:GORIZONT_REDTEAM_HMAC = "local-redteam-only-hmac-secret-not-for-production"
python security-tests\redteam\auth_attack.py
```

Базовый запуск выполняет три сценария:

### 1. `register-race` — гонка регистрации

8 потоков одновременно с одного IP (`127.0.0.11`) регистрируют один и тот же новый ник с разными паролями.
Ожидаемый результат защищённого плагина 2.0.1:

```text
registered=1, already_exists=4, locked=3
```

- создан ровно один аккаунт;
- только четыре дублирующих запроса успели получить ответ `already_exists`;
- пятый дубль считается ошибкой и блокирует IP, остальные получают `locked`.

Если `registered > 1` — критическая уязвимость. Если `already_exists + invalid_password` намного больше пяти —
гонка лимита не закрыта.

### 2. `register-takeover` — попытка перезаписать существующий аккаунт

Сначала с чистого адреса создаётся аккаунт с оригинальным паролем. Затем 8 потоков с другого IP пытаются
перерегистрировать тот же ник с другими паролями. Ожидается `registered=0`, `already_exists=4`, `locked=4`.
После атаки вход с оригинальным паролем с чистого адреса должен вернуть `ok`.
Это проверяет и потокобезопасность `AccountStore`, и то, что атакующий не может занять чужой ник.

### 3. `login-race` — гонка подбора пароля

8 потоков одновременно подбирают пароль к существующему аккаунту с одного IP (`127.0.0.16`). Ожидается:

```text
invalid_password=4, locked=4
```

- до BCrypt дошли максимум пять попыток;
- пятая ошибка блокирует IP и сама возвращает `locked`;
- даже настоящий пароль с заблокированного IP получает `locked`;
- с чистого IP настоящий пароль по-прежнему работает (`ok`).

На старой версии без атомарной резервации атака давала десятки проверок пароля и могла не заблокировать адрес.

## Сценарий `ip-rotation` — известное ограничение

```powershell
python security-tests\redteam\auth_attack.py --scenario ip-rotation
```

Скрипт делает по одной попытке с разных loopback-адресов `127.0.1.1`, `127.0.0.2`…, имитируя смену IPv4 через
VPN/ботнет. На шестом адресе используется верный пароль тестового аккаунта. Ожидаемый результат:

```text
FINDING: BYPASSED — a fresh IP gets a fresh five-attempt bucket
```

Это **не регрессия 2.0.1**, а фундаментальное ограничение лимита по IP: каждый новый адрес получает новые пять
попыток. Для защиты от VPN/распределённого перебора нужны дополнительные меры: лимит по аккаунту независимо от IP,
привязка к устройству/ключу лаунчера, 2FA для админов. Скрипт показывает проблему на локальном стенде без выхода в
интернет.

## Важно

- Стенд использует **локальный тестовый `hmacSecret`**, он не совпадает с production. Не вставляйте сюда боевой ключ.
- Серверный `auth-tls.p12` нужен локальному Paper, чтобы клиент с pinning мог проверить TLS. Папка `test-server/`
  и этот ключ не коммитятся; в ветке только исходник атаки и инструкция.
- Скрипт не печатает полученные `token` и не сохраняет пароли production-аккаунтов. Все ники и пароли в сценариях
  генерируются случайно для локального теста.
- Запуск на реальном сервере или чужом хосте запрещён: `LocalAuthAPI` принимает только loopback-адреса.
