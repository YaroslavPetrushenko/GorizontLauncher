# Публикация сборки Gorizont Launcher

Эта инструкция — для владельца репозитория и для сопровождающего, которому выдан доступ к нему.
Она описывает, как изменить моды/конфиги и выпустить новую сборку так, чтобы игроки получили её автоматически.

Сборка для игрока — это **GitHub Release** с тегом вида `pack-X.Y.Z`, к которому прикреплены ровно два файла:

- `modpack.zip` — содержимое сборки и `manifest.json` в корне;
- `modpack.sig` — подпись Ed25519 от SHA-256 архива.

Лаунчер сам находит последнюю сборку среди релизов GitHub, скачивает архив, проверяет подпись и обновляет игру.
Переустанавливать или перезапускать лаунчер игроку не нужно.

> **Актуально на 02.01.2027.** Последняя сборка — [`pack-4.4.0`](https://github.com/YaroslavPetrushenko/GorizontLauncher/releases/tag/pack-4.4.0); версия лаунчера в исходниках — `2.1.0`
> (серверный вход с закреплённым HTTPS, системное хранилище сессии и подпись установщиков), плагин — `2.1.2`. Сборки и лаунчер подписываются
> разными ключами: подпись `modpack.zip` описана здесь, транспорт и безопасность авторизации — в
> [SECURITY.md](SECURITY.md). Для публикации новой сборки нужен только доступ Write к репозиторию и подтверждение
> владельца; приватный ключ подписи сборки сопровождающему не передаётся.

> В `2.1.0` основной источник доставки для игроков — Google Drive с той же Ed25519-подписью; см.
> [DRIVE-HANDOVER.md](DRIVE-HANDOVER.md). GitHub-публикация ниже остаётся альтернативой для сборки с
> `modpack_source: github` и используется для версий лаунчера до `2.1.0`.

---

## Содержание

1. [Быстрый старт для сопровождающего](#быстрый-старт-для-сопровождающего)
2. [Что подготовить в папке сборки](#что-подготовить-в-папке-сборки)
3. [Версионирование](#версионирование)
4. [Способ 1: скрипт Publish-Modpack.ps1 (рекомендуется)](#способ-1-скрипт-publish-modpackps1-рекомендуется)
5. [Способ 2: вручную через сайт GitHub](#способ-2-вручную-через-сайт-github)
6. [Что именно проверяет и делает GitHub Actions](#что-именно-проверяет-и-делает-github-actions)
7. [Резервный способ: подпись локальным ключом](#резервный-способ-подпись-локальным-ключом)
8. [Что происходит у игрока после публикации](#что-происходит-у-игрока-после-публикации)
9. [Права, ключи и безопасность](#права-ключи-и-безопасность)
10. [Частые проблемы](#частые-проблемы)
11. [Полезные файлы репозитория](#полезные-файлы-репозитория)

---

## Быстрый старт для сопровождающего

### Что нужно один раз

1. Владелец репозитория выдаёт вам роль **Write**:
   GitHub → репозиторий → **Settings → Collaborators → Add people**.
2. Установите:
   - [Git](https://git-scm.com/downloads) (или GitHub Desktop);
   - [GitHub CLI](https://cli.github.com/) (`gh`);
   - [Python 3](https://www.python.org/downloads/) (на Windows — с галочкой **Add python.exe to PATH**);
   - PowerShell 7 (`pwsh`) или Windows PowerShell 5.1.
3. Войдите в свой GitHub-аккаунт (не в аккаунт владельца):

   ```powershell
   gh auth login
   ```

   Выберите `GitHub.com` → `HTTPS` → `Login with a web browser`.
4. Получите актуальный репозиторий:

   ```powershell
   git clone https://github.com/YaroslavPetrushenko/GorizontLauncher.git
   cd GorizontLauncher
   ```

   Если репозиторий уже есть — обновите его перед работой:

   ```powershell
   git pull
   ```

Проверка:

```powershell
gh auth status
python --version
```

### Выпуск новой сборки одной командой

Из корня репозитория:

```powershell
.\tools\Publish-Modpack.ps1 `
  -Source "C:\Users\me\Downloads\sborka.zip" `
  -Version 4.3.0 `
  -Notes "Добавлен мод Example, обновлены Create и JEI."
```

Вместо zip можно указать обычную папку сборки:

```powershell
.\tools\Publish-Modpack.ps1 -Source "E:\GorizontPack" -Version 4.3.0 -Notes "Что изменилось"
```

Что дальше:

1. Скрипт сам соберёт и проверит архив, загрузит временный исходник и запустит workflow **Publish modpack**.
2. В консоли появится ссылка на запуск и статус `waiting`.
3. **Владелец репозитория** получает запрос на подтверждение и нажимает Approve (где именно — см. ниже).
4. После подтверждения workflow подписывает архив и публикует релиз `pack-4.3.0` с `modpack.zip` и `modpack.sig`.
5. Скрипт сам увидит успех, напишет ссылку на релиз и удалит временный prerelease.

> Закрытый ключ подписи сопровождающему **не нужен**. Подпись выполняет GitHub Actions.

### Проверка без публикации (dry-run)

```powershell
.\tools\Publish-Modpack.ps1 -Source "C:\Users\me\Downloads\sborka.zip" -Version 4.3.0 -DryRun
```

Dry-run:

- собирает архив и `manifest.json` с версией `4.3.0`;
- проверяет архив валидатором;
- запускает workflow и требует подтверждения владельца, потому что используется боевой ключ;
- подписывает архив и проверяет подпись публичным ключом лаунчера;
- **не создаёт** тег и релиз `pack-4.3.0`;
- удаляет временный prerelease после успеха.

Dry-run можно повторять с тем же номером версии, пока официальный релиз не опубликован.

---

## Что подготовить в папке сборки

Сборка — это папка с содержимым, которое должно оказаться у игрока. Типичный состав:

```text
GorizontPack\
├── mods\              только .jar для Minecraft 1.21.1 и NeoForge
├── config\            настройки модов
├── defaultconfigs\    конфиги по умолчанию (если используются)
├── resourcepacks\     только разрешённые ресурспаки
├── shaderpacks\       шейдеры (если нужны)
└── schematics\        схемы (если нужны)
```

Что **не нужно** класть в источник:

- `versions\` — клиент Minecraft/NeoForge лаунчер устанавливает сам;
- `logs\`, `crash-reports\`, `debug\`, `.mixin.out\`;
- `saves\`, `screenshots\`, `downloads\`, `server-resource-packs\`;
- `options.txt`, `servers.dat`, `usercache.json`, `usernamecache.json` — это личные файлы игрока;
- `manifest.json` старой версии — скрипт создаст правильный сам;
- **Xray-ресурспаки** — валидатор отклонит архив с настоящим Xray-паком в `resourcepacks\`.

Подробнее про изменения:

- **Добавить мод** — положите `.jar` в `mods\`. Убедитесь, что он для Minecraft 1.21.1 и NeoForge.
- **Убрать мод** — удалите его `.jar` из `mods\`. При обновлении у игроков старый jar будет убран лаунчером.
- **Обновить мод** — замените старый jar новым. Не оставляйте две версии одного мода.
- **Изменить конфиг** — отредактируйте файл в `config\` (или `defaultconfigs\`).
- **Добавить ресурспак/шейдер** — положите архив в соответствующую папку.

`-Source` в скрипте принимает:

- папку, внутри которой лежит `mods\` (как `GorizontPack` выше);
- `.zip` с такой папкой в корне;
- `.zip`, внутри которого одна обёртывающая папка, например `sborka\mods\...`.

Ставить лаунчер или Minecraft рядом со сборкой для публикации не требуется.

Пример набора параметров для изменения версии NeoForge (по умолчанию используется `266`, то есть NeoForge `21.1.266`):

```powershell
.\tools\Publish-Modpack.ps1 -Source "E:\GorizontPack" -Version 4.3.0 -LoaderVersion 267
```

---

## Версионирование

Формат версии: `X.Y.Z`, только цифры и точки.

- Обычное исправление/обновление модов: `4.2.2` → `4.2.3` или `4.3.0`.
- **Новая версия всегда должна быть выше последней опубликованной.**
- Официальный тег всегда `pack-<версия>`, например `pack-4.3.0`.
- Тег и версию уже опубликованного релиза повторять нельзя: релиз неизменяемый.
- Если ошиблись до публикации — исправьте исходник и запустите снова с тем же номером (dry-run) или новым номером для боевого выпуска.
- Если ошиблись уже после публикации — исправьте сборку и выпустите следующий номер, например `4.3.1`. Старый релиз не редактируется.

Скрипт и workflow сами проверяют, что:

- версия выглядит как `X.Y.Z`;
- релиза `pack-X.Y.Z` ещё нет;
- тега `pack-X.Y.Z` ещё нет;
- версия выше последней опубликованной `pack-*`.

Технические временные теги `source-X.Y.Z-<timestamp>` создаются только для передачи исходника в Actions, помечаются как prerelease и удаляются после успеха. Лаунчер их игнорирует.

---

## Способ 1: скрипт Publish-Modpack.ps1 (рекомендуется)

Файл: [`tools/Publish-Modpack.ps1`](../tools/Publish-Modpack.ps1)

### Параметры

| Параметр | Обязателен | По умолчанию | Назначение |
|---|---:|---|---|
| `-Source` | да | — | Папка сборки или `.zip` с ней |
| `-Version` | да | — | Новая версия `X.Y.Z` |
| `-Notes` | нет | `Сборка X.Y.Z.` | Описание изменений для релиза GitHub (поддерживает несколько строк) |
| `-LoaderVersion` | нет | `266` | Версия NeoForge после `21.1.` |
| `-DryRun` | нет | выкл. | Проверить и подписать, но не публиковать релиз |
| `-KeepSourceRelease` | нет | выкл. | Не удалять временный prerelease после успеха (отладка) |
| `-Repo` | нет | `YaroslavPetrushenko/GorizontLauncher` | Репозиторий (менять не нужно) |

### Многострочное описание изменений

```powershell
.\tools\Publish-Modpack.ps1 -Source "E:\GorizontPack" -Version 4.3.0 -Notes @"
Добавлены:
- мод Example;
- новая структура.

Убраны:
- старый мод Old.

Обновлены Create, JEI, Sodium.
"@
```

### Что скрипт делает по шагам

1. Проверяет `gh auth status`, доступ к репозиторию и что версия выше последней.
2. Если `-Source` — zip, распаковывает его во временную папку; если папка с одной обёрткой — находит `mods\`.
3. Вызывает [`tools/New-ModpackZip.ps1`](../tools/New-ModpackZip.ps1): создаёт `manifest.json` и `modpack-source.zip` с оптимальным сжатием.
4. Запускает [`tools/validate-modpack.py`](../tools/validate-modpack.py) — проверка манифеста, путей, размера и запрещённых Xray-паков.
5. Создаёт временный **prerelease** `source-<версия>-<timestamp>` с одним вложением `modpack-source.zip`.
6. Запускает workflow [`Publish modpack`](../.github/workflows/publish-modpack.yml) с параметрами `version`, `source_release`, `notes`, `dry_run`.
7. Показывает ссылку на запуск и раз в несколько секунд опрашивает GitHub (устойчиво к кратковременным обрывам связи).
8. При успехе печатает ссылку на `pack-<версия>`, проверяет состав вложений и удаляет временный prerelease.
9. При ошибке workflow оставляет временный prerelease и печатает его тег: можно перезапустить упавшую job в GitHub Actions или запустить публикацию заново с исправленным исходником/новым номером версии.

Скрипт **ничего не коммитит и не пушит в `main`**. Сборка хранится в GitHub Releases, а не в git-истории.

Если сорвалась связь с GitHub во время ожидания, скрипт не считает это ошибкой workflow: он продолжает опрашивать статус. Если сам скрипт был закрыт, откройте **Actions → Publish modpack** и найдите запуск по версии в заголовке.

---

## Способ 2: вручную через сайт GitHub

Этот способ не требует локального `gh` и закрытого ключа, но больше шагов.

### 1. Собрать архив с манифестом

В PowerShell из репозитория:

```powershell
.\tools\New-ModpackZip.ps1 -Source "E:\GorizontPack" -PackVersion "4.3.0" -LoaderVersion "266" -Output "modpack-source.zip"
python tools\validate-modpack.py --zip modpack-source.zip --version "4.3.0"
```

Внутри `modpack-source.zip` должен быть `manifest.json` с `"pack_version": "4.3.0"` и папка `mods\`.

### 2. Загрузить архив как временный prerelease

На GitHub: **Releases → Draft a new release** (или через `gh release create`):

- tag: `source-4.3.0` (временный, не `pack-4.3.0`);
- отметьте **This is a pre-release**;
- прикрепите архив с именем **строго `modpack-source.zip`**;
- опубликуйте prerelease (нужно именно опубликовать prerelease, черновик workflow не сможет скачать).

Через CLI:

```powershell
gh release create source-4.3.0 .\modpack-source.zip --repo YaroslavPetrushenko/GorizontLauncher `
  --target main --prerelease --title "Source for modpack 4.3.0 (temporary)" --notes "Временный исходник для публикации."
```

> Не называйте временный архив `modpack.zip`: это имя зарезервировано для официальной сборки. Иначе его может увидеть лаунчер.

### 3. Запустить workflow вручную

GitHub → **Actions → Publish modpack → Run workflow**:

- Use workflow from: `main`;
- `version`: `4.3.0`;
- `source_release`: `source-4.3.0`;
- `notes`: что изменилось (можно пусто — будет «Сборка 4.3.0.»);
- `dry_run`: `false` для публикации или `true` для проверки.

Через CLI:

```powershell
gh workflow run publish-modpack.yml --repo YaroslavPetrushenko/GorizontLauncher --ref main `
  -f version=4.3.0 -f source_release=source-4.3.0 -f "notes=Что изменилось" -f dry_run=false
```

### 4. Подтверждение владельца

Запуск появится со статусом **Waiting**. Владелец репозитория должен открыть его и нажать **Review deployments → modpack-release → Approve and deploy**. Только после этого job получит доступ к секрету подписи.

### 5. Проверка и уборка

После успеха в Releases появится опубликованный `pack-4.3.0` с двумя файлами. Временный prerelease `source-4.3.0` удалите вручную (или через `gh release delete source-4.3.0 --cleanup-tag`).

---

## Что именно проверяет и делает GitHub Actions

Workflow: [`.github/workflows/publish-modpack.yml`](../.github/workflows/publish-modpack.yml)

### Защита и условия запуска

- Job выполняется в окружении **`modpack-release`**.
- У окружения обязательный ревьюер — `YaroslavPetrushenko`; без подтверждения job остаётся `waiting`, шаги не выполняются и секрет недоступен.
- Запуск только вручную (`workflow_dispatch`): кнопкой в Actions или командой `gh workflow run` из `Publish-Modpack.ps1`.
- `concurrency: publish-modpack-<версия>` не даёт одновременно подписывать две сборки с одним номером.
- Права токена ограничены `contents: write` — создание релиза/тега и чтение исходного prerelease.

### Проверка версии

- `version` соответствует `^\d+\.\d+\.\d+$`.
- `source_release` — простой тег без пробелов и слешей.
- Релиз `pack-<версия>` уже существует? Ошибка.
- Тег `pack-<версия>` уже существует? Ошибка.
- `version` должна быть больше последней опубликованной `pack-*` (сравнение числовых частей, не строк).

### Проверка исходного архива (`validate-modpack.py`)

Архив `modpack-source.zip` скачивается из prerelease, копируется в `work/out/modpack.zip` и проверяется **до** доступа к ключу:

- это корректный ZIP, не пустой, целостность записей (`testzip`) в порядке;
- не более 20 000 файлов и не более 8 ГиБ в распакованном виде;
- нет абсолютных путей, дисков (`C:`), `..`, обратных slash-выходов и дубликатов имён (Windows не различает регистр);
- в корне есть `manifest.json` без BOM (UTF-8 BOM ломает чтение лаунчером);
- JSON валиден и содержит:

  ```json
  {
    "schema_version": 1,
    "pack_id": "gorizont",
    "pack_version": "<версия из запуска>",
    "minecraft_version": "1.21.1",
    "loader": { "type": "neoforge", "version": "<число>" }
  }
  ```

- в `resourcepacks/` нет настоящего Xray-пака (имя содержит `xray`, `x-ray`, `x_ray`, `x ray` или `рентген`, размер больше нуля). Нулевая заглушка `Xray_Ultimate_26.X_v5.4.0.zip`, которая перезаписывает старый Xray у игроков, допустима: в ней 0 байт.

### Подпись

1. Ключ берётся из `secrets.PACK_SIGNING_KEY` окружения `modpack-release`.
2. Проверяется, что это base64 от 32 байт (Ed25519 private key).
3. Ключ записывается во временный файл `$RUNNER_TEMP/pack-signing.key` с правами `600` только на время шага.
4. `python tools/sign-modpack.py --zip work/out/modpack.zip --key ...` создаёт `work/out/modpack.sig`: Ed25519-подпись от SHA-256 всего файла архива.
5. Временный файл ключа удаляется.
6. Отдельный шаг проверяет подпись публичным ключом, вшитым в лаунчер: `a8m9ZliWQz/Ty2SCl4iE/boPMs+ovtc6tPefWxH5go4=`. Если ключ в секрете не тот, job упадёт **до** создания релиза.
7. В лог выводится SHA-256 архива и версия манифеста. Сам ключ в логах замаскирован.

### Публикация

Только если `dry_run=false`:

```bash
gh release create "pack-$VERSION" work/out/modpack.zip work/out/modpack.sig \
  --target main --title "Сборка $VERSION" --notes-file ...
```

Оба файла прикрепляются **сразу при создании релиза**. Если notes пустые — используется `Сборка <версия>.`. После создания workflow проверяет, что релиз содержит нужные asset'ы. `modpack.sig` не имеет расширения `.zip`, а `dry_run` вообще не доходит до этого шага.

---

## Резервный способ: подпись локальным ключом

Этот способ нужен владельцу, если GitHub Actions недоступен, либо для отладки самого архива. Он требует закрытый ключ, поэтому **не подходит для передачи другому сопровождающему**.

Что нужно:

- закрытый ключ `%USERPROFILE%\.gorizont-keys\pack-signing.key` (base64 Ed25519, 32 байта);
- Python с пакетом `cryptography` (`pip install cryptography`);
- `gh auth login` под владельцем.

Ключ нельзя класть в репозиторий, в issues, в релизы или в переписку. Потеря ключа означает, что новые сборки не сможет проверить текущая версия лаунчера, пока не выйдет новый лаунчер с новым публичным ключом.

### Шаги

```powershell
# 1. Собрать архив с manifest.json (версия внутри архива)
.\tools\New-ModpackZip.ps1 -Source "E:\GorizontPack" -PackVersion "4.3.0" -LoaderVersion "266" -Output "modpack.zip"

# 2. Проверить его тем же валидатором
python tools\validate-modpack.py --zip modpack.zip --version "4.3.0"

# 3. Подписать (рядом появится modpack.sig)
python tools\sign-modpack.py --zip modpack.zip

# 4. Убедиться, что версия выше и релиза/тега ещё нет, затем опубликовать оба файла сразу
gh release create pack-4.3.0 modpack.zip modpack.sig --repo YaroslavPetrushenko/GorizontLauncher `
  --target main --title "Сборка 4.3.0" --notes "Что изменилось: ..."
```

Проверить подпись локально можно так:

```powershell
@'
import base64, hashlib, sys
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
pub = "a8m9ZliWQz/Ty2SCl4iE/boPMs+ovtc6tPefWxH5go4="
zip_bytes = open("modpack.zip", "rb").read()
sig = base64.b64decode(open("modpack.sig").read().strip())
Ed25519PublicKey.from_public_bytes(base64.b64decode(pub)).verify(sig, hashlib.sha256(zip_bytes).digest())
print("Подпись верна, SHA-256:", hashlib.sha256(zip_bytes).hexdigest())
'@ | python -
```

Если ошиблись с уже опубликованным релизом — не пытайтесь перезаливать файлы в него. Выпустите следующий номер версии. Неудачный черновик до публикации можно удалить.

---

## Что происходит у игрока после публикации

- Лаунчер проверяет обновления при запуске, при нажатии «Играть», периодически каждые 5 минут (когда игра не запущена) и сразу после выхода из Minecraft.
- Он выбирает релиз с тегом `pack-*` и вложением `modpack.zip`, сравнивает версию с установленной. Новая версия должна быть строго выше.
- Скачивает `modpack.zip`, скачивает `modpack.sig`, проверяет Ed25519-подпись от SHA-256. Неподписанный или изменённый архив не устанавливается.
- После проверки распаковывает архив в папку игры.
- Моды из новой сборки заменяются. Моды старой сборки, которых больше нет в новой, убираются в `mods-old`, чтобы две версии одного мода не загружались вместе.
- Моды, которые игрок сам скачал в «Доп. модах», на время обновления откладываются и возвращаются после установки.
- Лишние `.jar`, не входящие ни в сборку, ни в скачанные игроком, переносятся в `mods-removed`. Исключение — `.jar`, распознанный на Modrinth как подходящий для 1.21.1/NeoForge: он добавляется в «Мои моды».
- Настоящие Xray-ресурспаки лаунчер 1.4.11+ удаляет из `resourcepacks`; пустая заглушка старого Xray также удаляется.

Временные prerelease `source-*` и другие релизы без `modpack.zip` лаунчер не выбирает. Официальный релиз обязан иметь тег `pack-X.Y.Z` и оба asset'а.

---

## Права, ключи и безопасность

### Кто что может

| Кто | Возможности |
|---|---|
| Игрок | Получает обновления автоматически; ключи и доступ к репозиторию не нужны |
| Сопровождающий с ролью Write | Может подготовить архив, запустить `Publish-Modpack.ps1`, создать временный `source-*` prerelease, запустить workflow и смотреть логи. **Не может прочитать секрет подписи** |
| Владелец (admin) | Подтверждает запуск окружения `modpack-release`, публикует подпись, управляет доступом и секретами |

### Где хранится ключ подписи

- Приватный ключ лежит в секрете **окружения** `modpack-release` под именем `PACK_SIGNING_KEY`.
- В обычных repository secrets его нет; в git, в релизах и в логах его тоже нет.
- Доступ к секрету получает только job, которой владелец одобрил deployment в окружении.
- Ревьюер окружения: `YaroslavPetrushenko`; self-review разрешён, чтобы владелец мог подтверждать свои запуски.
- Локальная резервная копия ключа у владельца: `%USERPROFILE%\.gorizont-keys\pack-signing.key`. Её нельзя терять и нельзя коммитить.
- При смене ключа в секрете нужно одновременно выпустить новую версию лаунчера с соответствующим публичным ключом; старые лаунчеры доверяют только старому ключу.

### Важное ограничение доступа Write

Роль Write в репозитории доверяет человеку менять код и файлы `.github/workflows`. Секрет подписи сборки и ключ подписи лаунчера вынесены в защищённые environments с ревьюером-владельцем. Официальная сборка лаунчера 2.0.0+ больше не получает `GORIZONT_HMAC_SECRET` и `CURSEFORGE_API_KEY`: общий HMAC удалён из протокола, а сторонний API-ключ нельзя держать в публичном клиенте. Проверьте, что старые значения этих repository secrets удалены/отозваны, и выдавайте Write только доверенным людям (Settings → Collaborators → Remove). Ключ подписи установщиков лаунчера — отдельный секрет `LAUNCHER_SIGNING_KEY` окружения `launcher-release`; он не подписывает модпаки.

На 02.01.2027 оба старых repository secrets (`CURSEFORGE_API_KEY`, `GORIZONT_HMAC_SECRET`) удалены из GitHub, старые CI-артефакты с ними очищены. Старый ключ CurseForge при этом нужно отозвать в панели провайдера; оставшиеся исторические релизы лаунчера не удалялись и не являются безопасными сборками. Полная процедура — [HANDOFF-COMPLETE.md](HANDOFF-COMPLETE.md).

Перед нажатием Approve владелец видит версию и запуск; если в репозиторий были посторонние изменения workflow, их стоит проверить.

---

## Частые проблемы

| Симптом | Причина и решение |
|---|---|
| `Версия X должна быть выше последней опубликованной Y` | Увеличьте версию. Посмотреть последнюю: GitHub → Releases или `gh release list --repo YaroslavPetrushenko/GorizontLauncher` |
| `Release pack-X already exists` / `Tag pack-X already exists` | Номер уже занят. Опубликованные релизы неизменяемы — берите следующий номер |
| Workflow висит в `waiting`, шагов нет | Ждёт подтверждения владельца в окружении `modpack-release`. Владелец: открыть запуск → **Review deployments → Approve and deploy** |
| `Нужен GitHub CLI с выполненным gh auth login` | Установить GitHub CLI и выполнить `gh auth login` под своим аккаунтом |
| `Нет доступа к репозиторию` / `gh: Not Found` | Принять приглашение в репозиторий, проверить роль Write и `gh auth status` |
| `python` не найден | Установить Python 3 с Add to PATH или использовать `py -3`; проверить `python --version` |
| `Архив не прошёл проверку` | Читать строку `ERROR:` над таблицей. Частые причины: неверная версия внутри `manifest.json`, BOM, отсутствует `mods`, настоящий Xray в `resourcepacks`, опасные пути |
| `В сборке нет папки mods` | Указан не тот путь или zip без `mods\`; для zip с одной обёрткой папка находится автоматически |
| Workflow упал на `PACK_SIGNING_KEY is not configured` или `not a base64 Ed25519 private key` | Повреждён/отсутствует секрет окружения. Владелец проверяет `PACK_SIGNING_KEY` в Settings → Environments → `modpack-release` |
| Workflow упал на проверке подписи | Секрет не соответствует публичному ключу лаунчера. Нужен правильный приватный ключ; не публикуйте релиз |
| Скрипт пишет `Workflow завершился с ошибкой`, но временный prerelease остался | Открыть ссылку запуска, посмотреть логи упавшего шага. После исправления: rerun failed jobs либо удалить `source-…` и запустить скрипт снова (версия может быть той же, пока `pack-*` не опубликован) |
| После Approve скрипт не видит завершение | Скрипт сам опрашивает статус; при обрыве связи просто продолжает. Если закрыт — смотреть Actions → Publish modpack |
| Не получается загрузить `-Notes` с переносами строк | Использовать here-string `-Notes @" ... "@` или запустить вручную через сайт с полем notes |
| Игроки не получили сборку | Проверить, что релиз опубликован (не draft, не prerelease), тег `pack-X.Y.Z` и в нём ровно `modpack.zip` и `modpack.sig`. `source-*` игрокам не предназначены |
| `gh run watch` оборвался с сетевой ошибкой | Это исправлено в `Publish-Modpack.ps1`: он опрашивает запуск с повторами. Обновите скрипт через `git pull` |

---

## Полезные файлы репозитория

| Файл | Назначение |
|---|---|
| [`tools/Publish-Modpack.ps1`](../tools/Publish-Modpack.ps1) | Одна команда для сопровождающего: сборка, проверка, запуск Actions, ожидание, уборка |
| [`tools/New-ModpackZip.ps1`](../tools/New-ModpackZip.ps1) | Собирает zip и `manifest.json` из папки/архива; удаляет `versions` |
| [`tools/validate-modpack.py`](../tools/validate-modpack.py) | Проверка структуры, манифеста, путей, размера и Xray до подписи |
| [`tools/sign-modpack.py`](../tools/sign-modpack.py) | Ed25519-подпись архива; используется Actions и локальным резервным способом |
| [`.github/workflows/publish-modpack.yml`](../.github/workflows/publish-modpack.yml) | Workflow **Publish modpack**: проверка, подпись в защищённом окружении, публикация |
| [`.github/workflows/build.yml`](../.github/workflows/build.yml) | Сборка самого лаунчера по тегам `launcher-v*` (не сборок) |
| [`docs/MODPACK.md`](MODPACK.md) | Этот документ |

### Короткая шпаргалка

```powershell
# обновить инструкции и скрипты у себя
git pull

# проверить сборку без публикации
.\tools\Publish-Modpack.ps1 -Source "C:\path\sborka.zip" -Version 4.3.0 -DryRun

# опубликовать (после Approve владельца появится релиз pack-4.3.0)
.\tools\Publish-Modpack.ps1 -Source "C:\path\sborka.zip" -Version 4.3.0 -Notes "Что изменилось"

# посмотреть релизы сборок
gh release list --repo YaroslavPetrushenko/GorizontLauncher

# экстренная локальная подпись у владельца
.\tools\New-ModpackZip.ps1 -Source "E:\GorizontPack" -PackVersion "4.3.0" -Output "modpack.zip"
python tools\validate-modpack.py --zip modpack.zip --version "4.3.0"
python tools\sign-modpack.py --zip modpack.zip
gh release create pack-4.3.0 modpack.zip modpack.sig --repo YaroslavPetrushenko/GorizontLauncher --title "Сборка 4.3.0" --notes "Что изменилось"
```
