# Карточка задачи

Применяй [TASK_SEPARATION.md](../policies/TASK_SEPARATION.md). Веди карточку рядом с CHECKPOINT. Один модуль, поток A–E, результат, владелец, критерии, зависимости и ссылки на версию, GitHub Issue, ветку, PR и трекер. Укажи тип трекера, ZD/DI, Release Train, исходный SHA и рабочее окружение. Приложи датированные источники для CB-1–4, G1–G4, smoke и трёх фаз G4, обеих стадий DoD и подтверждений закрытия.

## Данные для CLI

В выделенном локальном реестре проекта храни по одному UTF-8 файлу `<id>.json` на задачу. Ниже заготовка, перед работой замени поля фактическими данными. Файлы верхнего уровня `*.json` содержат минимум id, module, status и updated_at с часовым поясом. Текущая карточка также содержит все поля проверки. Состояния работы — PLANNED, WIP, STALE_WIP, PARKED, DONE.

```json
{
  "id": "", "module": "", "stream": "", "status": "PLANNED",
  "updated_at": "", "base": "origin/main", "changed_files": [],
  "tracking_parity": null, "rollback": null,
  "runtime_sha": null, "main_sha": null, "resource_incident": null,
  "migrations": null, "backup_verified": null, "wal_within_rpo": null,
  "paths": {"deploy": [], "runtime": []}
}
```

Внеси полные SHA, логические значения true/false по результатам чтения и пути относительно корня Git с разделителем `/`. Для переименования или копирования укажи оба пути. В paths добавь glob-шаблоны проектных скриптов и runtime-сервисов сверх стандартных. `migrations` отражает весь релиз. `resource_incident` покрывает все признаки CB-2. `wal_within_rpo` подтверждает непрерывность и допустимую давность WAL. Не подменяй неизвестное значение разрешающим.

## Зоны ответственности при наличии cux-zones.json

Назначь `module` по ключу в `zones` и проверь допустимый `stream`. На `plan` сохрани `zone_scope` с `mode`, `clean_zone`, `legacy_freeze` и `extra_allowed_paths`. Добавь `extra_allowed_paths` только для точных путей, явно согласованных Координатором. Укажи `approval_ref` при работе с зоной, для которой требуется отдельное решение. Флаг `allow_zones_edit: true` укажи только для отдельной утверждённой задачи по файлу зон.

На `pre-install` и `release` проверь изменённый код `clean_zone`. При 801–1000 строках запиши предупреждение `CLEAN_LOC_WARN`. С 1001 строки `CLEAN_LOC` блокирует проход в `enforce`. Исключения для LOC включают lock-файлы, `.json`, `.md`, `tests/**`, `test_*.py`, `*.test.*` и `*.spec.*`. Для `legacy_freeze` сохрани `added <= deleted`. Для изменения корневой карты проверь согласование, структуру и покрытие.

```json
{
  "extra_allowed_paths": [],
  "approval_ref": "",
  "security_review_ref": "",
  "allow_zones_edit": false
}
```

Для зоны с `security_sensitive: true` и при `SECURITY_RED_FLAG` передай diff через Координатора роли `security_officer` по [ROUTING.md](../policies/ROUTING.md). По прямому поручению владельца или Координатора проверка доступна и для остальных изменений. После `SEC_APPROVED` запиши в `security_review_ref` непустую ссылку на заключение по текущей версии. `approval_ref` подтверждает отдельное разрешение на работу. При `SEC_REJECTED` устрани воспроизводимый случай из заключения и повтори проверку. При изменении состава сверь применимость решения.

На `pre-install` и `release` guard учитывает оба пути при переименовании и исходный при удалении. По умолчанию `security_sensitive` равен `false`. При касании чувствительной зоны без ссылки срабатывает `SECURITY_GATE_REQUIRED`. В добавленных строках отключение защиты даёт `SECURITY_RED_FLAG` до записи ссылки. Добавленный секрет в нетестовом файле блокирует проход даже при наличии ссылки. `FAKE_SOURCE_TEST` требует исправить тест, проверяющий текст исходника вместо поведения. Эти блокировки действуют в `warn`. Без карты остаётся проверка добавленных строк.

В названии карточки используй предметное имя из словаря карты проекта, при необходимости добавь legacy-идентификатор в скобках.

Из корня Git guard использует базу из карточки. При вызове из другого каталога передай `--repo REPO`. Для уже зафиксированного кандидата можно передать `--target TARGET_SHA`. Для режима закрытого инвентаря остаётся действующий порядок ниже.

На `pre-install` и `release` используй полный diff от базы карточки и проверь `ZONE_BOUNDARY`, `UNMAPPED_PATH`, `ZONES_FILE_PROTECTED`, `LEGACY_RATCHET` и `CLEAN_ZONE_ISOLATION`. Для затронутой функции легаси укажи старый и новый путь, обёртку и тесты. Ревьюер сверяет предел выноса по фактическому diff. Контракт и порядок включения описаны в [TASK_SEPARATION.md](../policies/TASK_SEPARATION.md).

## Опросник №1 — анти-велосипед до кода

Перед созданием таблицы, очереди, воркера, сервиса, обёртки, нового модуля или другого механизма исполнитель записывает в плане или CHECKPOINT.md ровно четыре коротких ответа, по одной строке каждый:

1. Что уже решает похожую задачу в проекте и почему нельзя переиспользовать готовое?
2. Какой готовый стандартный инструмент или механизм платформы решает задачу без самописного велосипеда?
3. В какую ровно одну зону cux-zones.json и под каким предметным именем из docs/ARCHITECTURE_MAP.md ложится изменение?
4. Что произойдёт при сбое посередине или повторном запуске и как обеспечена идемпотентность без ручной чистки?

Для мелкой точечной правки без нового механизма допускается одна строка: «новый механизм не создаётся».

## Рельсы до кода

Для простой локальной правки внутри одного участка без смены логики рельсы не нужны: направь задачу исполнителю сразу. Для сложной задачи с логикой, очередями, `legacy_freeze` или стыком участков Координатор до начала кода получает у Архитектора 5–10 строк. Используй 6 строк ниже, дополнив при необходимости:

1. Участок и существующие входные точки:
2. Уже существующий тракт и функции:
3. Целевой путь и предметное имя из карты:
4. Стыки, потребители и сохраняемые контракты:
5. Дубли/обходы: что вынести или удалить:
6. Хрупкие тесты, которые отвязать до выноса:

## Исключение G3 для экстренной консолидации

Для SEV-1, P0 или ранее утверждённого срочного окна укажи в карточке
`"emergency_overlay_exception": {"reason": "SEV-1", "consolidation_task_id": "ID"}`.
Допустимые значения reason — `SEV-1`, `P0`, `approved_urgent_window`. Для
`approved_urgent_window` добавь непустой `approval_ref` со ссылкой на прежнее
согласование. ID должен однозначно указывать на другую карточку в этом же
REGISTRY с `stream: "A"` и `status: "PLANNED"` или `"WIP"`. Задача должна
консолидировать сервис в один полный неизменяемый каталог релиза.

На стадиях `pre-install` и `release` добавленные многослойные источники дают
ошибку G3. При корректном исключении выводится предупреждение G3. Остальные
запреты, включая hardcoded SHA в deploy, сохраняются. Проверка читает только
добавленные строки diff и распознаёт пути релизов по компонентам `release`,
`releases`, `versions`, версиям или хешам. Для нескольких источников, среди
которых есть путь без распознанной версии, проверяется подмена файлов.
В новом `zz-*.conf` или `.conf` с `overlay` в пути учитываются явные
переназначения в любом каталоге, включая `/usr/lib/app/`. В `*.service.d/`
исключены каталоги данных и журналов `/var/lib/<имя-сервиса>/` и
`/var/log/<имя-сервиса>/` со всем содержимым. Для остальных новых drop-in
в `*.service.d/` учитываются назначения внутри `/opt/<имя-сервиса>/`,
`/srv/<имя-сервиса>/`, `/usr/local/lib/<имя-сервиса>/` и `/usr/share/<имя-сервиса>/`.
Привязка пути к самому себе и несколько источников
одной версии сами по себе не считаются смешением. В файлах поставки учитываются
директивы генератора в кавычках и без них, в том числе в `echo`, `printf`
и списках шаблона. Закомментированные директивы пропускаются. Сверь фактические
монтирования и полноту каталога вручную по G3.

## Как читать решение по стадиям · CUX v3.5.1

- `plan` для A/B/C от чистой `origin/main` при активном CB-1 или сверке в E разрешает параллельную подготовку кода и изолированные DEV-тесты. Если `tracking_parity` ещё не подтверждён, ожидай `CB-4_DEV_PREP_ONLY` в `warnings`. Продолжай только при `ok: true` и проверенной базе. Запиши SHA, результат `WIP_TTL` и кто ведёт сверку в E. Сохрани фактическое значение паритета.
- `plan` для D требует `tracking_parity: true` и `resource_incident: false`. Активный откат или расхождение двух переданных SHA запрещает новые функции. Для E при CB-4 разрешена сама сверка.
- Перед `pre-install` и `release` заново подтверди `tracking_parity: true` для A–E. Иначе CB-4 возвращает код 1. Проверь также CB-1 для C/D, CB-2 для D, CB-3 для миграций, G1–G4 и Guardian. `DEV PASS` этих условий не заменяет.

## Запуск из корня комплекта

```text
python -I -B cux-v3/tools/cux_stream_guard.py --stage wip --tasks-dir REGISTRY
python -I -B cux-v3/tools/cux_stream_guard.py --stage plan --card REGISTRY/ID.json --tasks-dir REGISTRY
python -I -B cux-v3/tools/cux_stream_guard.py --stage pre-install --card REGISTRY/ID.json --tasks-dir REGISTRY --diff CHANGE.diff
python -I -B cux-v3/tools/cux_stream_guard.py --stage release --card REGISTRY/ID.json --tasks-dir REGISTRY --diff CHANGE.diff
```

Подставь реальные пути и интерпретатор Python 3.11+ (`python3` на macOS). Перед нарезкой проведи ревизию WIP и проверь plan. Для двух последующих вызовов получи полный UTF-8 diff проверяемых коммитов через `git diff --no-color --no-ext-diff --no-textconv --output=CHANGE.diff BASE_SHA TARGET_SHA`. Сверь перечень changed_files с теми же ревизиями. При смене цели пересними diff.

Разбери JSON `errors`, `warnings` и `findings`. Устрани причину отказа. Ревизия wip выделяет STALE_WIP и PARK_OR_FINISH для действий владельца. Адресные проверки разрешают завершить саму просроченную задачу. Выпуск требует кода 0 и подтверждения остальных критериев проекта. CLI не измеряет runtime, не доказывает отсутствие дефектов и не меняет статусы сам.

## Отчёт о связности

```text
python -I -B cux-v3/tools/cux_stream_guard.py --tangle-report --base BASE_SHA --target TARGET_SHA --repo REPO
```

Укажи полные SHA коммитов и корень репозитория. Без `--repo` используется текущий каталог. Отчёт читает объекты Git обеих ревизий, рабочее дерево не учитывается. Код 0 означает успешное построение отчёта, код 1 сопровождается JSON с ошибкой. Режимы проверки карточки остаются доступны через `--stage`.

В JSON `loc` содержит добавленные и удалённые строки и их баланс. `delta` показывает изменение числа файлов свыше 800 строк, локальных импортов, рёбер в циклах и пар дублирующихся скриптов. `growing_files_over_800` перечисляет выросшие файлы свыше порога, `new_imports` и `new_cyclic_edges` содержат пары путей от импортирующего файла к зависимости. Циклы вычисляются для обеих ревизий с учётом неизменённых файлов. `new_duplicate_groups` показывает группы с новыми совпадениями полного содержимого скриптов после нормализации переводов строк.

Проверка распознаёт статические импорты Python и относительные импорты JS/TS. Динамические импорты, псевдонимы, нестандартные пути и конфигурация сборщика могут остаться неучтёнными. Файлы свыше 2 МиБ и источники не в UTF-8 могут быть пропущены. `gaps` содержит обнаруженные пробелы, `limitations` описывает границы метода. Сверь изменения и пробелы с картой архитектуры перед решением Архитектора. Вектор `delta` помогает оценить связность и сам по себе не выдаёт `ARCH_APPROVED`.

## Закрытая опись Q76.4-1

Режим разрешён при отсутствии подтверждённой чистой Git-базы компонента и отдельном согласии на проект, компонент и полный SHA-256 исходной описи. Git-режим сохраняется. Описи и исходники остаются в закрытом контуре. Опись UTF-8 JSON содержит project, component и files (относительный путь → SHA-256). Карточка содержит closed_inventory с project, component, no_clean_git_base=true, consent (approved=true, project, component, base_sha256), base_root, target_root, base_manifest, target_manifest и wip (owner, version, reference, updated_at). reference равен SHA-256 файла целевой описи, target_manifest указывает на сохранённую опись, target_root — на сохранённое состояние; module равен component. base карточки равен SHA-256 исходной описи, updated_at совпадает с временем содержательного изменения WIP. changed_files перечисляет все изменения ровно один раз. Для CB-1 в потоках C/D runtime_sha и main_sha — подтверждённые полные SHA-256 описей фактического runtime и основного состояния, оба равны base; rollback=false. Сохраняй обычные поля карточки и проверки CB, G и TTL. Ссылки и неоднозначные пути запрещены.

Проверка версии и стадии из корня комплекта

```text
python -I -B cux-v3/tools/cux_stream_guard.py --version
python -I -B cux-v3/tools/cux_stream_guard.py --stage wip --card CARD --tasks-dir REGISTRY --diff CHANGE.diff
python -I -B cux-v3/tools/cux_stream_guard.py --stage plan --card CARD --tasks-dir REGISTRY --diff CHANGE.diff
python -I -B cux-v3/tools/cux_stream_guard.py --stage pre-install --card CARD --tasks-dir REGISTRY --diff CHANGE.diff
python -I -B cux-v3/tools/cux_stream_guard.py --stage release --card CARD --tasks-dir REGISTRY --diff CHANGE.diff
```

Создай описи и полный diff внутри закрытого контура (файлы вывода размещай вне обоих корней):

```text
python -I -B cux-v3/tools/cux_inventory.py manifest BASE_ROOT PROJECT COMPONENT --output BASE.json
python -I -B cux-v3/tools/cux_inventory.py manifest TARGET_ROOT PROJECT COMPONENT --output TARGET.json
python -I -B cux-v3/tools/cux_inventory.py diff BASE_ROOT TARGET_ROOT --output CHANGE.diff
```

Отдельное согласие фиксирует SHA-256 точных байтов BASE.json. Guard проверяет полный UTF-8 diff и неизменность входов; вывод `ok=false` и ненулевой код означают отказ с причиной. Изменённые бинарные файлы этим форматом не поддерживаются. Отчёт Tangle показывает метрики и пробелы статического анализа; решение Архитектора и остальные обязательные проверки сохраняются. Git SHA другого компонента не используй.

## Исходная опись JSONL Q76.4-2

Для исходной описи установи в closed_inventory `base_format="jsonl"`. Целевая опись остаётся JSON Q76.4-1. Каждая строка исходного файла содержит ровно path, bytes (целое неотрицательное число) и sha256 (64 строчные шестнадцатеричные цифры). Используй UTF-8 без BOM, LF или CRLF, последний перевод строки необязателен. Пустые строки, повторные ключи и пути, небезопасные или неоднозначные пути запрещены. SHA-256 считается по исходным байтам файла целиком, включая переводы строк.

В consent добавь decision_reference со ссылкой на решение. Владелец передаёт независимый файл основания UTF-8 JSON с полями project, component, format="jsonl", approved=true, base_sha256 и decision_reference. Значения должны совпадать с карточкой и исходной описью. Файл основания передавай отдельно абсолютным путём через --base-approval. Он должен находиться вне обоих корней и отдельно от карточки, diff и описей. Guard сверяет содержимое основания, области и неизменность байтов. Достоверность решения и независимую выдачу файла подтверждает владелец. Карточка сама по себе согласия не подтверждает. Для прежней JSON-описи этот аргумент не нужен.

Проверка установленной версии и вызовы из корня комплекта

```text
python -I -B cux-v3/tools/cux_stream_guard.py --version
python -I -B cux-v3/tools/cux_inventory.py --version
python -I -B cux-v3/tools/cux_stream_guard.py --stage wip --card CARD --tasks-dir REGISTRY --diff CHANGE.diff --base-approval ABSOLUTE_APPROVAL
python -I -B cux-v3/tools/cux_stream_guard.py --stage plan --card CARD --tasks-dir REGISTRY --diff CHANGE.diff --base-approval ABSOLUTE_APPROVAL
python -I -B cux-v3/tools/cux_stream_guard.py --stage pre-install --card CARD --tasks-dir REGISTRY --diff CHANGE.diff --base-approval ABSOLUTE_APPROVAL
python -I -B cux-v3/tools/cux_stream_guard.py --stage release --card CARD --tasks-dir REGISTRY --diff CHANGE.diff --base-approval ABSOLUTE_APPROVAL
```

Для корректного состава ожидай код 0 и `ok=true`. При изменении исходных байтов, размера, хеша, области или основания, при неполном diff и лишних файлах ожидай ненулевой код и `ok=false`. Сохраняются проверки WIP, TTL, потоков, CB, G и Tangle.
