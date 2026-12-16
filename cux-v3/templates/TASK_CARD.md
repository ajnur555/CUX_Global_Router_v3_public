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

## Запуск из корня комплекта

```text
python -I -B cux-v3/tools/cux_stream_guard.py --stage wip --tasks-dir REGISTRY
python -I -B cux-v3/tools/cux_stream_guard.py --stage plan --card REGISTRY/ID.json --tasks-dir REGISTRY
python -I -B cux-v3/tools/cux_stream_guard.py --stage pre-install --card REGISTRY/ID.json --tasks-dir REGISTRY --diff CHANGE.diff
python -I -B cux-v3/tools/cux_stream_guard.py --stage release --card REGISTRY/ID.json --tasks-dir REGISTRY --diff CHANGE.diff
```

Подставь реальные пути и интерпретатор Python 3.11+ (`python3` на macOS). Перед нарезкой проведи ревизию WIP и проверь plan. Для двух последующих вызовов получи полный UTF-8 diff проверяемых коммитов через `git diff --no-color --no-ext-diff --no-textconv --output=CHANGE.diff BASE_SHA TARGET_SHA`. Сверь перечень changed_files с теми же ревизиями. При смене цели пересними diff.

Разбери JSON `errors`, `warnings` и `findings`. Устрани причину отказа. Ревизия wip выделяет STALE_WIP и PARK_OR_FINISH для действий владельца. Адресные проверки разрешают завершить саму просроченную задачу. Выпуск требует кода 0 и подтверждения остальных критериев проекта. CLI не измеряет runtime, не доказывает отсутствие дефектов и не меняет статусы сам.
