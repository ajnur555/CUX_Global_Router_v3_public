# Установка и обновление CUX v3.5

## Перед началом

1. Скопируйте или клонируйте публичный репозиторий в отдельную папку. Проверьте `AGENTS.md`, `cux-v3/policies/` и `manifest.json`.
2. Убедитесь, что доступная модель, роли и инструменты совпадают с возможностями вашей установки Codex. Профили не переключают runtime автоматически.
3. Сохраните собственные инструкции и конфигурацию перед установкой. Не добавляйте в репозиторий `.env`, ключи, cookies, сессии, рабочие журналы или файлы клиентов.
4. Настройте свой remote DEV server `<DEV_HOST>` и подтверждённый SSH host key для тестов. Публичный комплект не выдаёт доступ к серверу.

## Windows

Требуется PowerShell 7+ (`pwsh`) и существующий `CODEX_HOME` с `config.toml`. Команды выполняются из корня публичной копии. Скрипты готовят план и резервную копию перед изменением установленного CUX.

```powershell
$env:CODEX_HOME = (Join-Path $env:USERPROFILE '.codex')
pwsh -NoProfile -File .\scripts\prepare-install.ps1 -Output .\install-plan.json
$planHash = (Get-FileHash -LiteralPath .\install-plan.json -Algorithm SHA256).Hash.ToLowerInvariant()
# Прочитайте install-plan.json и убедитесь, что целевой CODEX_HOME и изменения верны.
pwsh -NoProfile -File .\scripts\install.ps1 -Plan .\install-plan.json -ApprovedPlanSha256 $planHash
pwsh -NoProfile -File .\scripts\verify.ps1
```

`install-plan.json` содержит локальные пути и не предназначен для Git. Если присутствует `AGENTS.override.md`, подготовка штатно остановится до ручного решения о режиме. Для отката используйте путь `backup` из результата установки:

```powershell
pwsh -NoProfile -File .\scripts\rollback.ps1 -BackupPath '<BACKUP_PATH>' -Preview
pwsh -NoProfile -File .\scripts\rollback.ps1 -BackupPath '<BACKUP_PATH>' -Apply
pwsh -NoProfile -File .\scripts\verify.ps1
```

После установки или отката начните новую сессию Codex, чтобы она прочитала актуальные инструкции.

## macOS и Linux

Публичный комплект содержит переносимые правила, профили, JSON, Python-инструменты и отдельные PowerShell-скрипты. Автоматический `install.ps1` разработан для Windows; на macOS/Linux используйте ручное подключение и сохраните собственные файлы до замены. Пример для shell:

```sh
export CODEX_HOME="${CODEX_HOME:-$HOME/.codex}"
mkdir -p "$CODEX_HOME/agents" "$CODEX_HOME/cux-v3"
cp "$CODEX_HOME/AGENTS.md" "$CODEX_HOME/AGENTS.md.before-cux" 2>/dev/null || true
cp ./AGENTS.md "$CODEX_HOME/AGENTS.md"
cp ./agents/*.toml "$CODEX_HOME/agents/"
cp -R ./cux-v3/. "$CODEX_HOME/cux-v3/"
```

Перед копированием просмотрите существующие `AGENTS.md` и профили: сохраняйте более строгие требования своего проекта и не перезаписывайте чужие настройки без решения владельца. Для отката восстановите сохранённые файлы и удалите только те новые файлы, которые вы сами добавили. После изменения начните новую сессию Codex. Python 3 и Node.js устанавливаются по фактической потребности выбранных инструментов; `.ps1` требуют PowerShell 7+ и могут иметь Windows-специфичные предпосылки.

## Проверки публичного snapshot

Запускайте проверки в изолированном временном каталоге вашего `<DEV_HOST>` с отдельными CPU/RAM/PID/time limits и очисткой своего run. Не используйте production DB или реальные provider credentials. Примеры команд внутри изолированной копии:

```sh
python3 tests/check-routing-v2.py
python3 -m unittest tests.test_cux_handoff
pwsh -NoProfile -File scripts/verify.ps1
```

`verify.ps1` проверяет установленный `CODEX_HOME`, поэтому для теста комплекта на DEV сначала подготовьте отдельный тестовый `CODEX_HOME` и примените к нему план установки. Не интерпретируйте `PASS` другого snapshot как результат вашей версии. После прогона заберите компактный результат, остановите собственные процессы и удалите только свою тестовую папку.

## Воспроизводимый публичный экспорт

Релизер работает с двумя отдельными checkout. Приватный checkout остаётся приватным; в публичный не копируются его `.git`, рабочие артефакты и данные доступа. Для каждого следующего выпуска:

1. Завершите согласованный private commit/push штатным релизным процессом и запишите опубликованный SHA.
2. Запустите `scripts/build-public-export.py` из публичного checkout, указав приватный source checkout, публичный output и требуемый private SHA. Включите проверку, что этот SHA уже опубликован в приватном remote. Скрипт отбирает разрешённые файлы, применяет `public-overrides/`, выполняет Leak Gate и пересчитывает manifest.
3. Если скрипт вернул код 1 или Leak Gate нашёл совпадение, остановите публичный выпуск и исправьте только публичную сборку. Если публичное дерево не изменилось, commit/push не нужен.
4. Если согласие на выпуск охватывает публичный diff, для изменившейся сборки создайте один новый публичный commit с русским описанием изменений и отправьте его в публичный remote. Проверьте SHA удалённой ветки чтением обратно. Первый публичный репозиторий и первый push требуют отдельного решения владельца.

Конкретные аргументы builder смотрите через `python3 scripts/build-public-export.py --help`. Первый публичный выпуск создаёт новый репозиторий и ровно один initial commit без приватной Git-истории. Откат публичного выпуска — новый исправляющий commit или отмена публикации по правилам GitHub; приватный source при экспорте не изменяется.
