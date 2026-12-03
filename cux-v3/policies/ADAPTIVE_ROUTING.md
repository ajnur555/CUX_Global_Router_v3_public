# Adaptive routing

## Краткий результат по этапам

Текущий main обязательно фиксирует исход завершённого этапа, провал/блокировку или обнаруженную после принятия регрессию одной короткой строкой в локальном `quality-log.txt` по `QUALITY_LOG.md`. Это не дополнительный большой JSONL: только stage-id, type/class, реальная модель/effort, outcome, checks, audit, rework и regressions. Нет данных — `unknown`, не ноль. Журнал создаётся лениво; обычно читаются последние 10–20 строк. Не передавай его автоматически субагентам/внешним AI и не публикуй в Git. Последующие события одного этапа не считаются новыми задачами; сравнение только сопоставимых этапов. Порогов обучения и разрешений на изменение моделей этот журнал не отменяет.

Allowed v4 fields: task_signature, base_class, task_flags, coordinator_profile, worker_profiles, provider/mode, capability_verified_at, outcome, attempts, tests_passed, rework_count, regression_count, optional subjective quality_score, failure_code, fallback_profile, timestamp and machine_id. При наличии поддерживаемого поля можно сохранять только обезличенный input/evidence hash для определения delta и повторного чтения; raw prompt/content, пользовательские файлы и персональные пути не сохраняются.

Forbidden: prompts, contents/source code, original filenames, personal paths, credentials, cookies, tokens, session IDs and billing data.

Each machine appends to its own JSONL. The reader accepts legacy v3 read-only and normalizes its class, but legacy events lacking rework/regression evidence are never objective-complete. The writer emits v4 only.

A preference is eligible only after at least 10 objective-complete comparable events for every compared route and at least 30 objective-complete events in the selected window. Ranking uses outcome, tests, rework, regressions and attempts. Subjective `quality_score` is displayed only as context and is never sufficient for preference or downgrade. Age decay applies; current availability/capability is always rechecked.

GPT-6.2 Sol Medium is the ordinary/pre-release coordinator; GPT-6 Luna is used for coding at max effort on every Luna profile. Complexity, events, and route preferences never lower Luna effort. External routes are optional and require current-task user authorization. Route comparison requires the objective thresholds above, an exact proposed diff and explicit user confirmation.

Learner различает provider/model failure от auth, transport, quota, overload, wrapper/config и acceptance failure. Он не делает Astra High/XHigh/Max автоматическим preference или fallback: для них сохраняется отдельное подтверждение, кроме прямо разрешённого обязательного Astra High/XHigh release review архитектуры/сложной безопасности по GITHUB_RELEASE.md. Astra Max всегда требует отдельного подтверждения; learner не расширяет данное исключение.

Learner/review cannot edit AGENTS, developer instructions, profiles, registry, permissions, safety or provider enablement and cannot create schedules. Daily review is proposal-only and follows `DAILY_REVIEW.md`.

Обязательный publisher релиза — GPT-6.2 Sol Max. Learner не понижает эту модель/effort и не отменяет обязательное Astra review по одному cost score; качество и compact quality-log отслеживаются без автоматической смены правил.
