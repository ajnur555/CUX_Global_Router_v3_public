# Blockers and policy-change escalation

Provider incident journal: on each Antigravity, Gemini AI Studio, Vertex or browser-AI failure, current main calls `cux-v3/tools/record-provider-error.ps1`. It appends one compact machine-local JSONL record under `CODEX_HOME\cux-v3-local\provider-incidents\YYYY-MM-DD.jsonl` with provider, model, stage, normalized error code/HTTP status, attempt, retry time and payload shape (kind, character count, file count). Never store raw error text, prompts, responses, paths, file names, credentials or session IDs. For repair, inspect only recent matching entries and carry forward the minimum delta, not the whole journal. The Antigravity managed wrapper records its caught failures automatically; for Gemini API and browser failures the main records the incident after the call.

## Browser ownership

Все browser/UI/provider/account/CUA вызовы выполняет только текущий main задачи. Координаторы и workers не запускают browser operator, не используют authenticated sessions и не выполняют UI-relay; они возвращают `main_browser_execution_required` и передают main только подготовленный пакет действий или анализа. Recovery circuit и checkpoint ведёт main.

## Decision boundary

Blocker — подтверждённая невозможность выполнить конкретную ветку из-за отсутствующего или отказавшего tool, access, auth, policy, permission либо capability. Не объявляй blocker из-за сложности, медленной работы или желательности более сильной модели.

Сначала проверь разрешённый fallback. Fallback можно выполнить без эскалации, если он:

- остаётся внутри уже утверждённых objective, data scope и external-action scope;
- не требует новой авторизации, покупки, paid credits, отключения защиты или расширения permissions;
- не ослабляет safety, privacy, source quality или acceptance criteria;
- не изменяет global/project rules, profiles, registry или account settings.

Причину и выбранный fallback зафиксируй в task state. Если fallback достаточен, продолжай работу и не создавай `policy_change_request`.

Внешние маршруты включаются только по отдельному разрешению текущей задачи согласно ROUTING.md. Внутренняя работа не требует внешнего preflight, двухуровневого repair или отказа providers. Если пользователь явно требует внешний результат, сохраняй bounded repair и сообщай честный blocker; не подменяй результат. Если внешний route был лишь допустимым вариантом, можно продолжить внутренним Codex в том же scope, без ожидания недоступного maintainer. Unknown outcome внешнего действия требует read-only readback до повторения.

## Branch isolation

При отсутствии достаточного fallback останови только заблокированную ветку. Сохрани её state, evidence и next action. Независимые ветки можно продолжать, если они не зависят от заблокированного результата и не расширяют пользовательский scope.

Для auth blocker используй соответствующий статус, например `paused_auth_required`. Пользователь либо самостоятельно восстанавливает вход, либо явно разрешает current main локально передать конкретно указанный секрет в названный сервис через детерминированный helper без выдачи значения модели/tool output; MFA и account recovery остаются ручными. Не собирай неуказанные credentials и не передавай секрет внешним AI, субагентам, логам или проекту. Для workspace/permission blocker используй точный target path и требуемую операцию; не записывай результат в случайный доступный каталог и не изменяй sandbox самостоятельно.

## Provider overload wait

Временная перегрузка внешнего AI provider (`429`, `503`, `RESOURCE_EXHAUSTED`, `high demand`) не является permanent blocker, исчерпанной quota или отсутствующей capability. Сохрани исходный route и checkpoint, уважай `Retry-After`, иначе используй интервалы 1, 2, 5, 10 и 15 минут. Пока provider перегружен, выполняй только независимые ветки; не повторяй уже завершённую работу и не переключай inference на внутреннюю модель автоматически.

Сообщение provider о retired/deprecated model классифицируется как `permanent_capability_failure`, не overload и не semantic failure: обнови каталог и выбери следующий разрешённый доступный model/route с evidence. Явное `Individual quota reached`, исчерпание персонального лимита или указанное время reset классифицируется как `confirmed_quota_exhausted`: сохрани reset evidence и перейди к следующему внешнему маршруту, или продолжи внутреннюю работу, если пользователь не требует именно внешний результат. Timeout после возможной записи файла классифицируется как `partial_artifact_outcome_unknown`; до retry выполни read-only path/size/hash/mtime/readback и релевантный syntax/render check.

После 30 минут без успеха ветка получает `paused_provider_overload` с redacted evidence и next retry. Это означает логическое ожидание, а не отказ: задача остаётся на исходном provider и возобновляется через task-native wait/resume. Не держи один блокирующий sleep дольше 60 секунд и не создавай постоянное расписание. Fallback допустим только при явном запросе пользователя на срочность, жёстком deadline либо доказанной долговременной недоступности; зафиксируй основание до переключения.

## Browser transport circuit

Transport timeout/channel failure is a session-scoped browser blocker distinct from auth loss, provider quota/paywall and site error. The current task main alone owns one recovery episode: initial failure plus one failed recovery, at most two transport timeouts total, one `js_reset`, two read-only recovery RPC after the original failure, and a 90-second total deadline. Do not delegate browser calls, repeat an identical call, or create extra tabs merely for diagnostics.

Before reset/checkpoint, preserve completed steps, exact target/account/shop, external actions with verified outcome, actions with unknown outcome, safe current URL/tab reference when available, and next safe action. After reset, perform one rebind using a known reference when available; otherwise one `getState`; then at most one distinct read-only verification. On the second transport timeout or deadline, open the circuit, stop only the browser-dependent branch, and store `paused_browser_transport` in existing `open_issues[]`/`decisions[]` with redacted evidence and the user's recovery action. Do not add it to a new `browser_state.status` enum.

Treat `Unable to load browser request-header policy. Retry the browser command` as `cua_request_header_policy_transport`. Until request-header policy and surface inventory load successfully, an empty browser list is `inventory_unknown`: it is not evidence of missing browser/session, auth loss, entitlement, quota, or model failure. Preserve the checkpoint; use one `js_reset`; rebind by a known tab mention/URL when available, otherwise use one `getState`; only after policy load may main run one distinct read-only `getTab`/`getBrowser` check. A repeated policy-load failure or two identical failures opens `paused_browser_transport`: stop the browser branch, do not issue a third identical call and do not silently fall back to internal Codex. Ask the user to inspect `Settings > Browser`, site access/managed browser policy and restart Codex Desktop; after restoration, perform one fresh inventory/readback before any login/auth conclusion.

If submit/upload/publish may have occurred before a timeout, store `paused_action_outcome_unknown`; never retry until read-only readback proves the action was not applied. Resume from checkpoint after recovery and do not repeat completed work. Recovery is surface-specific: built-in `@Browser` — pending approval, Settings > Browser, blocked sites/access, managed policy; policy/access blockers require workspace admin or user action. External Chrome/Edge/etc extension — Settings > Computer Use > Manage/toggle, correct browser profile, reopen/restart browser or side chat, new focused Codex task, restart desktop app, reinstall extension only after prior steps, then `/feedback` if persistent. The agent must not perform these user recovery actions without user action.

## Policy change request

Worker передаёт пакет текущему coordinator/main. Coordinator/main удаляет secrets и лишний контекст, проверяет evidence и оформляет:

```yaml
request_version: 1
origin_task: "<sanitized task/project label>"
blocked_branch: "<exact blocked subtask>"
blocker_type: "tool|access|auth|policy|permission|capability"
current_status: "paused"
observed_condition: "<exact error or missing capability>"
evidence:
  - "<minimal redacted check and timestamp>"
impact: "<what cannot be completed; which independent work continues>"
permitted_fallbacks_attempted:
  - route: "<route or none>"
    outcome: "<result>"
requested_decision: "<specific decision required>"
proposed_exact_diff_or_action: |
  <exact unified diff, exact permission/action, or
  "no file diff; user must restore authentication">
targets:
  - "<exact file, setting, permission or capability>"
risks:
  - "<material risk>"
rollback: "<exact reversal or not_applicable with reason>"
safe_workaround: "<least-privilege temporary path or none>"
validation_plan:
  - "<bounded check proving the decision worked>"
higher_level_constraint_status: "compatible|non_overridable"
delivery_status: "pending|sent_to_local_supervisor|user_action_required|resolved"
timestamp: "<ISO-8601>"
```

Evidence must be minimal and redacted. Never include credentials, cookies, tokens, auth/session/thread IDs, private document contents or unrelated logs. A request that conflicts with system/developer safety is marked `higher_level_constraint_status=non_overridable`; do not propose weakening or bypassing that constraint, only a safe workaround.

## Delivery

1. Worker returns the package to the current coordinator/main and does not contact the user independently.
2. Coordinator/main first resolves anything already authorized within current scope.
3. If unresolved, use available thread tools to look for an explicitly locally assigned supervisor/maintainer task for this installation or project. Do not infer one merely from a similar title, create one automatically, or select an arbitrary task.
4. If such a task is available, send the package once and record only role-level delivery status. Resolve its runtime thread reference dynamically; never hardcode it or write thread/session IDs to Yandex Disk, master kit, routing evidence or other synchronized files.
5. If no assigned supervisor is discoverable, it is inaccessible, or delivery fails, present the complete package in the current chat and ask the user to transfer it or decide there.
6. Waiting for a supervisor or user does not block unrelated safe branches.

## Supervisor boundary

Supervisor/maintainer may inspect evidence, reject an unsafe request, improve the proposed diff and return a reviewed package. It must not edit or install global/project rules, agent profiles, permissions, registry, safety settings or provider enablement until the user explicitly confirms the exact final diff or exact action.

User confirmation does not override system/developer restrictions. After confirmation, use normal backup, hash, install, validation and rollback procedures. Report the applied diff, checks, remaining blockers and backup location to the originating task through the available local route; if that route no longer exists, report in the current chat.

## Ошибки проекта и недоступность журнала

Применяй [правила регистрации и дедупликации](TASK_SEPARATION.md). Инцидент, откат выкладки или повторяющийся сбой задачи либо DEV зарегистрируй в собственной панели разработки (DEV Center) или Control Center согласно подключению проекта. В локальном `BLOCKERS.md` укажи ссылку на запись при фактической остановке. Разовая опечатка, исправленная в том же ходе, не является инцидентом.

Если обязательный канал отсутствует, укажи в чекпоинте затронутый модуль и период пробела. Отдельно поставь задачу восстановления канала в A или устранения потери событий в B. При остановке пункта запиши реальный блокер и условие продолжения. Не используй чужой контур и не сохраняй необработанные данные. После восстановления сверь существующие группы, восполни подтверждённые пропуски без двойного подсчёта и прочитай результат. Неподтверждённый период оставь явно отмеченным.
