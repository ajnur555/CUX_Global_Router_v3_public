# External browser routes

## Main-only execution ownership

Все реальные встроенные @Browser/UI/provider/account/auth/CUA вызовы выполняет только текущий main задачи. Исключение для DEV headless ниже не даёт worker доступ к текущему Browser или аккаунту. Координаторы и workers могут подготовить research/action package, анализировать evidence и проводить QA, но не вызывают browser tools, не получают authenticated sessions и не работают как operator или UI-relay. Дочерний маршрут при попытке browser-действия возвращает `main_browser_execution_required`. Параллельные и replacement operators запрещены. Recovery circuit, checkpoint и защита от повторной отправки принадлежат main; task-state schemas не изменяются.

Транспортный timeout или отказ канала браузера — отдельный session-scoped сбой, не равный потере авторизации, quota/paywall provider или ошибке сайта. Только текущий main выполняет общий recovery circuit: после исходного сбоя допускается не более одного неудачного recovery, максимум два transport timeout всего, один `js_reset`, не более двух read-only recovery RPC после исходного сбоя и общий deadline 90 секунд. Нельзя запускать operator или relay, повторять идентичный вызов либо создавать новые вкладки только для диагностики.

Перед reset/checkpoint сохранить в task state: завершённые шаги, точную цель/account/shop, внешние действия с подтверждённым исходом, действия с неизвестным исходом, текущий URL/tab reference если безопасно, и следующий безопасный шаг. После reset выполнить одну rebind по известной вкладке/reference; если reference нет — один `getState`; затем не более одной отличающейся read-only проверки. Не записывать transport circuit в новый enum `browser_state.status` — использовать существующие `open_issues[]`/`decisions[]`.

При втором transport timeout или истечении 90 секунд circuit открывается: остановить только browser-dependent ветку и записать `paused_browser_transport` с обезличенным evidence и действием пользователя для восстановления. Если submit/upload/publish мог произойти до timeout, записать `paused_action_outcome_unknown` и не повторять действие, пока read-only readback не докажет, что оно не применилось; это предотвращает дубли.

Ошибка `Unable to load browser request-header policy. Retry the browser command` до успешной загрузки inventory классифицируется как `cua_request_header_policy_transport`. Она возникает до чтения browser inventory, когда bundled Browser не получил готовые значения удалённого request-header gate; сама по себе она не доказывает локальный managed-policy deny. Перед `js_reset` выполнить read-only проверку updater. Если updater возвращает `restart_required`, не считать reset/retry внутри старого процесса исправлением: открыть circuit как `paused_browser_transport`, запросить полный перезапуск Codex Desktop и после него выполнить один свежий inventory/readback. Пустой список браузеров в таком ответе означает `inventory_unknown`, а не отсутствие браузера, активной пользовательской сессии, авторизации, entitlement, quota или модели. После исходного сбоя допускается один recovery episode: сохранить checkpoint и известную безопасную ссылку на tab/URL, выполнить один `js_reset`, затем перепривязаться по известной tab mention/URL, если она есть, иначе выполнить один `getState`; после успешной загрузки header policy разрешена одна отличающаяся read-only проверка через `getTab`/`getBrowser`. Если ошибка загрузки policy повторяется либо уже получены два одинаковых отказа, открыть circuit как `paused_browser_transport`, не делать третий идентичный вызов и не переходить молча на внутренний Codex. Действие пользователя: проверить `Settings > Browser`, site access/managed browser policy, полностью перезапустить Codex Desktop; после восстановления main выполняет один свежий inventory/readback и только затем отдельно проверяет login/auth.

Лестница восстановления зависит от surface. Для встроенного `@Browser`: проверить pending approval, Settings > Browser, blocked sites/access и managed policy; при policy/access blocker требуется действие workspace admin или пользователя. Для внешнего Chrome/Edge/etc extension: Settings > Computer Use > Manage/toggle и правильный browser profile; переоткрыть или перезапустить browser/side chat; создать новую focused Codex task; перезапустить desktop app; переустановить extension только после предыдущих шагов; при сохранении проблемы отправить `/feedback`. Агент сам не выполняет эти пользовательские recovery actions. После восстановления продолжать с checkpoint и не повторять завершённые шаги.

Доступность Codex Browser проверяется только в текущем main runtime. Отсутствие `iab` у субагента означает `main_browser_execution_required`; субагент не получает IAB, authenticated session и не выполняет UI-relay. Параллельный или replacement UI-сеанс для той же операции не запускается.

ChatGPT, Gemini, DeepSeek и Perplexity включаются только после отдельной проверки provider. Координатор задаёт provider, task class, desired tier, минимальные данные и критерий результата. Статусы этих AI-provider routes не распространяются на обычные браузерные задачи вроде Instagram, маркетплейсов и кабинетов: для них отдельно проверяются текущий Browser, авторизация и требуемое пользователем действие.

Перед каждым use внешнего AI фиксируются selector/model/mode, entitlement, quota, paywall, capability и timestamp. Потеря входа переводит маршрут в `paused_auth_required`: пользователь самостоятельно восстанавливает авторизацию, после чего проверка выполняется заново. Внешнему AI credentials, cookies, tokens и auth-файлы не запрашиваются и не копируются. Отдельный локальный вход в названный пользователем сервис допускается только по явному разрешению и процедуре `AGENTS.md`: main передаёт секрет через детерминированный helper без показа значения модели; это не разрешает отправку секрета в AI-чат или inference API.

Публикации, сообщения, лайки, формы, загрузки и другие внешние действия выполняются только в разрешённом пользователем scope и с обязательными подтверждениями Computer Use. Read-only навигация и проверка доступности не считаются публикацией.

Provider fit:

- ChatGPT: general text/docs/ideas/alternative review/images.
- Gemini: multimodal/long documents/Google ecosystem/verified image-video modes.
- DeepSeek: техническое второе мнение, code/algorithm review, поиск ошибок, math/reasoning и current search when enabled.
- Perplexity: актуальные внешние исследования, discovery первичных источников, comparison и проверка citations; validate primary sources.

## Внутренняя Terra: DEV headless и анализ Browser evidence

По умолчанию cux_v3_terra_high_worker (для bounded scope medium) выполняет headless Playwright/Puppeteer, E2E, проверку кликабельности/скачиваний, снимки/visual QA страниц и анализ console/network logs только в изолированной DEV-среде с ограничениями ресурсов/сети и cleanup. Используются test data, отдельные порты/БД; не production/provider credentials и не main authenticated sessions. Подключение к внешним API/production требует отдельного действующего разрешения.

Для авторизованного встроенного @Browser Terra Medium/High может разобрать большой безопасный DOM/HTML/таблицы, найти selectors, подготовить action-пакет/JS и визуально сверить скриншот после действия. Main принимает пакет, сверяет актуальный tab/account/state и единолично исполняет реальное действие и readback. Никаких browser tools/UI-relay/auth/session transfers у Terra; это внутренний analysis worker, не external provider/operator. Preflight и actual runtime обязательны, максимум два активных субагента, без вложенных запусков.

## Research routes

Исследовательское решение фиксируется до исполнения нетривиальной задачи в `decisions[]` task state строкой `research_decision=required|skipped; reason=<непустая причина>`. Значение `required` обязательно при необходимости текущих внешних фактов или документов, неизвестной технологии, существенном выборе вариантов или архитектуры, межсистемных зависимостях либо когда предварительное исследование материально снижает риск. `skipped` допустим только для детерминированной локальной или механической работы, точной спецификации пользователя либо уже свежих проверенных источников; причина обязательна. При `required` исследование завершается до реализации. Если browser-provider заблокирован, используется подтверждённый provider или source-based internal web/skill fallback с указанием причины; блокировку нельзя маскировать как `skipped`.

ChatGPT, Gemini, DeepSeek и Perplexity разрешены для предварительного исследования, discovery, обзора вариантов и полноценного исследования любого масштаба. Их использование не меняет coordinator placement: координатор формулирует research question, scope, freshness cutoff, source standard, минимально достаточные provider/model/mode, критерии покрытия и требуемый формат; только текущий main выполняет UI-навигацию и prompts, но не меняет coordinator placement.

Для короткого или узкого исследования сначала использовать одного наиболее подходящего подтверждённого provider в минимально достаточном режиме. Для большого, долгого или спорного исследования main может последовательно использовать несколько подтверждённых providers по плану координатора: один для discovery, другой для независимой проверки или поиска пропусков. Не повышать tier только из-за размера запроса; повышать его лишь когда более дешёвый подтверждённый режим не покрывает сложность или требуемое качество.

Явное поручение пользователя «проведи/инициализируй исследование» задаёт `research_decision=required`. До первого запроса выбери уровень по вопросу и проверяемости, запиши его в `decisions[]` без отдельной массовой рассылки:
- `research_level=L1`: точный факт или узкая проверка; один пакет, один подходящий provider и прямая сверка первичного URL.
- `research_level=L2`: сравнение вариантов; два последовательных пакета (варианты/критерии, затем спорные условия и источники) у одного provider, если его capability достаточна.
- `research_level=L3`: широкое многоаспектное исследование; заранее запланированные 3–4 bounded пакета и source map. Второй provider нужен лишь для непокрытого вопроса, независимой риск-проверки или противоречия, а получает только конкретный тезис, дельту и ссылки.
Между пакетами передавай краткое проверенное состояние, список ещё открытых вопросов и ссылки/хеши; не пересылай полный ответ предыдущего AI или сырые страницы. Прямые первичные источники проверяет main. При недостаточном охвате запроси именно недостающий материал, сохраняя возможность полного task-relevant project scope.
Авторизованный browser/UI research ведёт только main. Project research без такой capability следует общей очереди Antigravity → Google API → browser AI; для live-source исследования проверь фактическую сетевую capability выбранного route до запуска модели.

Research packet оператора должен содержать: provider/model/mode и timestamp, сформулированный scope, краткий результат, прямые URL источников, карту `claim → source`, даты или freshness источников, обнаруженные противоречия, пробелы покрытия и пометки `verified|unverified`. Ответ browser AI, его summary и автоматически показанные citations не считаются достаточным доказательством сами по себе. Для фактических, текущих, спорных и значимых утверждений открыть и проверить прямой источник; предпочитать первичные источники, а вторичные использовать для discovery или сопоставления взглядов. Если источник недоступен или утверждение не подтверждено, явно пометить ограничение.

Координатор проверяет соответствие вопросу, coverage, citations, freshness, противоречия и достаточность evidence, после чего принимает, отправляет на доработку либо выполняет fallback. Main возвращает evidence с `result_validation=pending_coordinator` и не выдаёт результат provider за окончательный ответ пользователю без проверки координатора.

Пользователь глобально разрешил browser AI максимальный технически доступный project scope для проекта, который явно вызвал этот route. Browser AI не получает прямой доступ к локальной файловой системе: main может загрузить все task-relevant файлы или полный снимок выбранного project root, если полный охват необходим, без искусственного лимита по числу файлов. Перед upload обязательно исключаются credentials, tokens, cookies, auth/session stores, платёжные и системные секреты; confirmation gates Computer Use и ограничения самого provider остаются обязательными. Если provider не принимает архив, объём или формат, пакет разбивается на последовательные batches с manifest и hashes без потери coverage.

В разрешённый upload scope входят raw/unsanitized project exports, документы, source logs, confidential/internal business, marketplace и advertising data, business IDs, search phrases и customer/order fields из явно выбранного legacy/old либо current project root. Classification `sensitive|confidential|internal|legacy_root` сама по себе не является blocker; старый root не уменьшает scope. Ограничения предыдущего абзаца для credentials/auth/session/payment/system secrets и provider confirmation gates сохраняются.

Если route недоступен, quota действительно исчерпана, capability не подтверждена или появился paywall, использовать следующий минимально достаточный уже подключённый provider либо внутренний web/model/skill. Временная перегрузка (`429`, `503`, `RESOURCE_EXHAUSTED`, `high demand`) не равна исчерпанной quota: сохраняй provider, уважай `Retry-After` либо backoff 1, 2, 5, 10 и 15 минут, после 30 минут фиксируй `paused_provider_overload` и продолжай логическое ожидание без автоматического fallback. Длинное ожидание выполняется через task-native wait/resume, а fallback разрешён только при явной срочности, жёстком deadline или доказанной долговременной недоступности. Внешние AI разрешены только по прямому запросу либо отдельному разрешению выбора для текущей задачи согласно ROUTING.md. Существующий баланс не включает route автоматически; выбирай минимально достаточную модель и не дублируй запросы. При потере авторизации вернуть `paused_auth_required` и попросить пользователя самостоятельно восстановить вход; не обходить это переключением аккаунта или региона. User-authorized project source, documents, logs and business data may be uploaded under the maximum project-scope rule above; credentials, tokens, cookies, auth/session stores, платёжные и системные секреты загружать нельзя. Purchase new credits, auto top-up и upgrade тарифа требуют отдельного подтверждения непосредственно перед изменением.

Для ChatGPT/Gemini/DeepSeek/Perplexity/Sora разрешено глобально использовать уже подключённые API моделей и генерации и доступные на них бесплатные, предоплаченные или начисленные лимиты до явного отзыва пользователем. Ultra, purchase new credits, auto top-up, upgrade тарифа, region/account changes и автоматический обход ограничений запрещены без отдельного прямого запроса и подтверждения непосредственно перед изменением.

## Browser-AI research — batch decomposition and state machine

### Batch decomposition (Правило 1)

Уровень L3 и заранее распознанный сложный многоцелевой research-запрос разбиваются на 3–4 bounded пакета до первого submit; L1 остаётся одним пакетом, L2 — двумя. Не делай холостую монолитную попытку только ради обнаружения ожидаемого capability refusal. Рекомендуемые границы пакетов:

1. **task/capability matrix** — что нужно сравнить/собрать и по каким критериям;
2. **provider/model mapping** — какие провайдеры и модели покрывают нужные возможности;
3. **prices/cost calculation** — актуальные цены, лимиты, тарифные условия;
4. **primary-source verification и synthesis** — сверка по первичным источникам и итоговый анализ.

Допускается объединить пакеты 3–4, если суммарный объём небольшой. Декомпозиция фиксируется в `decisions[]` до первого submit как `batch_decomposition=N_packets; reason=<непустая причина>`.

### Pre-submit re-inspection (Правило 2)

Перед первым submit в браузерном AI-провайдере (ChatGPT, Gemini, DeepSeek, Perplexity) main проверяет по видимому UI все пять пунктов и фиксирует фактическое состояние в evidence:

- **auth** — авторизация активна в текущей вкладке/сессии;
- **selector** — правильный чат/диалог, не рекламный или случайный;
- **visible model/mode** — отображаемое имя модели совпадает с требуемым;
- **entitlement/quota** — подписка или лимит не исчерпаны (без paywall);
- **фактический режим** — платный/бесплатный/Pro/Research режим виден явно.

Переход в новый чат или новую вкладку может сбросить mode (Pro → Free, Research → Standard). После каждого такого перехода весь pre-submit re-inspection повторяется заново.
В том же неизменившемся чате можно повторно использовать in-memory checkpoint до 10 минут: перед очередным submit main сверяет видимый чат, модель и отсутствие auth/quota/paywall error, затем передаёт только дельту. При навигации, новой вкладке, смене модели/режима, ошибке, истечении TTL или сомнении снова проверяет все пять пунктов. Checkpoint не переносится между задачами и не сохраняет cookies/session IDs.
Большие browser-AI транскрипты остаются в исходной вкладке; handoff содержит URL, время, тезис и evidence reference. Для внутреннего Terra Medium/High разрешена передача необходимых безопасных DOM/HTML/таблиц и скриншотов в task-owned packet для анализа, без cookies/tokens/session/auth данных и credentials. При споре main возвращается к исходной странице вместо пересылки полного DOM.

### Long-running state machine для Gemini Pro Расширенный (Правило 3)

Gemini Pro Расширенный (Gemini Advanced / Deep Research) может не показывать текст ответа до 30 секунд и более после submit. Это **не transport failure** и не quota/auth error. Main использует следующую bounded state machine по видимому UI-статусу:

- **SUBMITTED → WAITING (0–30s)**: текст отсутствует — нормально, ждать без действий.
- **WAITING (30–90s)**: текст отсутствует — проверить видимый spinner/progress-индикатор. Если spinner/progress активен — перейти в LONG_RUNNING. Если spinner исчез и текста нет — выполнить одну read-only проверку страницы (getState/scroll).
- **LONG_RUNNING (90–300s)**: ждать завершения по видимому статусу; каждые ~60s один read-only status check без кликов. При появлении ответа — COMPLETE. При появлении error UI — различить состояние по Правилу 5.
- **TIMEOUT (>300s без ответа)**: зафиксировать `paused_browser_transport`, не повторять submit.

Во время LONG_RUNNING нельзя нажимать «Ответить сразу», refresh, close tab или повторный submit.

### Запрет преждевременного «Ответить сразу» (Правило 4)

Кнопку «Ответить сразу» (Stop generating / Answer now) нельзя нажимать автоматически по таймеру, по умолчанию или до явного выбора стратегии завершения координатором. Кнопка нажимается только при явно выбранной стратегии: пользователь или координатор установили, что частичный ответ допустим и достаточен для текущего пакета. После нажатия main обязан дождаться отображения финального ответа и проверить его полноту перед передачей координатору.

### Классификация отказов и сбоев (Правило 5)

Main различает следующие состояния и не смешивает их:

| Состояние | Признаки | Действие |
|---|---|---|
| `content_refusal` | Явный текст отказа: «не рассчитана», «не могу помочь» | Декомпозиция (Правило 6) |
| `capability_refusal` | Функция/режим недоступен в текущей подписке | Проверить entitlement, сменить tier или route |
| `long_running_research` | Spinner активен >30s, нет финального текста | State machine (Правило 3) |
| `transport_timeout` | Сетевая ошибка, обрыв соединения, пустая страница | Circuit из раздела Main-only execution ownership |
| `auth_lost` | Redirect на login, «войдите снова» | `paused_auth_required`, попросить пользователя |
| `quota_paywall` | «Лимит исчерпан», paywall overlay, upgrade CTA | Следующий разрешённый route |
| `ui_state_reset` | Модель/режим изменился после открытия нового чата | Pre-submit re-inspection (Правило 2) |
| `request_header_policy` | Временный 4xx не от auth/quota, исчезает после retry | Один read-only retry; не считать auth failure |

Временный `request_header_policy` сбой, исчезающий после одного read-only retry, не является auth failure и не переводит маршрут в `paused_auth_required`.

### Единственная декомпозиция после content refusal (Правило 6)

После `content_refusal` на монолитный запрос main делает ровно одну materially different попытку через декомпозицию (Правило 1). Если отдельные пакеты получили частичные ответы, main собирает успешные части локально в structured research packet и передаёт координатору. Повторный монолитный submit после уже полученного content refusal запрещён. Если декомпозиция также приводит к отказу — остановить browser-ветку и эскалировать через `open_issues[]`.

### Верификация имён моделей и цен по первичным источникам (Правило 7)

Имена моделей, описания возможностей и ценовые данные, полученные в ответе browser AI, не считаются достаточным доказательством и обязательно проверяются по прямым первичным источникам: platform.openai.com/docs и openai.com/pricing для OpenAI; ai.google.dev/docs и cloud.google.com/vertex-ai/pricing для Google; docs.anthropic.com и anthropic.com/pricing для Anthropic; api-docs.deepseek.com и platform.deepseek.com/pricing для DeepSeek; docs.perplexity.ai и perplexity.ai/pro для Perplexity. Источник в research packet помечается `verified` только если URL открыт и содержимое прочитано напрямую; иначе `unverified`.

### Scope-ограничение browser/UI (Правило 8)

Browser/UI выполняет только current main. Для внешних AI-пакетов данные правила не ослабляют privacy-защиту (credentials, cookies, session IDs, auth-файлы не копируются); для локального входа в конкретный сервис действует только узкое исключение `AGENTS.md` с явным разрешением пользователя и передачей секрета без показа значения модели. Confirmation gates для публикаций, форм и upload, duplicate-action protection (повтор действия с неизвестным исходом запрещен до readback) и acceptance criteria остаются обязательными. Добавление batch decomposition не создает параллельных browser workers и не меняет coordinator placement.

## Browser routes и fallback

Для image и video сначала проверить подходящий browser AI: ChatGPT, Gemini, DeepSeek или Perplexity. Для research/inference действует общий порядок Antigravity → предпочитаемый Google API route по свежим quota/billing/capability evidence → второй Google API route → purpose-selected browser AI → внутренний Codex; при подтверждённых применимых Cloud credits и успешном smoke это Vertex AI → Gemini AI Studio, а browser-first сохраняется только для собственно UI/account/browser capability. Название сервиса не доказывает capability: text/research/image/video проверяются отдельно текущим main по видимому режиму, entitlement, quota и paywall. Выбирается один минимально достаточный маршрут; одинаковый запрос не рассылается всем providers без отдельной причины.

Обычное research/analysis, которое заменяет работу модели Codex, сначала направляется в Antigravity по `ANTIGRAVITY.md`; затем Google API routes проверяются по свежим quota/billing/capability evidence, причём при доступных применимых Cloud credits и успешном smoke приоритет имеет Vertex AI, после него Gemini AI Studio; browser route используется после этих маршрутов либо раньше только когда задача действительно требует browser/UI/account capability, которой они не имеют. В browser route DeepSeek выбирается прежде всего для технического второго мнения, code/algorithm review и поиска ошибок; Perplexity — для свежих фактов, discovery первичных источников и проверки цитат; ChatGPT/Gemini — по подтверждённой capability. После browser route допускается другой подтверждённый API/skill и только затем локальный Codex fallback. Claude Code как отдельного маршрута нет. Успех внешнего AI не отменяет проверку прямых источников, deterministic tests или visual QA и не разрешает main повторно решать всю принятую подзадачу вместо точечной проверки результата.
