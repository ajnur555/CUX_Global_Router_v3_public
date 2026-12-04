import { Buffer } from 'node:buffer';

const PATH = '/api/center/successor-observations';
const HOST = 'local';
const LIST_ARGS = { mode: 'history', source: 'codex', hostId: HOST, limit: 50 };
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const HEX32 = /^[0-9a-f]{32}$/;
const HEX64 = /^[0-9a-f]{64}$/;
const COORDINATOR_TITLE = /^Координатор(?: v\d+\.\d+)?$/u;
const CREATE_THREAD_TIMEOUT_MS = 180_000;
const NATIVE_REFUSAL = /(?:access[\s_.:-]*(?:deny|denied|forbidden|revok)|permission[\s_.:-]*(?:deny|denied|revok)|guardian[\s_.:-]*(?:deny|denied|reject|refus|block)|user[\s_.:-]*(?:deny|denied|cancel|declin|refus)|eacces|eperm|forbidden|unauthori[sz]ed|(?:^|[\s_.:-])(?:cancel(?:led|ed)?|abort(?:ed)?|declin(?:ed|e)|refus(?:ed|al)|deny|denied|revok(?:ed|e))(?:$|[\s_.:-]))/iu;
const NATIVE_TRANSPORT = /^(?:e(?:connreset|connrefused|connaborted|hostunreach|hostdown|netunreach|netdown|pipe|timedout|notfound|ai_again)|err_network|err_socket_connection_timeout|network(?:[_-]?(?:error|failure))?|transport(?:[_-]?(?:error|failure))?|timeout(?:error|_error)?|und_err_[a-z0-9_]+)$/iu;
const bad = (message) => { throw new Error(message); };

function nativeErrorMetadata(value) {
  if (!value || typeof value !== 'object' || Array.isArray(value)) {
    return typeof value === 'string' ? { message: value } : {};
  }
  const metadata = {};
  for (const field of ['name', 'code', 'status', 'reason', 'type', 'message']) {
    const candidate = value[field];
    if (typeof candidate === 'string' || typeof candidate === 'number'
        || typeof candidate === 'boolean') metadata[field] = candidate;
  }
  return metadata;
}

function nativeFailureLayers(value) {
  const layers = [value];
  for (const nested of [value?.error, value?.cause]) {
    if (nested !== undefined && nested !== null && !layers.includes(nested)) layers.push(nested);
  }
  return layers;
}

function nativeFailureKind(value) {
  const layers = nativeFailureLayers(value);
  const metadata = layers.map(nativeErrorMetadata);
  if (metadata.some((item) => [item.code, item.status, item.reason, item.type, item.name, item.message]
    .some((field) => typeof field === 'string' && NATIVE_REFUSAL.test(field))
      || item.status === 401 || item.status === 403)) return 'refused';
  if (metadata.some((item) => [item.code, item.type, item.name, item.reason]
    .concat(typeof item.status === 'string' ? [item.status] : [])
    .some((field) => typeof field === 'string'
      && NATIVE_TRANSPORT.test(field.trim().replace(/\s+/gu, '_'))))) return 'transport';
  return 'unclassified';
}

function nativeOutcomeError({ code, status, reason, intent, claim, cause, reportedThreadId }) {
  const error = new Error(`${code}: ${reason}`);
  Object.assign(error, {
    code,
    status,
    reason,
    source_thread_id: intent.source_thread_id,
    operation_id: claim.operation_id,
    creation_attempt: claim.creation_attempt,
  });
  if (cause !== undefined) {
    error.cause = cause;
    const metadata = nativeErrorMetadata(cause);
    if (Object.keys(metadata).length) error.native_cause = metadata;
  }
  if (typeof reportedThreadId === 'string') error.reported_thread_id = reportedThreadId;
  return error;
}

function nativeCreateFailure(cause, intent, claim) {
  const kind = nativeFailureKind(cause);
  if (kind === 'refused') {
    return nativeOutcomeError({
      code: 'CUX_NATIVE_CREATE_REFUSED',
      status: 'creation_refused',
      reason: 'native create was denied, cancelled, or rejected by a permission gate; do not retry',
      intent,
      claim,
      cause,
    });
  }
  if (kind === 'transport') {
    return nativeOutcomeError({
      code: 'CUX_CREATE_OUTCOME_UNKNOWN',
      status: 'creation_unknown',
      reason: 'native create transport failed; source main must reconcile before a new attempt',
      intent,
      claim,
      cause,
    });
  }
  return nativeOutcomeError({
    code: 'CUX_NATIVE_CREATE_REJECTED',
    status: 'native_create_rejected',
    reason: 'native create rejected without a recognized transport or refusal marker; inspect the original cause before reconciliation',
    intent,
    claim,
    cause,
  });
}

function correlatePrompt(prompt, sourceThreadId, operationId) {
  const body = prompt.split(/\r\n|\n|\r/u)
    .filter((line) => !/^CUX_ROTATION_(?:SOURCE_THREAD_ID|OPERATION_ID)=/u.test(line.trimStart()))
    .join('\n');
  const lines = [
    `CUX_ROTATION_SOURCE_THREAD_ID=${sourceThreadId}`,
    `CUX_ROTATION_OPERATION_ID=${operationId}`,
  ];
  return body ? `${lines.join('\n')}\n${body}` : lines.join('\n');
}

async function boundedCreateThread(app, args, intent, claim, scheduleTimeout, clearTimeout) {
  const timeoutError = nativeOutcomeError({
    code: 'CUX_CREATE_OUTCOME_UNKNOWN',
    status: 'creation_unknown',
    reason: `native create exceeded its ${CREATE_THREAD_TIMEOUT_MS}ms deadline; source main must reconcile before a new attempt`,
    intent,
    claim,
    cause: { code: 'CUX_CREATE_TIMEOUT', timeout_ms: CREATE_THREAD_TIMEOUT_MS },
  });
  let rejectTimeout;
  const timeout = new Promise((resolve, reject) => { rejectTimeout = reject; });
  let timerId;
  try {
    timerId = scheduleTimeout(() => rejectTimeout(timeoutError), CREATE_THREAD_TIMEOUT_MS);
  } catch (cause) {
    throw nativeOutcomeError({
      code: 'CUX_NATIVE_CREATE_REJECTED',
      status: 'native_create_rejected',
      reason: 'native create deadline could not be scheduled; inspect the source state before retrying',
      intent,
      claim,
      cause,
    });
  }
  try {
    return await Promise.race([
      Promise.resolve().then(() => app.call('create_thread', args)),
      timeout,
    ]);
  } catch (cause) {
    if (cause === timeoutError) throw timeoutError;
    throw nativeCreateFailure(cause, intent, claim);
  } finally {
    if (timerId !== undefined) clearTimeout(timerId);
  }
}

function confirmedThreadId(created, intent, claim) {
  const failureMetadata = nativeFailureLayers(created).map(nativeErrorMetadata);
  const failureKind = nativeFailureKind(created);
  const isFailureResult = created?.isError === true || Object.hasOwn(created ?? {}, 'error')
    || failureMetadata.some((item) => typeof item.status === 'string'
      && /^(?:error|failed|failure|rejected)$/iu.test(item.status))
    || failureKind === 'refused' || failureKind === 'transport';
  if (isFailureResult) throw nativeCreateFailure(created, intent, claim);

  try {
    exact(created, ['threadId', 'hostId'], 'create_thread result');
    const successorId = uuid(created.threadId, 'create_thread.threadId');
    if (created.hostId !== HOST || successorId === intent.source_thread_id) {
      throw new Error('native create result conflicts with the expected host or source');
    }
    return successorId;
  } catch (cause) {
    if (cause?.code === 'CUX_CREATE_OUTCOME_UNKNOWN'
        || cause?.code === 'CUX_NATIVE_CREATE_REFUSED'
        || cause?.code === 'CUX_NATIVE_CREATE_REJECTED') throw cause;
    throw nativeOutcomeError({
      code: 'CUX_CREATE_OUTCOME_UNKNOWN',
      status: 'creation_unknown',
      reason: 'native create returned no confirmed threadId; source main must reconcile before a new attempt',
      intent,
      claim,
      cause: created,
      reportedThreadId: created && typeof created === 'object' ? created.threadId : undefined,
    });
  }
}

function exact(value, fields, name) {
  if (!value || typeof value !== 'object' || Array.isArray(value)
      || Object.keys(value).sort().join('\0') !== [...fields].sort().join('\0')) {
    bad(`${name} has unexpected fields`);
  }
  return value;
}

function text(value, name) {
  if (typeof value !== 'string' || !value.trim()) bad(`${name} must be a non-empty string`);
  return value;
}

function uuid(value, name) {
  if (typeof value !== 'string' || !UUID.test(value)) bad(`${name} must be a lowercase UUID`);
  return value;
}

function hex(value, pattern, name) {
  if (typeof value !== 'string' || !pattern.test(value)) bad(`${name} has an invalid format`);
  return value;
}

function epoch(value, name) {
  if (!Number.isSafeInteger(value) || value <= 0) bad(`${name} must be whole Unix seconds`);
  return value;
}

function preflightInput(value) {
  exact(value, ['source_thread_id', 'native_project_id'], 'preflight intent');
  return Object.freeze({
    source_thread_id: uuid(value.source_thread_id, 'source_thread_id'),
    native_project_id: text(value.native_project_id, 'native_project_id'),
  });
}

function createInput(value) {
  const fields = [
    'source_thread_id', 'native_project_id', 'title', 'handoff_sha256', 'preflight_id', 'prompt',
  ];
  const hasCoordinatorMaxSelection = value !== null && typeof value === 'object'
    && !Array.isArray(value) && Object.hasOwn(value, 'coordinator_max_selected');
  if (hasCoordinatorMaxSelection) fields.push('coordinator_max_selected');
  exact(value, fields, 'creation intent');
  const title = text(value.title, 'title');
  const coordinatorMaxSelected = hasCoordinatorMaxSelection
    ? value.coordinator_max_selected : false;
  if (typeof coordinatorMaxSelected !== 'boolean') {
    bad('coordinator_max_selected must be a boolean');
  }
  return Object.freeze({
    intent: Object.freeze({
      source_thread_id: uuid(value.source_thread_id, 'source_thread_id'),
      native_project_id: text(value.native_project_id, 'native_project_id'),
      title,
      handoff_sha256: hex(value.handoff_sha256, HEX64, 'handoff_sha256'),
      preflight_id: hex(value.preflight_id, HEX32, 'preflight_id'),
      // A protected host supplies its restricted CUX bootstrap unchanged.
      prompt: text(value.prompt, 'prompt'),
    }),
    // The protected caller sets this only after the user explicitly selects max for this role.
    coordinatorMaxSelected,
  });
}

async function readThread(app, id) {
  const result = await app.call('read_thread', { threadId: id, hostId: HOST, includeTurns: false });
  if (!result || typeof result !== 'object' || Array.isArray(result)
      || (Object.hasOwn(result, 'turns') && (!Array.isArray(result.turns) || result.turns.length))) {
    bad('read_thread returned malformed or non-empty turns');
  }
  const thread = result.thread;
  if (!thread || typeof thread !== 'object' || Array.isArray(thread) || Object.hasOwn(thread, 'turns')
      || thread.id !== id || thread.hostId !== HOST) bad('native thread identity does not match');
  text(thread.title, 'native title');
  epoch(thread.createdAt, 'native createdAt');
  return thread;
}

async function listThreads(app) {
  const threads = [];
  const ids = new Set();
  const cursors = new Set();
  let cursor;
  while (true) {
    const args = { ...LIST_ARGS };
    if (cursor !== undefined) {
      if (cursors.has(cursor)) bad('list_threads repeated a cursor');
      cursors.add(cursor);
      args.cursor = cursor;
    }
    const result = await app.call('list_threads', args);
    if (!result || !Array.isArray(result.threads)) bad('list_threads returned no native summary');
    for (const thread of result.threads) {
      if (!thread || typeof thread.id !== 'string' || typeof thread.hostId !== 'string'
          || typeof thread.title !== 'string') bad('list_threads returned an incomplete summary');
      if (ids.has(thread.id)) bad('list_threads returned a duplicate thread id');
      ids.add(thread.id);
      threads.push(thread);
    }
    if (result.nextCursor == null) return threads;
    if (typeof result.nextCursor !== 'string' || !result.nextCursor || cursors.has(result.nextCursor)) {
      bad('list_threads returned an invalid or repeated cursor');
    }
    cursor = result.nextCursor;
  }
}

async function inspectSource(app, id, projectId) {
  const [thread, summaries] = await Promise.all([readThread(app, id), listThreads(app)]);
  const matches = summaries.filter((item) => item.id === id);
  if (matches.length !== 1 || matches[0].hostId !== HOST
      || matches[0].projectId !== projectId || matches[0].title !== thread.title) {
    bad('source thread project, host, or title does not match native readback');
  }
  return { thread, summaries };
}

function validateObservation(value) {
  if (value?.kind === 'preflight') {
    exact(value, ['kind', 'source_thread_id', 'native_project_id'], 'preflight observation');
    uuid(value.source_thread_id, 'source_thread_id');
    text(value.native_project_id, 'native_project_id');
    return;
  }
  if (value?.kind === 'created') {
    exact(value, [
      'kind', 'preflight_id', 'operation_id', 'creation_attempt', 'handoff_sha256',
      'source_thread_id', 'successor_thread_id', 'native_project_id', 'title',
      'created_epoch', 'project_token_hash',
    ], 'created observation');
    hex(value.preflight_id, HEX32, 'preflight_id');
    uuid(value.operation_id, 'operation_id');
    uuid(value.source_thread_id, 'source_thread_id');
    uuid(value.successor_thread_id, 'successor_thread_id');
    hex(value.handoff_sha256, HEX64, 'handoff_sha256');
    hex(value.project_token_hash, HEX64, 'project_token_hash');
    text(value.native_project_id, 'native_project_id');
    text(value.title, 'title');
    epoch(value.created_epoch, 'created_epoch');
    if (!Number.isSafeInteger(value.creation_attempt) || value.creation_attempt < 1
        || value.source_thread_id === value.successor_thread_id) bad('created observation conflicts');
    return;
  }
  bad('unsupported observation kind');
}

export function createCuxSuccessorObservationTransport({ origin, observerKey, fetchImpl = globalThis.fetch }) {
  let base;
  try { base = new URL(origin); } catch { bad('observer origin must be a bare HTTPS origin'); }
  if (base.protocol !== 'https:' || base.pathname !== '/' || base.search || base.hash
      || base.username || base.password) bad('observer origin must be a bare HTTPS origin');
  if (typeof observerKey !== 'string' || !/^[A-Za-z0-9_-]{43}$/.test(observerKey)
      || Buffer.from(observerKey, 'base64url').toString('base64url') !== observerKey) {
    bad('observer key must be canonical unpadded base64url for 32 bytes');
  }
  if (typeof fetchImpl !== 'function') bad('HTTPS fetch implementation is unavailable');
  const endpoint = new URL(PATH, base).toString();

  return async (observation) => {
    validateObservation(observation);
    let response;
    try {
      response = await fetchImpl(endpoint, {
        method: 'POST',
        redirect: 'error',
        headers: { 'content-type': 'application/json', 'X-Panel-CUX-Observer-Key': observerKey },
        body: JSON.stringify(observation),
      });
    } catch {
      bad('DEV Center observation POST failed; do not repeat native creation');
    }
    if (response?.status !== 200 || typeof response.json !== 'function') {
      bad('DEV Center observation POST was not confirmed');
    }
    try { return await response.json(); } catch { bad('DEV Center observation response was invalid'); }
  };
}

export function createCuxSuccessorObserver({
  app, postObservation, checkCredentialDelivery, claimCreate, prepareSuccessorCredential,
  now = () => Date.now(),
  setTimeoutImpl = globalThis.setTimeout,
  clearTimeoutImpl = globalThis.clearTimeout,
}) {
  if (!app || typeof app.call !== 'function' || typeof postObservation !== 'function'
      || typeof checkCredentialDelivery !== 'function' || typeof claimCreate !== 'function'
      || typeof prepareSuccessorCredential !== 'function' || typeof now !== 'function'
      || typeof setTimeoutImpl !== 'function' || typeof clearTimeoutImpl !== 'function') {
    bad('trusted host dependencies are required');
  }

  // Ephemeral binding only: no native result, key, or durable operation ledger is stored here.
  const preflights = new Map();
  const busy = new Set();
  const checkDelivery = async (binding) => {
    if (await checkCredentialDelivery(Object.freeze(binding)) !== true) {
      bad('protected successor credential delivery is not ready');
    }
  };
  const checkExpiry = (receipt, point) => {
    if (receipt.expires_at <= Math.floor(now() / 1000)) bad(`preflight expired ${point}`);
  };

  async function preflight(raw) {
    const intent = preflightInput(raw);
    const { thread } = await inspectSource(app, intent.source_thread_id, intent.native_project_id);
    await checkDelivery({ ...intent, host_id: HOST });
    const receipt = await postObservation(Object.freeze({
      kind: 'preflight', source_thread_id: thread.id, native_project_id: intent.native_project_id,
    }));
    exact(receipt, ['preflight_id', 'expires_at'], 'preflight response');
    hex(receipt.preflight_id, HEX32, 'preflight_id');
    epoch(receipt.expires_at, 'expires_at');
    checkExpiry(receipt, 'before create');
    const prior = preflights.get(receipt.preflight_id);
    if (prior && (prior.source_thread_id !== intent.source_thread_id
        || prior.native_project_id !== intent.native_project_id)) bad('preflight id binding conflicts');
    preflights.set(receipt.preflight_id, Object.freeze({ ...intent, expires_at: receipt.expires_at }));
    return Object.freeze({ preflight_id: receipt.preflight_id, expires_at: receipt.expires_at });
  }

  async function createSuccessor(raw) {
    const { intent, coordinatorMaxSelected } = createInput(raw);
    const prior = preflights.get(intent.preflight_id);
    if (!prior || prior.source_thread_id !== intent.source_thread_id
        || prior.native_project_id !== intent.native_project_id) bad('no fresh matching preflight');
    checkExpiry(prior, 'before create');
    if (busy.has(intent.preflight_id)) bad('creation attempt is already active');
    busy.add(intent.preflight_id);
    try {
      const { thread, summaries } = await inspectSource(app, intent.source_thread_id, intent.native_project_id);
      if (coordinatorMaxSelected
          && (!COORDINATOR_TITLE.test(thread.title) || !COORDINATOR_TITLE.test(intent.title))) {
        bad('coordinator_max_selected requires a native Coordinator source and canonical successor title');
      }
      if (summaries.some((item) => item.projectId === intent.native_project_id && item.title === intent.title)) {
        bad('successor title already exists in the native project');
      }
      await checkDelivery({
        source_thread_id: intent.source_thread_id,
        native_project_id: intent.native_project_id,
        host_id: HOST,
      });
      checkExpiry(prior, 'before claim');
      preflights.delete(intent.preflight_id);
      const claim = await claimCreate(intent);
      if (!claim || typeof claim !== 'object' || Array.isArray(claim) || claim.claimed !== true) {
        bad('CUX creation attempt was not newly claimed');
      }
      exact(claim, ['claimed', 'operation_id', 'creation_attempt', 'handoff_sha256', 'preflight_id'], 'claim');
      uuid(claim.operation_id, 'operation_id');
      if (!Number.isSafeInteger(claim.creation_attempt) || claim.creation_attempt < 1
          || claim.handoff_sha256 !== intent.handoff_sha256 || claim.preflight_id !== intent.preflight_id) {
        bad('CUX creation claim does not match this handoff');
      }

      // A claim may already have marked the CUX operation pending; leave that state for normal reconciliation.
      checkExpiry(prior, 'after claim');
      const createArgs = {
        model: 'gpt-6.2-sol',
        thinking: coordinatorMaxSelected ? 'max' : 'xhigh',
        prompt: correlatePrompt(intent.prompt, intent.source_thread_id, claim.operation_id),
        title: intent.title,
        target: { type: 'project', projectId: intent.native_project_id, environment: { type: 'local' } },
      };
      const created = await boundedCreateThread(
        app, createArgs, intent, claim, setTimeoutImpl, clearTimeoutImpl,
      );
      const successorId = confirmedThreadId(created, intent, claim);

      const successor = await readThread(app, successorId);
      if (successor.title !== intent.title) bad('native readback title does not match the requested title');
      const targetSummaries = await listThreads(app);
      const matches = targetSummaries.filter((item) => item.id === successorId);
      const sameTitle = targetSummaries.filter((item) => (
        item.projectId === intent.native_project_id && item.title === intent.title
      ));
      if (matches.length !== 1 || sameTitle.length !== 1
          || matches[0].hostId !== HOST || matches[0].projectId !== intent.native_project_id
          || matches[0].title !== intent.title || sameTitle[0].id !== successorId) {
        bad('native successor readback conflicts with the requested project or title');
      }

      const credential = await prepareSuccessorCredential(Object.freeze({
        source_thread_id: intent.source_thread_id,
        successor_thread_id: successorId,
        native_project_id: intent.native_project_id,
        host_id: HOST,
        operation_id: claim.operation_id,
      }));
      exact(credential, ['project_token_hash'], 'prepared successor credential');
      const projectTokenHash = hex(credential.project_token_hash, HEX64, 'project_token_hash');
      const observation = Object.freeze({
        kind: 'created',
        preflight_id: claim.preflight_id,
        operation_id: claim.operation_id,
        creation_attempt: claim.creation_attempt,
        handoff_sha256: claim.handoff_sha256,
        source_thread_id: intent.source_thread_id,
        successor_thread_id: successorId,
        native_project_id: intent.native_project_id,
        title: successor.title,
        created_epoch: epoch(successor.createdAt, 'native createdAt'),
        project_token_hash: projectTokenHash,
      });
      const receipt = await postObservation(observation);
      exact(receipt, ['operation_id', 'successor_thread_id', 'observed'], 'created response');
      if (receipt.operation_id !== claim.operation_id || receipt.successor_thread_id !== successorId
          || receipt.observed !== true) bad('DEV Center did not confirm this exact observation');
      return Object.freeze({ operation_id: claim.operation_id, successor_thread_id: successorId, observed: true });
    } finally {
      busy.delete(intent.preflight_id);
    }
  }

  return Object.freeze({ preflight, createSuccessor });
}
