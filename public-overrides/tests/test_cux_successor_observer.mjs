import assert from 'node:assert/strict';
import test from 'node:test';

import {
  createCuxSuccessorObservationTransport,
  createCuxSuccessorObserver,
} from '../cux-v3/tools/cux_successor_observer.mjs';

const SOURCE_ID = '02b1941d-9392-77e3-b001-59aabdb3d96c';
const SUCCESSOR_ID = '02b1dfe3-212c-7ba1-a452-5ed269690d7e';
const OPERATION_ID = 'f3f3131f-0d74-5231-a00a-0fca4d19dffc';
const NATIVE_PROJECT_ID = 'local-6b5c1c382ee7b8ee860f46a223a92d18';
const HANDOFF_SHA256 = 'a'.repeat(64);
const PREFLIGHT_ID = 'b'.repeat(32);
const TOKEN_HASH = 'c'.repeat(64);
const SOURCE_TITLE = 'Товары v1.3';
const SUCCESSOR_TITLE = 'Товары v1.4';
const CREATED_EPOCH = 1793486328;

function preflightIntent() {
  return {
    source_thread_id: SOURCE_ID,
    native_project_id: NATIVE_PROJECT_ID,
  };
}

function creationIntent(overrides = {}) {
  return {
    ...preflightIntent(),
    title: SUCCESSOR_TITLE,
    handoff_sha256: HANDOFF_SHA256,
    preflight_id: PREFLIGHT_ID,
    prompt: 'restricted CUX bootstrap',
    ...overrides,
  };
}

function claimIntent(intent) {
  const { coordinator_max_selected, ...claim } = intent;
  return claim;
}

function makeFixture(overrides = {}) {
  const calls = [];
  const events = [];
  const observations = [];
  const claimIntents = [];
  let created = false;
  let createdTitle = SUCCESSOR_TITLE;
  let createCount = 0;
  let claimCount = 0;
  let deliveryCheckCount = 0;
  let listCallCount = 0;
  let nowMs = Date.now();
  const advance = (seconds) => { nowMs += seconds * 1000; };
  const app = {
    async call(name, args) {
      calls.push({ name, args });
      if (name === 'read_thread') {
        if (args.threadId === SOURCE_ID) {
          return nativeReadResult({
            id: SOURCE_ID,
            hostId: 'local',
            title: overrides.sourceTitle ?? SOURCE_TITLE,
            createdAt: CREATED_EPOCH,
          }, overrides);
        }
        if (args.threadId === SUCCESSOR_ID && created) {
          events.push('read-successor');
          return nativeReadResult({
            id: SUCCESSOR_ID,
            hostId: overrides.successorHostId ?? 'local',
            title: overrides.successorReadTitle ?? createdTitle,
            createdAt: overrides.successorCreatedAt ?? CREATED_EPOCH + 30,
          }, overrides);
        }
        throw new Error('unexpected native read');
      }
      if (name === 'list_threads') {
        const index = listCallCount++;
        if (overrides.listResponse) return overrides.listResponse({ index, created, args });
        const threads = [{
          id: SOURCE_ID,
          hostId: 'local',
          projectId: NATIVE_PROJECT_ID,
          title: overrides.sourceTitle ?? SOURCE_TITLE,
        }];
        if (created) {
          threads.push({
            id: SUCCESSOR_ID,
            hostId: overrides.successorHostId ?? 'local',
            projectId: overrides.successorProjectId ?? NATIVE_PROJECT_ID,
            title: overrides.successorListTitle ?? createdTitle,
          });
          if (overrides.duplicateSuccessorSummary) threads.push({ ...threads.at(-1) });
        }
        events.push(created ? 'list-successor' : 'list-source');
        return { threads };
      }
      if (name === 'create_thread') {
        createCount += 1;
        events.push('create');
        if (overrides.createError) throw new Error('simulated ambiguous create');
        created = true;
        createdTitle = args.title;
        return overrides.createResult ?? { threadId: SUCCESSOR_ID, hostId: 'local' };
      }
      throw new Error(`unexpected native call: ${name}`);
    },
  };

  const postObservation = async (observation) => {
    observations.push(observation);
    if (observation.kind === 'preflight') {
      return { preflight_id: PREFLIGHT_ID, expires_at: Math.floor(nowMs / 1000) + 300 };
    }
    if (overrides.createdPostError) throw new Error('simulated unknown HTTP outcome');
    events.push('post-created');
    return {
      operation_id: OPERATION_ID,
      successor_thread_id: SUCCESSOR_ID,
      observed: true,
    };
  };

  const checkCredentialDelivery = async (binding) => {
    events.push('check-delivery');
    deliveryCheckCount += 1;
    assert.deepEqual(Object.keys(binding).sort(), [
      'host_id', 'native_project_id', 'source_thread_id',
    ]);
    await overrides.afterDeliveryCheck?.(deliveryCheckCount, advance);
    return overrides.deliveryReady ?? true;
  };

  const claimCreate = async (intent) => {
    events.push('claim');
    claimCount += 1;
    assert.deepEqual(intent, claimIntent(overrides.claimIntent ?? creationIntent()));
    claimIntents.push(intent);
    await overrides.afterClaim?.(advance);
    return overrides.claim ?? {
      claimed: true,
      operation_id: OPERATION_ID,
      creation_attempt: 1,
      handoff_sha256: HANDOFF_SHA256,
      preflight_id: PREFLIGHT_ID,
    };
  };

  const prepareSuccessorCredential = async (binding) => {
    events.push('prepare-credential');
    assert.deepEqual(binding, {
      source_thread_id: SOURCE_ID,
      successor_thread_id: SUCCESSOR_ID,
      native_project_id: NATIVE_PROJECT_ID,
      host_id: 'local',
      operation_id: OPERATION_ID,
    });
    return { project_token_hash: TOKEN_HASH };
  };

  const observer = createCuxSuccessorObserver({
    app,
    postObservation,
    checkCredentialDelivery,
    claimCreate,
    prepareSuccessorCredential,
    now: () => nowMs,
  });
  return {
    observer, calls, events, observations, claimIntents, advance,
    get createCount() { return createCount; },
    get claimCount() { return claimCount; },
  };
}

function nativeReadResult(thread, overrides) {
  const result = { schemaVersion: 1, page: {}, turns: [], thread };
  if (Object.hasOwn(overrides, 'readTurns')) result.turns = overrides.readTurns;
  return result;
}

test('preflight is bound to a native source and posts only the exact observation', async () => {
  const fixture = makeFixture();
  const receipt = await fixture.observer.preflight(preflightIntent());

  assert.deepEqual(receipt, {
    preflight_id: PREFLIGHT_ID,
    expires_at: receipt.expires_at,
  });
  assert.deepEqual(Object.keys(fixture.observations[0]).sort(), [
    'kind', 'native_project_id', 'source_thread_id',
  ]);
  assert.deepEqual(fixture.observations[0], {
    kind: 'preflight',
    source_thread_id: SOURCE_ID,
    native_project_id: NATIVE_PROJECT_ID,
  });
  assert.equal(fixture.observer.device_id, undefined);
  assert.equal(Object.keys(fixture.observer).sort().join(','), 'createSuccessor,preflight');
  assert.deepEqual(fixture.calls.filter((call) => call.name === 'read_thread').map((call) => call.args), [
    { threadId: SOURCE_ID, hostId: 'local', includeTurns: false },
  ]);
});

test('preflight finds its source on a later native summary page', async () => {
  const fixture = makeFixture({
    listResponse({ index, args }) {
      assert.deepEqual(
        { mode: args.mode, source: args.source, hostId: args.hostId, limit: args.limit },
        { mode: 'history', source: 'codex', hostId: 'local', limit: 50 },
      );
      if (index === 0) {
        assert.equal('cursor' in args, false);
        return { threads: [], nextCursor: 'source-page-2' };
      }
      assert.equal(args.cursor, 'source-page-2');
      return {
        threads: [{ id: SOURCE_ID, hostId: 'local', projectId: NATIVE_PROJECT_ID, title: SOURCE_TITLE }],
        nextCursor: null,
      };
    },
  });

  await fixture.observer.preflight(preflightIntent());
  assert.equal(fixture.observations.length, 1);
});

test('create rejects a same-name thread found on a later native summary page', async () => {
  const collisionId = '02b1dfe3-212c-7ba1-a452-5ed269690d7f';
  const fixture = makeFixture({
    listResponse({ index, args }) {
      if (index === 0) return { threads: [
        { id: SOURCE_ID, hostId: 'local', projectId: NATIVE_PROJECT_ID, title: SOURCE_TITLE },
      ] };
      if (index === 1) return { threads: [], nextCursor: 'name-page-2' };
      assert.equal(args.cursor, 'name-page-2');
      return { threads: [
        { id: SOURCE_ID, hostId: 'local', projectId: NATIVE_PROJECT_ID, title: SOURCE_TITLE },
        { id: collisionId, hostId: 'local', projectId: NATIVE_PROJECT_ID, title: SUCCESSOR_TITLE },
      ], nextCursor: null };
    },
  });
  await fixture.observer.preflight(preflightIntent());
  await assert.rejects(fixture.observer.createSuccessor(creationIntent()), /title already exists/);
  assert.equal(fixture.claimCount, 0);
  assert.equal(fixture.createCount, 0);
});

test('created target can be confirmed on a later native summary page', async () => {
  const fixture = makeFixture({
    listResponse({ index, args, created }) {
      if (index < 2) return { threads: [
        { id: SOURCE_ID, hostId: 'local', projectId: NATIVE_PROJECT_ID, title: SOURCE_TITLE },
      ] };
      if (index === 2) return { threads: [], nextCursor: 'target-page-2' };
      assert.equal(created, true);
      assert.equal(args.cursor, 'target-page-2');
      return { threads: [
        { id: SUCCESSOR_ID, hostId: 'local', projectId: NATIVE_PROJECT_ID, title: SUCCESSOR_TITLE },
      ], nextCursor: null };
    },
  });
  await fixture.observer.preflight(preflightIntent());
  const receipt = await fixture.observer.createSuccessor(creationIntent());
  assert.equal(receipt.successor_thread_id, SUCCESSOR_ID);
  assert.equal(fixture.createCount, 1);
});

test('repeated native pagination cursor fails closed', async () => {
  const fixture = makeFixture({
    listResponse({ index, args }) {
      if (index === 0) return { threads: [], nextCursor: 'repeated-page' };
      assert.equal(args.cursor, 'repeated-page');
      return { threads: [], nextCursor: 'repeated-page' };
    },
  });
  await assert.rejects(fixture.observer.preflight(preflightIntent()), /repeated cursor/);
  assert.equal(fixture.observations.length, 0);
});

test('duplicate native thread id across pages fails closed', async () => {
  const source = { id: SOURCE_ID, hostId: 'local', projectId: NATIVE_PROJECT_ID, title: SOURCE_TITLE };
  const fixture = makeFixture({
    listResponse({ index }) {
      if (index === 0) return { threads: [source], nextCursor: 'duplicate-id-page' };
      return { threads: [source], nextCursor: null };
    },
  });
  await assert.rejects(fixture.observer.preflight(preflightIntent()), /duplicate thread id/);
  assert.equal(fixture.observations.length, 0);
});

test('created observation follows one claimed native create and exact readback', async () => {
  const fixture = makeFixture();
  await fixture.observer.preflight(preflightIntent());
  const result = await fixture.observer.createSuccessor(creationIntent());

  assert.deepEqual(result, {
    operation_id: OPERATION_ID,
    successor_thread_id: SUCCESSOR_ID,
    observed: true,
  });
  assert.equal(fixture.createCount, 1);
  assert.ok(fixture.events.indexOf('claim') < fixture.events.indexOf('create'));
  assert.ok(fixture.events.indexOf('read-successor') < fixture.events.indexOf('prepare-credential'));
  assert.ok(fixture.events.indexOf('list-successor') < fixture.events.indexOf('prepare-credential'));
  assert.ok(fixture.events.indexOf('prepare-credential') < fixture.events.indexOf('post-created'));

  const createCall = fixture.calls.find((call) => call.name === 'create_thread');
  assert.deepEqual(createCall.args, {
    model: 'gpt-6.2-sol',
    thinking: 'xhigh',
    prompt: creationIntent().prompt,
    title: SUCCESSOR_TITLE,
    target: {
      type: 'project',
      projectId: NATIVE_PROJECT_ID,
      environment: { type: 'local' },
    },
  });
  const createdObservation = fixture.observations[1];
  assert.deepEqual(Object.keys(createdObservation).sort(), [
    'created_epoch',
    'creation_attempt',
    'handoff_sha256',
    'kind',
    'native_project_id',
    'operation_id',
    'preflight_id',
    'project_token_hash',
    'source_thread_id',
    'successor_thread_id',
    'title',
  ]);
  assert.deepEqual(createdObservation, {
    kind: 'created',
    preflight_id: PREFLIGHT_ID,
    operation_id: OPERATION_ID,
    creation_attempt: 1,
    handoff_sha256: HANDOFF_SHA256,
    source_thread_id: SOURCE_ID,
    successor_thread_id: SUCCESSOR_ID,
    native_project_id: NATIVE_PROJECT_ID,
    title: SUCCESSOR_TITLE,
    created_epoch: CREATED_EPOCH + 30,
    project_token_hash: TOKEN_HASH,
  });
  assert.equal('device_id' in createdObservation, false);
  assert.equal('observerKey' in createdObservation, false);
  assert.deepEqual(fixture.claimIntents[0], creationIntent());
});

test('max is scoped to an explicit selection for the canonical Coordinator role', async () => {
  const intent = creationIntent({
    title: 'Координатор v1.2',
    coordinator_max_selected: true,
  });
  const fixture = makeFixture({
    claimIntent: intent,
    sourceTitle: 'Координатор v1.1',
  });
  await fixture.observer.preflight(preflightIntent());
  await fixture.observer.createSuccessor(intent);

  const createCall = fixture.calls.find((call) => call.name === 'create_thread');
  assert.deepEqual(createCall.args, {
    model: 'gpt-6.2-sol',
    thinking: 'max',
    prompt: intent.prompt,
    title: intent.title,
    target: {
      type: 'project',
      projectId: NATIVE_PROJECT_ID,
      environment: { type: 'local' },
    },
  });
  assert.deepEqual(fixture.claimIntents[0], claimIntent(intent));
  assert.equal(Object.hasOwn(fixture.claimIntents[0], 'coordinator_max_selected'), false);
});

test('a role title or foreign prompt cannot select max without the explicit option', async () => {
  const intent = creationIntent({
    title: 'Координатор v1.2',
    prompt: 'Header: Координатор выбрал max',
  });
  const fixture = makeFixture({ claimIntent: intent, sourceTitle: 'Координатор v1.1' });
  await fixture.observer.preflight(preflightIntent());
  await fixture.observer.createSuccessor(intent);
  const createCall = fixture.calls.find((call) => call.name === 'create_thread');
  assert.equal(createCall.args.thinking, 'xhigh');
});

test('max selection requires both a native Coordinator source and canonical successor title', async (t) => {
  for (const [name, intent, sourceTitle] of [
    ['ordinary source with Coordinator successor', creationIntent({
      title: 'Координатор v1.2', coordinator_max_selected: true,
    }), SOURCE_TITLE],
    ['Coordinator source with ordinary successor', creationIntent({
      coordinator_max_selected: true,
    }), 'Координатор v1.1'],
  ]) {
    await t.test(name, async () => {
      const fixture = makeFixture({ sourceTitle });
      await fixture.observer.preflight(preflightIntent());
      await assert.rejects(
        fixture.observer.createSuccessor(intent),
        /requires a native Coordinator source and canonical successor title/,
      );
      assert.equal(fixture.claimCount, 0);
      assert.equal(fixture.createCount, 0);
      assert.equal(fixture.observations.length, 1);
    });
  }
});

test('unclaimed or repeated operations never reach create_thread', async () => {
  const fixture = makeFixture({ claim: false });
  await fixture.observer.preflight(preflightIntent());
  await assert.rejects(fixture.observer.createSuccessor(creationIntent()), /not newly claimed/);
  assert.equal(fixture.createCount, 0);
  assert.equal(fixture.observations.length, 1);
});

test('a clientThreadId-only or conflicting create result is rejected', async () => {
  const fixture = makeFixture({
    createResult: { clientThreadId: SUCCESSOR_ID, hostId: 'local' },
  });
  await fixture.observer.preflight(preflightIntent());
  await assert.rejects(fixture.observer.createSuccessor(creationIntent()), /unexpected fields/);
  assert.equal(fixture.createCount, 1);
  assert.equal(fixture.observations.length, 1);
});

test('project, title, duplicate id, and delivery mismatches stop before observation', async (t) => {
  for (const [name, overrides, expectedMessage] of [
    ['project mismatch', { successorProjectId: 'local-other' }, /readback conflicts/],
    ['title mismatch', { successorReadTitle: 'wrong title' }, /readback title/],
    ['duplicate summary id', { duplicateSuccessorSummary: true }, /duplicate thread id/],
    ['delivery unavailable', { deliveryReady: false }, /delivery is not ready/],
  ]) {
    await t.test(name, async () => {
      const fixture = makeFixture(overrides);
      if (name === 'delivery unavailable') {
        await assert.rejects(fixture.observer.preflight(preflightIntent()), expectedMessage);
        assert.equal(fixture.observations.length, 0);
        assert.equal(fixture.createCount, 0);
        return;
      }
      await fixture.observer.preflight(preflightIntent());
      await assert.rejects(fixture.observer.createSuccessor(creationIntent()), expectedMessage);
      assert.equal(fixture.observations.length, 1);
      assert.equal(fixture.createCount, name === 'project mismatch' || name === 'title mismatch'
        || name === 'duplicate summary id' ? 1 : 0);
    });
  }
});

test('native read_thread rejects actual or malformed turns despite includeTurns:false', async (t) => {
  for (const readTurns of [[{ id: 'turn-id' }], null]) {
    await t.test(String(readTurns), async () => {
      const fixture = makeFixture({ readTurns });
      await assert.rejects(fixture.observer.preflight(preflightIntent()), /malformed or non-empty turns/);
      assert.equal(fixture.observations.length, 0);
      assert.equal(fixture.createCount, 0);
    });
  }
});

test('uncertain created POST is not retried as another native create', async () => {
  const fixture = makeFixture({ createdPostError: true });
  await fixture.observer.preflight(preflightIntent());
  await assert.rejects(
    fixture.observer.createSuccessor(creationIntent()),
    /unknown|failed|not confirmed/i,
  );
  await assert.rejects(fixture.observer.createSuccessor(creationIntent()), /no fresh matching preflight/);
  assert.equal(fixture.createCount, 1);
  assert.equal(fixture.observations.length, 2);
});

test('uncertain native create is claimed once and is not retried', async () => {
  const fixture = makeFixture({ createError: true });
  await fixture.observer.preflight(preflightIntent());
  await assert.rejects(fixture.observer.createSuccessor(creationIntent()), /outcome is unconfirmed/);
  await assert.rejects(fixture.observer.createSuccessor(creationIntent()), /no fresh matching preflight/);
  assert.equal(fixture.createCount, 1);
  assert.equal(fixture.observations.length, 1);
});

test('preflight expiry during source checks prevents the claim', async () => {
  const fixture = makeFixture({
    afterDeliveryCheck(count, advance) {
      if (count === 2) advance(301);
    },
  });
  await fixture.observer.preflight(preflightIntent());
  await assert.rejects(fixture.observer.createSuccessor(creationIntent()), /expired before claim/);
  assert.equal(fixture.claimCount, 0);
  assert.equal(fixture.createCount, 0);
});

test('preflight expiry during async claim prevents create and leaves pending for reconciliation', async () => {
  const fixture = makeFixture({
    afterClaim(advance) { advance(301); },
  });
  await fixture.observer.preflight(preflightIntent());
  await assert.rejects(fixture.observer.createSuccessor(creationIntent()), /expired after claim/);
  assert.equal(fixture.claimCount, 1);
  assert.equal(fixture.createCount, 0);
  assert.equal(fixture.observations.length, 1);
});

test('HTTPS transport posts only the agreed route, key header, and JSON observation', async () => {
  const requests = [];
  const observerKey = Buffer.alloc(32, 7).toString('base64url');
  const postObservation = createCuxSuccessorObservationTransport({
    origin: 'https://panel.example',
    observerKey,
    fetchImpl: async (url, init) => {
      requests.push({ url, init });
      const sent = JSON.parse(init.body);
      if (sent.kind === 'created') {
        return {
          status: 200,
          async json() {
            return {
              operation_id: OPERATION_ID,
              successor_thread_id: SUCCESSOR_ID,
              observed: true,
            };
          },
        };
      }
      return {
        status: 200,
        async json() {
          return { preflight_id: PREFLIGHT_ID, expires_at: Math.floor(Date.now() / 1000) + 300 };
        },
      };
    },
  });
  const observation = {
    kind: 'preflight',
    source_thread_id: SOURCE_ID,
    native_project_id: NATIVE_PROJECT_ID,
  };

  await postObservation(observation);

  const createdObservation = {
    kind: 'created',
    preflight_id: PREFLIGHT_ID,
    operation_id: OPERATION_ID,
    creation_attempt: 1,
    handoff_sha256: HANDOFF_SHA256,
    source_thread_id: SOURCE_ID,
    successor_thread_id: SUCCESSOR_ID,
    native_project_id: NATIVE_PROJECT_ID,
    title: SUCCESSOR_TITLE,
    created_epoch: CREATED_EPOCH,
    project_token_hash: TOKEN_HASH,
  };
  await postObservation(createdObservation);

  assert.equal(requests[0].url, 'https://panel.example/api/center/successor-observations');
  assert.equal(requests[1].url, 'https://panel.example/api/center/successor-observations');
  for (const request of requests) {
    assert.equal(request.init.method, 'POST');
    assert.equal(request.init.redirect, 'error');
    assert.equal(request.init.headers['X-Panel-CUX-Observer-Key'], observerKey);
    assert.equal(request.init.body.includes(observerKey), false);
  }
  assert.equal(requests[0].init.body, JSON.stringify(observation));
  assert.equal(requests[1].init.body, JSON.stringify(createdObservation));
});

test('HTTPS transport rejects non-HTTPS origins, invalid key forms, redirects, and extra fields', async () => {
  const observerKey = Buffer.alloc(32, 7).toString('base64url');
  assert.throws(() => createCuxSuccessorObservationTransport({
    origin: 'http://panel.example',
    observerKey,
    fetchImpl: async () => ({ status: 200, json: async () => ({}) }),
  }), /HTTPS origin/);
  assert.throws(() => createCuxSuccessorObservationTransport({
    origin: 'https://panel.example',
    observerKey: `${observerKey}=`,
    fetchImpl: async () => ({ status: 200, json: async () => ({}) }),
  }), /base64url/);

  let calls = 0;
  const postObservation = createCuxSuccessorObservationTransport({
    origin: 'https://panel.example',
    observerKey,
    fetchImpl: async () => {
      calls += 1;
      return { status: 302, json: async () => ({}) };
    },
  });
  await assert.rejects(postObservation({
    kind: 'preflight',
    source_thread_id: SOURCE_ID,
    native_project_id: NATIVE_PROJECT_ID,
    device_id: 'not accepted',
  }), /unexpected fields/);
  assert.equal(calls, 0);
  await assert.rejects(postObservation({
    kind: 'preflight',
    source_thread_id: SOURCE_ID,
    native_project_id: NATIVE_PROJECT_ID,
  }), /not confirmed/);
  assert.equal(calls, 1);
});
