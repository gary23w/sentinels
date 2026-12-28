import test from 'node:test';
import assert from 'node:assert/strict';
import { environment } from './d1.mjs';
import { SIGNALS } from '../src/signals.mjs';
import { seal } from '../src/util.mjs';

// An alternate source is useful for checking the regression against the unchanged checkout.
const { default: worker, PROTOCOL } = await import(process.env.SENTINEL_TEST_SOURCE || '../src/service.mjs');
const { learnShapes, recallSimilar } = await import(process.env.SENTINEL_TEST_SOURCE ? new URL('./learning.mjs', process.env.SENTINEL_TEST_SOURCE).href : '../src/learning.mjs');
const ADMIN = 'a'.repeat(40), KEY = 'e'.repeat(40), ADDRESS = '203.0.113.50';
const item = (n, paused = false) => ({ key: n.toString(16).padStart(32, '0'), name: 'dash', path: '/tmp/dash', parent: 'php-fpm',
  signals: ['shell_from_web_server', 'risky_command_line'].map(id => ({ id, points: SIGNALS[id].weight, evidence: 'device evidence' })),
  remotes: [{ address: ADDRESS, port: 443, names: [], direction: 'out' }], actions: paused ? [{ action: 'paused', programs: 1, reason: 'hostile' }] : [] });
const report = (cases = [], results = []) => ({ protocol: PROTOCOL, version: '1', platform: 'linux', cases, results });
function service(changes = {}, db) {
  const env = environment({ WATCHLIST: 'off', TOR_EXITS: 'off', ...(db ? { DB: db } : {}), ...changes }), waiting = [];
  const call = async (method, path, body, token) => {
    const response = await worker.fetch(new Request('https://sentinel.example' + path, { method,
      headers: { 'Content-Type': 'application/json', ...(token ? { Authorization: 'Bearer ' + token } : {}) }, body: body ? JSON.stringify(body) : undefined }), env,
      { waitUntil: promise => waiting.push(promise) });
    assert.equal(response.status < 500, true, await response.clone().text());
    return response.json();
  };
  const enroll = label => call('POST', '/v1/enroll', { protocol: PROTOCOL, key: KEY, platform: 'linux', version: '1', label });
  return { env, call, enroll, settle: () => Promise.all(waiting.splice(0)) };
}
const model = run => ({ AI_PROVIDER: 'workers-ai', AI_MODEL: 'synthetic-model', AI: { run: async () => {
  run(); return { response: JSON.stringify({ summary: 'A synthetic review.', recommendation: 'stop', confidence: 'high' }) };
} } });

test('an unpaused case cannot be repeatedly resolved with a fabricated fallback stop', async () => {
  let calls = 0;
  const s = service(model(() => calls++)), device = await s.enroll('one'), entry = item(1);
  await s.call('POST', '/v1/report', report([entry]), device.token); await s.settle();
  for (let round = 0; round < 4; round++) {
    await s.call('POST', '/v1/report', report([entry], [{ key: entry.key, action: 'stopped', programs: 0, fallback: true }]), device.token);
    await s.settle();
  }
  const found = (await s.call('GET', '/v1/cases', null, ADMIN)).cases[0];
  const full = await s.call('GET', '/v1/cases/' + found.id, null, ADMIN);
  assert.equal(calls, 1);
  assert.equal(full.detail.outcome, undefined);
});

test('a genuine paused fallback can be acknowledged once, including concurrent replays', async () => {
  const s = service({ RESPONSE_MODE: 'decide' }), device = await s.enroll('one'), entry = item(2, true);
  const id = '11111111-1111-4111-8111-111111111111';
  await s.env.DB.prepare("INSERT INTO cases(id,device_id,case_key,level,severity,title,detail,first_seen_at,last_seen_at) VALUES(?,?,?,'SUSPECT','high','paused',?,1,1)")
    .bind(id, device.device_id, entry.key, await seal(entry, s.env.DATA_KEY)).run();
  const ack = programs => s.call('POST', '/v1/report', report([], [{ key: entry.key, action: 'stopped', programs, fallback: true }]), device.token);
  await ack(1);
  await Promise.all([ack(2), ack(3)]);
  const full = await s.call('GET', '/v1/cases/' + id, null, ADMIN);
  assert.equal(full.state, 'resolved');
  assert.equal(full.detail.outcome.programs, 1);
});

test('one atomic device allowance bounds concurrent advice and decisions, survives restarts, and leaves manual review available', async () => {
  let calls = 0;
  const config = model(() => calls++), s = service(config), device = await s.enroll('one');
  await Promise.all(Array.from({ length: 24 }, (_, n) => s.call('POST', '/v1/report', report([item(n + 10, n % 2 === 0)]), device.token)));
  await s.settle();
  assert.equal(calls, 12);
  const restarted = service(config, s.env.DB);
  await restarted.call('POST', '/v1/report', report([item(99)]), device.token); await restarted.settle();
  assert.equal(calls, 12);
  const found = (await restarted.call('GET', '/v1/cases', null, ADMIN)).cases[0];
  await restarted.call('POST', '/v1/cases/' + found.id + '/analyze', {}, ADMIN);
  assert.equal(calls, 13);
  const other = await restarted.enroll('two');
  await restarted.call('POST', '/v1/report', report([item(100)]), other.token); await restarted.settle();
  assert.equal(calls, 14);
});

test('a trusted host can own admission without a hidden daily allowance', async () => {
  let calls = 0;
  const s = service({ ...model(() => calls++), AUTO_MODEL_CALLS_A_DAY: '0' }), device = await s.enroll('hosted');
  for (let n = 1; n <= 16; n++) await s.call('POST', '/v1/report', report([item(n)]), device.token);
  await s.settle();
  assert.equal(calls, 16);
});

test('forwarded cloud and edge cases use the same automatic admission control as device reports', async () => {
  let calls = 0;
  const s = service(model(() => calls++));
  const records = Array.from({ length: 16 }, (_, n) => ({ activityDisplayName: 'Add service principal credentials', initiatedBy: { user: { userPrincipalName: 'synthetic-' + n } } }));
  await s.call('POST', '/v1/cloud-events', { source: 'entra-audit', records }, ADMIN); await s.settle();
  assert.equal(calls, 12);
  const marks = Array.from({ length: 16 }, (_, n) => Array.from({ length: 3 }, () => ({ client: '203.0.113.' + (n + 1), injection: 'SQL injection', answered: true }))).flat();
  await s.call('POST', '/v1/edge-events', { name: 'synthetic-edge', records: marks }, ADMIN); await s.settle();
  assert.equal(calls, 24);
});

test('device stop claims keep their evidence locally and cannot arm peer scoring or firewalls', async () => {
  for (const FLEET_BLOCK of ['off', 'on']) {
    const s = service({ FLEET_BLOCK }), one = await s.enroll('one'), two = await s.enroll('two');
    const entry = { ...item(3), actions: [{ action: 'stopped', programs: 1, reason: 'claimed by device' }] };
    await s.call('POST', '/v1/report', report([entry]), one.token);
    let answer = await s.call('POST', '/v1/report', report(), two.token);
    assert.deepEqual(answer.fleet.indicators, {});
    assert.deepEqual(answer.fleet.block || [], []);
    const found = (await s.call('GET', '/v1/cases', null, ADMIN)).cases[0];
    assert.equal((await s.call('GET', '/v1/cases/' + found.id, null, ADMIN)).detail.remotes[0].address, ADDRESS);
    await s.call('POST', '/v1/cases/' + found.id + '/action', { action: 'confirm' }, ADMIN);
    answer = await s.call('POST', '/v1/report', report(), two.token);
    assert.ok(answer.fleet.indicators[ADDRESS]);
    assert.deepEqual(answer.fleet.block || [], FLEET_BLOCK === 'on' ? [ADDRESS] : []);
  }
});

test('a model stop keeps local authority and never authorizes a peer destination, including later device changes', async () => {
  const s = service(model(() => {})), device = await s.enroll('one'), entry = item(4, true);
  await s.call('POST', '/v1/report', report([entry]), device.token);
  await s.call('POST', '/v1/report', report([{ ...entry, actions: [], remotes: [{ address: '198.51.100.71', port: 443, names: [], direction: 'out' }] }]), device.token);
  await s.call('POST', '/v1/report', report([], [{ key: entry.key, action: 'stopped', programs: 1 }]), device.token);
  const shared = await s.call('GET', '/v1/fleet', null, ADMIN);
  assert.deepEqual(shared.indicators, []);
});

test('retained device-only indicators do not survive the enforcement boundary after an upgrade', async () => {
  const s = service({ FLEET_BLOCK: 'on' }), one = await s.enroll('one'), two = await s.enroll('two');
  await s.call('POST', '/v1/report', report([item(5)]), one.token);
  const found = (await s.call('GET', '/v1/cases', null, ADMIN)).cases[0], stamp = Math.floor(Date.now() / 1000);
  await s.env.DB.prepare('INSERT INTO fleet_indicators(address,reason,case_id,added_at,expires_at) VALUES(?,?,?,?,?)')
    .bind(ADDRESS, 'legacy device claim', found.id, stamp, stamp + 86400).run();
  assert.deepEqual((await s.call('GET', '/v1/fleet', null, ADMIN)).indicators, []);
  let answer = await s.call('POST', '/v1/report', report(), two.token);
  assert.deepEqual(answer.fleet.indicators, {}); assert.deepEqual(answer.fleet.block, []);
  await s.call('POST', '/v1/cases/' + found.id + '/action', { action: 'confirm' }, ADMIN);
  answer = await s.call('POST', '/v1/report', report(), two.token);
  assert.ok(answer.fleet.indicators[ADDRESS]);
  await s.call('POST', '/v1/cases/' + found.id + '/action', { action: 'trust' }, ADMIN);
  answer = await s.call('POST', '/v1/report', report(), two.token);
  assert.deepEqual(answer.fleet.indicators, {});
  // A deliberate operator indicator is independently authorized, even when it replaces a legacy row.
  await s.call('POST', '/v1/fleet/add', { address: ADDRESS }, ADMIN);
  assert.ok((await s.call('POST', '/v1/report', report(), two.token)).fleet.indicators[ADDRESS]);
});

test('model-only signal pairs cannot teach peer containment and are not represented as operator precedent', async () => {
  const shape = ['shell_from_web_server', 'unsigned_program'];
  assert.deepEqual(learnShapes(Array.from({ length: 3 }, () => ({ shape, verdict: 'confirmed', source: 'model' }))), []);
  assert.deepEqual(learnShapes([{ shape, verdict: 'confirmed' }, ...Array.from({ length: 2 }, () => ({ shape, verdict: 'confirmed', source: 'model' }))]), [shape]);
  const s = service({ ...model(() => {}), LEARN_FROM: 'operators-and-model' }), one = await s.enroll('one'), two = await s.enroll('two');
  for (let n = 1; n <= 3; n++) {
    const entry = item(n + 30, true);
    await s.call('POST', '/v1/report', report([entry]), one.token);
    await s.call('POST', '/v1/report', report([], [{ key: entry.key, action: 'stopped', programs: 1 }]), one.token);
  }
  assert.deepEqual((await s.call('POST', '/v1/report', report(), two.token)).shapes, []);
  const similar = await recallSimilar(s.env, 'linux', item(31));
  assert.equal(similar.confirmed, 0);
});

test('opt-in model learning remembers the judged signals, not signals rewritten before acknowledgement', async () => {
  const s = service({ ...model(() => {}), LEARN_FROM: 'operators-and-model' }), device = await s.enroll('one');
  const weak = ['shell_from_web_server', 'unsigned_program'].map(id => ({ id, points: SIGNALS[id].weight, evidence: 'device claim' }));
  const seed = { ...item(50), signals: weak };
  await s.call('POST', '/v1/report', report([seed]), device.token);
  let found = (await s.call('GET', '/v1/cases', null, ADMIN)).cases.find(row => row.state === 'open');
  await s.call('POST', '/v1/cases/' + found.id + '/action', { action: 'confirm' }, ADMIN);
  for (let n = 1; n <= 3; n++) {
    const entry = item(n + 50, true);
    await s.call('POST', '/v1/report', report([entry]), device.token);
    await s.call('POST', '/v1/report', report([{ ...entry, actions: [], signals: weak }]), device.token);
    await s.call('POST', '/v1/report', report([], [{ key: entry.key, action: 'stopped', programs: 1 }]), device.token);
  }
  assert.deepEqual((await s.call('GET', '/v1/learning', null, ADMIN)).shapes, []);
});

test('a delayed model decision cannot overwrite an operator trust and release', async () => {
  let started, finish;
  const ready = new Promise(resolve => { started = resolve; }), gate = new Promise(resolve => { finish = resolve; });
  const s = service({ AI_PROVIDER: 'workers-ai', AI_MODEL: 'synthetic-model', AI: { run: async () => {
    started(); await gate; return { response: JSON.stringify({ summary: 'A delayed synthetic stop.', recommendation: 'stop', confidence: 'high' }) };
  } } });
  const device = await s.enroll('one'), entry = item(60, true);
  const pending = s.call('POST', '/v1/report', report([entry]), device.token);
  await ready;
  const found = (await s.call('GET', '/v1/cases', null, ADMIN)).cases[0];
  await s.call('POST', '/v1/cases/' + found.id + '/action', { action: 'trust' }, ADMIN);
  finish();
  const answer = await pending;
  assert.deepEqual(answer.commands, [{ key: entry.key, action: 'release' }]);
  assert.deepEqual(answer.trusted, [entry.key]);
  assert.equal((await s.call('GET', '/v1/cases/' + found.id, null, ADMIN)).analysis.decision.by, 'operator');
});
