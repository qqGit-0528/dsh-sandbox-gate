import test from 'node:test';
import assert from 'node:assert/strict';
import { __test } from '../lib/index.js';
import { writeRules } from '../lib/policy.js';

const base = { denyRegions: ['/demo/private'], zones: [
  { name: '项目', paths: ['/demo'], policy: 'allow' },
  { name: '归档', paths: ['re:^/demo/archive(?:/|$)'], policy: 'read-only' },
  { name: '外部', paths: ['/external'], policy: 'review-deny' },
], policies: { other: 'review' } };
const session = { id: 'unit', header: { cwd: '/demo' }, requestHeader: () => ({ config: { provider: 'test', model: 'fixture' } }),
  snapshotEvents: () => [{ type: 'user/message', data: { source: { kind: 'user' }, content: [{ type: 'text', text: 'test' }] } }] };
function run(name, args, policy = base, capture = () => {}) {
  const gate = new __test.SandboxGate({ permissionPresets: { current: () => 'sandbox-open' }, llm: {
    async *stream(req) {
      capture(req.messages[0].content[0].text);
      yield { type: 'text-delta', index: 0, text: '{"decision":"deny"}' };
      yield { type: 'finish', reason: { kind: 'stop' } };
    },
  } }, policy);
  return gate.preExecute({ name, arguments: args, agent: { session }, signal: new AbortController().signal }, () => ({ kind: 'allow' }));
}

test('旧限制区域原样迁移，零组保留工作区和其余区域', async () => {
  const old = __test.regions({ readOnlyRegions: ['/data'], policies: { zone: 'review-deny', other: 'allow' } });
  assert.deepEqual(old.zones, [{ name: '限制区域一', paths: ['/data'], policy: 'review-deny' }]);
  const none = { ...base, zones: [] };
  assert.equal((await run('write', { file_path: 'archive/a' }, none)).kind, 'allow');
  assert.equal((await run('write', { file_path: '/external/a' }, none)).kind, 'ask');
});
test('禁止重名、无效正则和未知策略', () => {
  for (const z of [base.zones[0], { name: 'bad', paths: ['re:('], policy: 'allow' }, { name: 'bad', paths: [], policy: 'invalid' }]) {
    assert.throws(() => __test.regions({ ...base, zones: [...base.zones, z] }));
  }
});
test('重叠与顺序无关；显式规则优先于工作区；禁止跨区移动', async () => {
  for (const zones of [base.zones, [...base.zones].reverse()]) {
    const policy = { ...base, zones };
    assert.equal((await run('read', { file_path: 'private/a' }, policy)).kind, 'deny');
    assert.equal((await run('write', { file_path: 'archive/a' }, policy)).kind, 'deny');
    assert.equal((await run('write', { file_path: 'normal' }, policy)).kind, 'allow');
    assert.equal((await run('bash', { command: 'mv /demo/archive/a /demo/a' }, policy)).kind, 'deny');
    const input = '*** Begin Patch\n*** Add File: normal\n+x\n*** Update File: src\n*** Move to: archive/y\n*** End Patch';
    assert.equal((await run('apply_patch', { input }, policy)).kind, 'deny');
    assert.equal(writeRules(__test.classifyCall({ name: 'apply_patch', arguments: { input } }, { ...policy, cwd: '/demo' }), policy).length, 4);
  }
});
test('审核不发送无关的禁访清单、正则、区域名称', async () => {
  let payload;
  assert.equal((await run('write', { file_path: '/external/x' }, base, s => { payload = s; })).kind, 'deny');
  assert.match(payload, /external\/x/);
  assert.doesNotMatch(payload, /private|archive|归档|外部/);
});
