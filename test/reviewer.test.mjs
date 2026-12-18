import test from 'node:test';
import assert from 'node:assert/strict';
import { __test } from '../lib/index.js';
import { reviewer, presets, selection } from '../lib/reviewer.js';

function fixture(policy, results, review = {}) {
  const calls = [], controller = new AbortController();
  const gate = new __test.SandboxGate({ permissionPresets: { current: () => 'sandbox-open' }, llm: {
    async *stream(request) {
      calls.push(request);
      const result = results.shift();
      if (result === 'abort') controller.abort();
      yield { type: 'text-delta', index: 0, text: result === 'bad' ? 'invalid' : JSON.stringify({ decision: result }) };
      yield { type: 'finish', reason: { kind: 'stop' } };
    },
  } }, { denyRegions: ['/blocked'], readOnlyRegions: ['/zone'], policies: { zone: policy, other: 'review' }, review });
  const session = { id: 'a', header: { cwd: '/work' }, requestHeader: () => ({ config: { provider: 'a', model: 'b' } }),
    snapshotEvents: () => [{ type: 'user/message', data: { source: { kind: 'user' }, content: [{ type: 'text', text: '写入' }] } }] };
  return { calls, run: (path = '/zone/file') => gate.preExecute({ name: 'write', agent: { session }, signal: controller.signal,
    arguments: { file_path: path } }, () => ({ kind: 'allow' })) };
}

test('跨区最严优先、硬拒不调用预审', async () => {
  assert.equal(__test.stricterPolicy(['review', 'review-deny', 'allow']), 'review-deny');
  assert.equal(__test.stricterPolicy(['review-deny', 'read-only']), 'read-only');
  const f = fixture('read-only', ['allow']);
  assert.equal((await f.run()).kind, 'deny');
  assert.equal((await f.run('/blocked/x')).kind, 'deny');
  assert.equal(f.calls.length, 0);
});
test('明确拒绝不重试，审核通过可执行，旧策略仍转人工', async () => {
  const f = fixture('review-deny', ['deny', 'allow', 'deny'], { retry: true });
  assert.equal((await f.run()).kind, 'deny');
  assert.equal(f.calls.length, 1);
  assert.equal((await f.run()).kind, 'allow');
  assert.equal((await f.run('/other/x')).kind, 'ask');
});
test('指定审核路由和推理深度，格式故障只重试一次', async () => {
  const f = fixture('review', ['bad', 'bad', 'allow'], { provider: 'p', model: 'm', effort: 'high', failure: 'deny', retry: true });
  assert.equal((await f.run()).info.code, 'SANDBOX_GATE_REVIEW_ERROR');
  assert.equal(f.calls.length, 2);
  for (const r of f.calls) {
    assert.deepEqual([r.provider, r.model, r.reasoningEffort], ['p','m','high']);
    assert.ok(!('temperature' in r));
  }
  assert.equal((await fixture('review', ['bad','allow'], { retry: true }).run()).kind, 'allow');
  assert.equal((await fixture('review', ['bad']).run()).kind, 'ask');
  assert.equal((await fixture('review', ['deny'], { failure: 'deny' }).run()).kind, 'ask');
  assert.equal((await fixture('review', ['deny'], { unattended: true }).run()).kind, 'deny');
});
test('取消不可转人工或重试；会话隔离且预设不能覆盖路径策略', async () => {
  const f = fixture('review', ['abort','allow'], { retry: true });
  assert.equal((await f.run()).kind, 'deny'); assert.equal(f.calls.length, 1);
  assert.throws(() => reviewer({ provider: 'p' }));
  assert.throws(() => presets([{ name: '无人值守', review: {} }]));
  assert.throws(() => selection({ sessions: { a: { name: 'broken' } } }, 'a'));
  const policy = { sessions: { a: { name: 'test', review: { ...reviewer(), unattended: true, policies: { zone: 'allow' } } } } };
  assert.equal(selection(policy, 'a').review.unattended, true);
  assert.equal(selection(policy, 'a').review.policies, undefined);
  assert.equal(selection(policy, 'b').review.unattended, false);
});

test('异常输出不能放行，取消不依赖供应商响应', { timeout: 1000 }, async () => {
  for (const bad of ['[{"decision":"allow"}]', 'ok {"decision":"allow"}', '{"decision":"allow","reason":0}']) {
    assert.throws(() => __test.parseGateDecision(bad));
  }
  const gate = new __test.SandboxGate({});
  gate.askModel = () => new Promise(() => {});
  const controller = new AbortController();
  const pending = gate.review({ signal: controller.signal }, {}, {}, 'review', reviewer({ retry: true }));
  controller.abort();
  assert.equal((await pending).decision, 'error');
});
