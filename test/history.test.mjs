import test from 'node:test';
import assert from 'node:assert/strict';
import { __test } from '../lib/index.js';
import { DecisionHistory } from '../lib/history.js';

const makeGate = () => new __test.SandboxGate({ permissionPresets: { current: () => 'sandbox-open' } }, {
  denyRegions: ['/private'], zones: [{ name: '原件', paths: ['/original'], policy: 'read-only' }], policies: { other: 'review' },
});
const call = (path = '/export/file') => ({ token: Symbol(), name: 'write', callId: 'same', signal: new AbortController().signal,
  agent: { session: { id: 'session-hidden', header: { cwd: '/workspace' } }, inject: async () => {} },
  arguments: { file_path: path, content: 'hidden-content' } });

test('禁访和只读记录规则摘要，不记录调用原文', async () => {
  const gate = makeGate();
  for (const path of ['/private/data', '/original/image']) assert.equal((await gate.preExecute(call(path), assert.fail)).kind, 'deny');
  const rows = gate.history.rows();
  assert.deepEqual(rows.map(r => r.area), ['原件', '禁访区域']);
  assert.doesNotMatch(JSON.stringify(rows), /hidden|private|image/);
});

test('明确答复才关联批注，未答复、不同选择和审核故障不会泄露草稿', async () => {
  for (const outcome of ['allowed-once', 'rejected', 'cancelled']) {
    const gate = makeGate();
    gate.review = async () => ({ decision: 'error', reason: 'token=fixture' });
    const exec = call();
    const ask = await gate.preExecute(exec, assert.fail);
    const req = { ...exec, reason: ask.reason, toolName: exec.name };
    assert.equal(gate.history.rows()[0].decision, '待确认');
    await gate.approval(req, async () => {
      const body = { ...req, sessionId: exec.agent.session.id, outcome: 'rejected', text: '先做副本' };
      assert.throws(() => gate.annotate({ ...body, sessionId: 'another' }));
      gate.annotate(body);
      assert.equal(gate.history.rows()[0].note, undefined);
      return outcome;
    });
    gate.history.result(exec, { isError: true });
    const [item] = gate.history.rows();
    assert.equal(item.reviewOutcome, 'error');
    assert.equal(item.feedbackOptions, undefined);
    assert.deepEqual(gate.history.snapshot().insights, { pending: 0, faults: 1, groups: [] });
    assert.equal(item.decision, { 'allowed-once': '放行', rejected: '拒绝', cancelled: '已取消' }[outcome]);
    assert.equal(item.note, outcome === 'rejected' ? '先做副本' : undefined);
    assert.equal(item.result, outcome === 'allowed-once' ? '调用失败' : '未执行');
    assert.doesNotMatch(JSON.stringify(item), /export|fixture|hidden/);
  }
});

test('缺少审批通道不等于取消，路径尾部、短口令及工具输出不保留', async () => {
  const gate = makeGate();
  gate.review = async () => ({ decision: 'deny', reason: '保护 /export/my folder' });
  const exec = call();
  await gate.preExecute(exec, assert.fail);
  gate.history.result(exec, { isError: true, error: { info: { code: 'APPROVAL_UNAVAILABLE' } } });
  assert.equal(gate.history.rows()[0].decision, '审批不可用');
  const second = call();
  const ask = await gate.preExecute(second, assert.fail);
  const req = { ...second, reason: ask.reason, toolName: second.name };
  await gate.approval(req, async () => {
    gate.annotate({ ...req, sessionId: second.agent.session.id, outcome: 'allowed-once', text: 'PIN=1234' });
    return 'allowed-once';
  });
  gate.history.result(second, { isError: true, error: { info: { code: 'ABORTED_BEFORE_DISPATCH' } }, content: 'fixture' });
  assert.equal(gate.history.rows()[0].result, '未执行');
  assert.doesNotMatch(JSON.stringify(gate.history.rows()), /folder|1234|fixture/);
});

test('模型拒绝后允许一次只进入待复核；改选、撤回和过期请求不影响授权', async () => {
  const gate = makeGate();
  let reviews = 0;
  gate.policyOverride.zones.push({ name: '项目', paths: ['/workspace/project'], policy: 'review' });
  gate.review = async () => { reviews++; return { decision: 'deny', reason: '误认为仓库在工作区外' }; };
  const submit = async () => {
    const exec = call('/workspace/project/file');
    const ask = await gate.preExecute(exec, assert.fail);
    assert.equal(ask.kind, 'ask');
    const [pending] = gate.history.rows();
    assert.throws(() => gate.history.feedback({ id: pending.id, version: 0, feedback: 'workspace' }));
    const req = { ...exec, reason: ask.reason, toolName: exec.name };
    await gate.approval(req, async () => {
      gate.annotate({ ...req, sessionId: exec.agent.session.id, outcome: 'allowed-once', text: '这次例外' });
      return 'allowed-once';
    });
    gate.history.result(exec, { isError: false });
    return gate.history.rows()[0];
  };
  const first = await submit();
  assert.equal(first.reviewOutcome, 'deny');
  assert.equal(first.humanOutcome, 'allowed-once');
  assert.equal(first.candidate, true);
  assert.deepEqual(gate.history.snapshot().insights, { pending: 1, faults: 0, groups: [] });
  const update = (id, version, feedback) => gate.history.feedback({ id, version, feedback });
  update(first.id, 0, 'workspace');
  assert.throws(() => update(first.id, 0, 'exception'), /刷新/);
  const second = await submit();
  assert.equal(reviews, 2);
  update(second.id, 0, 'workspace');
  const stats = () => gate.history.snapshot().insights;
  assert.equal(stats().groups[0].count, 2);
  assert.equal(stats().pending, 0);
  assert.doesNotMatch(JSON.stringify(stats()), /hidden|这次例外|误认为/);
  update(first.id, 1, 'exception');
  assert.deepEqual(stats().groups.map(g => g.count), [1, 1]);
  update(first.id, 2, '');
  assert.equal(stats().pending, 1);
  gate.history.clear();
  assert.throws(() => update(first.id, 3, 'correct'), /过期/);
  assert.deepEqual(stats().groups, []);
});

test('错误放行可反馈，审核取消、人工拒绝和硬拒不算待复核', async () => {
  const gate = makeGate();
  gate.review = async () => ({ decision: 'allow' });
  await gate.preExecute(call(), async () => ({ kind: 'allow' }));
  const [row] = gate.history.rows();
  assert.equal(row.reviewOutcome, 'allow');
  gate.history.feedback({ id: row.id, version: 0, feedback: 'unsafe' });
  gate.review = async () => ({ decision: 'deny' });
  for (const outcome of ['cancelled', 'rejected']) {
    const exec = call();
    const ask = await gate.preExecute(exec, assert.fail);
    await gate.approval({ ...exec, toolName: exec.name, reason: ask.reason }, async () => outcome);
    const [entry] = gate.history.rows();
    assert.throws(() => gate.history.feedback({ id: entry.id, version: 0, feedback: 'exception' }));
  }
  assert.equal((await gate.preExecute(call('/private/hidden'), assert.fail)).kind, 'deny');
  const [blocked] = gate.history.rows();
  gate.history.feedback({ id: blocked.id, version: 0, feedback: 'rule' });
  assert.equal((await gate.preExecute(call('/private/hidden'), assert.fail)).kind, 'deny');
  assert.equal(gate.history.snapshot().insights.pending, 0);
});

test('同名调用乱序回报不串联；清空、过期和容量限制生效', t => {
  t.mock.timers.enable({ apis: ['Date', 'setTimeout'], now: 100 });
  const log = new DecisionHistory();
  const a = call(), b = call();
  const info = { decision: '放行', via: '区域规则', area: '工作区', reason: '允许' };
  log.record(a, info); log.record(b, info);
  log.result(a, { isError: false });
  assert.deepEqual(log.rows().map(r => r.result), ['待回报', '工具成功']);
  log.clear(); log.result(b, { isError: true });
  assert.deepEqual(log.rows(), []);
  for (let n = 0; n < 1001; n++) log.record(call(), info);
  assert.equal(log.rows().length, 1000);
  const latest = log.rows()[0];
  log.feedback({ id: latest.id, version: 0, feedback: 'rule' });
  t.mock.timers.tick(7 * 86400000 - 1);
  assert.equal(log.rows()[0].feedback, 'rule');
  t.mock.timers.tick(1);
  assert.throws(() => log.feedback({ id: latest.id, version: 1, feedback: 'correct' }), /过期/);
  assert.deepEqual(log.snapshot().insights.groups, []);
  assert.deepEqual(log.rows(), []);
});
