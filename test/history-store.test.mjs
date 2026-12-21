import test from 'node:test';
import { randomUUID } from 'node:crypto';
import assert from 'node:assert/strict';
import { mkdtempSync, readFileSync, rmSync, statSync, symlinkSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { realpathSync, unlinkSync } from 'node:fs';
import { SampleLibrary } from '../lib/samples.js';
import { DecisionHistory } from '../lib/history.js';

function fixture(t) {
  const home = mkdtempSync(join(realpathSync(import.meta.dirname), '.gate-history-'));
  const file = join(home, 'sandbox-gate-history.json');
  const logs = [];
  t.after(() => {
    logs.forEach(log => log.dispose());
    assert.equal(realpathSync(home), home);
    rmSync(home, { recursive: true });
  });
  return { home, file, read: () => readFileSync(file, 'utf8'), open() {
    const log = new DecisionHistory(home);
    logs.push(log);
    return log;
  } };
}

const exec = { name: 'bash', agent: { session: { id: 'raw-session' } }, token: 'raw-key', callId: 'raw-call',
  arguments: { command: 'echo raw-command' } };
const ask = { reason: 'Sandbox gate [11223344-1111-2222-3333-123456789abc]' };
const pending = { decision: '待确认', via: '模型审核 → 人工', reviewOutcome: 'deny', model: 'reviewer',
  retries: 1, area: '工作区', reason: exec.arguments.command, ask };
const rule = { decision: '放行', via: '区域规则', area: '工作区', reason: '写入策略允许' };

test('重启仅恢复展示字段、反馈版本和结果，迟到回调无效', t => {
  const { open, read, file } = fixture(t);
  const a = open();
  a.record(exec, { ...pending, strictOnly: true });
  const req = { ...exec, ...ask };
  a.answer(req, 'allowed-once', { outcome: 'allowed-once', text: 'raw-note' });
  a.result(exec, { isError: false, content: 'raw-output' });
  const [{ id, note }] = a.rows();
  assert.equal(note, 'raw-note');
  a.feedback({ id, version: 0, feedback: 'risk' });
  a.record(exec, pending);
  a.dispose();
  assert.doesNotMatch(read(), /raw-|11223344|ticket|token|callId/i);
  if (process.platform !== 'win32') assert.equal(statSync(file).mode & 0o777, 0o600);
  const b = open();
  b.answer(req, 'allowed-once');
  b.result(exec, { isError: false });
  const [inactive, saved] = b.rows();
  assert.equal(saved.strictOnly, true);
  assert.equal(inactive.strictOnly, undefined);
  assert.equal(inactive.decision, '状态未知');
  assert.equal(inactive.result, '未知');
  assert.equal(inactive.humanOutcome, undefined);
  assert.match(saved.note, /未保存/);
  assert.match(saved.reason, /未保存/);
  assert.deepEqual([saved.id, saved.model, saved.retries, saved.reviewOutcome, saved.humanOutcome, saved.result,
    saved.feedback, saved.feedbackVersion], [id, 'reviewer', 1, 'deny', 'allowed-once', '工具成功', 'risk', 1]);
  b.feedback({ id, version: 1, feedback: '' });
  assert.equal(open().snapshot().insights.pending, 1);
});

test('第二个宿主不能代答，也不干扰原宿主仍在等待的审批', t => {
  const { open } = fixture(t);
  const a = open();
  a.record(exec, pending);
  const b = open();
  b.answer({ ...exec, ...ask }, 'allowed-once');
  b.record(exec, rule);
  assert.equal(a.rows()[1].decision, '待确认');
  assert.equal(b.rows()[1].decision, '状态未知');
  a.answer({ ...exec, ...ask }, 'rejected');
  assert.equal(b.rows()[1].decision, '拒绝');
});

test('跨实例保留实时回调，反馈冲突及清空后禁止旧记录复活', t => {
  const { open, read } = fixture(t);
  const a = open();
  a.record(exec, rule);
  const [{ id }] = a.rows();
  const b = open();
  b.feedback({ id, version: 0, feedback: 'rule' });
  assert.throws(() => a.feedback({ id, version: 0, feedback: 'unsafe' }), /刷新/);
  a.result(exec, { isError: false });
  assert.equal(b.rows()[0].result, '工具成功');
  assert.equal(b.rows()[0].feedback, 'rule');
  a.record(exec, pending);
  b.clear();
  a.answer({ ...exec, ...ask }, 'allowed-once');
  a.result(exec, { isError: false });
  assert.deepEqual(a.rows(), []);
  assert.deepEqual(JSON.parse(read()).rows, []);
  a.record(exec, rule);
  assert.equal(open().rows().length, 1);
  assert.ok(!read().includes(id));
});

test('容量与到期清理同时作用于磁盘', t => {
  t.mock.timers.enable({ apis: ['Date', 'setTimeout'], now: 100 });
  const { open, read, home } = fixture(t);
  const a = open();
  const db = new SampleLibrary(home);
  const { library } = db.handle(a, { action: 'samples-toggle', enabled: true, libraryRevision: 'empty' });
  a.record(exec, rule);
  const id = a.rows()[0].id;
  db.handle(a, { action: 'feedback', version: 0, feedback: 'rule', id, libraryRevision: library.revision });
  const seed = JSON.parse(read());
  for (let i = 1; i < 1000; i++) seed.rows.unshift({ ...seed.rows[0], id: randomUUID(), area: '区'.repeat(110), feedback: '' });
  writeFileSync(join(home, 'sandbox-gate-history.json'), JSON.stringify(seed));
  a.record(exec, rule);
  assert.equal(a.rows().some(row => row.id === id), false);
  assert.equal(open().rows().length, 1000);
  t.mock.timers.tick(86400000);
  assert.equal(open().rows().length, 1000);
  t.mock.timers.tick(6 * 86400000);
  assert.deepEqual(JSON.parse(read()).rows, []);
  assert.equal(new SampleLibrary(home).handle(open(), { action: 'history' }).library.items[0].id, id);
});

test('损坏时降级为内存并保留原件，显式清空后恢复持久化', t => {
  const { open, file, read } = fixture(t);
  writeFileSync(file, '{', { mode: 0o600 });
  const a = open();
  a.record(exec, rule);
  a.result(exec, { isError: false });
  assert.ok(a.snapshot().historyWarning);
  assert.equal(a.rows()[0].result, '工具成功');
  assert.equal(read(), '{');
  a.clear();
  assert.equal(a.snapshot().historyWarning, undefined);
  assert.deepEqual(open().rows(), []);
});

test('争锁时不基于旧标注写样本，锁释放后刷新同步其他实例的清空', t => {
  const { open, file } = fixture(t);
  const a = open();
  a.record(exec, rule);
  const { id } = a.rows()[0];
  const lock = file + '.lock';
  writeFileSync(lock, 'fixture', { flag: 'wx' });
  assert.throws(() => a.feedback({ id, version: 0, feedback: 'rule' }, assert.fail), /刷新/);
  assert.match(a.snapshot().historyWarning, /写入锁/);
  assert.throws(() => a.clear(), /无法清空/);
  assert.equal(realpathSync(lock), lock);
  unlinkSync(lock);
  open().clear();
  assert.deepEqual(a.rows(), []);
  assert.equal(a.snapshot().historyWarning, undefined);
  a.record(exec, rule);
  assert.equal(open().rows().length, 1);
});

test('拒绝跟随符号链接', { skip: process.platform === 'win32' }, t => {
  const { open, file } = fixture(t);
  writeFileSync(file + '.other', 'untouched', { mode: 0o600 });
  symlinkSync(file + '.other', file);
  const a = open();
  a.record(exec, rule);
  assert.ok(a.snapshot().historyWarning);
  assert.equal(readFileSync(file + '.other', 'utf8'), 'untouched');
});
