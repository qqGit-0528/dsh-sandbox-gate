import assert from 'node:assert/strict';
import test from 'node:test';
import { execFileSync } from 'node:child_process';
import { randomUUID } from 'node:crypto';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { mkdtempSync, readFileSync, realpathSync, readdirSync, rmSync, statSync, symlinkSync, writeFileSync } from 'node:fs';
import { DecisionHistory } from '../lib/history.js';
import { SampleLibrary } from '../lib/samples.js';

function setup(t) {
  const base = realpathSync(dirname(fileURLToPath(import.meta.url)));
  const home = mkdtempSync(join(base, '.sample-test-'));
  const db = new SampleLibrary(home);
  const history = new DecisionHistory();
  t.after(() => {
    history.clear();
    assert.equal(dirname(realpathSync(home)), base);
    assert.equal(realpathSync(home), home);
    rmSync(home, { recursive: true });
  });
  const send = (action = 'history', fields = {}) => db.handle(history, { action, ...fields });
  const change = (action, fields) => send(action, { libraryRevision: send().library.revision, ...fields });
  const add = (name = 'custom-sensitive-name') => {
    history.record({ name, agent: { session: { id: 'private-session' } } }, {
      area: 'private-area', model: 'private-model', decision: '拒绝', via: '模型审核',
      reason: 'private-reason', reviewOutcome: 'deny',
    });
    return history.rows()[0].id;
  };
  const mark = (id, feedback) => change('feedback', { id, feedback, version: history.rows().find(r => r.id === id).feedbackVersion });
  return { db, home, send, change, add, mark };
}

test('默认无文件；主动开启不回填，重启只读到结构化样本，导出只有计数', t => {
  const { db, home, send, change, add, mark } = setup(t);
  mark(add(), 'intent');
  assert.deepEqual(readdirSync(home), []);
  assert.deepEqual(change('samples-toggle', { enabled: true }).library.items, []);
  const id = add();
  const { library } = mark(id, 'workspace');
  assert.equal(library.items[0].tool, '其他');
  assert.equal(library.groups[0].count, 1);
  assert.match(library.groups[0].advice, /其他 1 次/);
  const raw = readFileSync(db.file, 'utf8');
  assert.doesNotMatch(raw, /private|sensitive|session|note|reason|model|path|area|command/);
  if (process.platform !== 'win32') assert.equal(statSync(db.file).mode & 0o777, 0o600);
  assert.equal(library.report, '# 沙箱门禁 · 用户主动标注汇总\n\n样本总数：1。仅统计主动标注，不代表总体误判率。\n\n- 工作区判断错了：1 条');
  const script = `import {SampleLibrary} from '../lib/samples.js';import {DecisionHistory} from '../lib/history.js';
    console.log(JSON.stringify(new SampleLibrary(process.argv[1]).handle(new DecisionHistory(), {action:'history'})))`;
  const after = JSON.parse(execFileSync(process.execPath, ['--input-type=module', '-e', script, home], { cwd: dirname(home), encoding: 'utf8' }));
  assert.deepEqual(after.rows, []);
  assert.deepEqual(after.library, library);
  assert.equal(send('clear-history').library.items.length, 1);
});

test('预审反馈区分信息、流程和风险，旧 context 样本按新名称展示并导出', t => {
  const { db, send, add, mark } = setup(t);
  writeFileSync(db.file, JSON.stringify({ format: 1, enabled: true, revision: randomUUID(), items: [
    { id: randomUUID(), day: '2026-12-01', tool: '命令', outcome: '模型拒绝', feedback: 'context' },
  ] }));
  assert.equal(send().library.items[0].label, '缺少必要信息');
  for (const key of ['workflow', 'risk']) mark(add('bash'), key);
  const { rows, insights, library } = send();
  for (const label of ['缺少必要信息', '没理解操作流程', '风险估计过高']) {
    assert.ok(rows[0].feedbackOptions.some(option => option.label === label));
    assert.ok(library.groups.some(group => group.label === label && group.count === 1));
    assert.ok(library.report.includes(`${label}：1 条`));
  }
  assert.equal(insights.groups.length, 2);
  assert.doesNotMatch(library.report, /缺少上下文/);
});

test('更正、撤回、关闭与独立清空；旧页面不能误写', t => {
  const { change, send, add, mark } = setup(t);
  const id = add('bash');
  change('samples-toggle', { enabled: true });
  assert.throws(() => send('feedback', { id, feedback: 'intent', version: 0, libraryRevision: 'empty' }), /刷新/);
  assert.equal(send().rows[0].feedbackVersion, 0);
  const old = mark(id, 'intent').library.revision;
  assert.equal(mark(id, 'context').library.items.length, 1);
  assert.throws(() => send('samples-clear', { libraryRevision: old }), /刷新/);
  assert.deepEqual(mark(id, '').library.items, []);
  mark(id, 'workspace');
  assert.equal(change('samples-toggle', { enabled: false }).library.items.length, 1);
  assert.deepEqual(mark(id, 'correct').library.items, []);
  assert.deepEqual(mark(add(), 'workspace').library.items, []);
  change('samples-toggle', { enabled: true });
  mark(id, 'context');
  const cleared = change('samples-clear');
  assert.equal(cleared.library.enabled, true);
  assert.equal(cleared.rows.find(x => x.id === id).feedback, 'context');
  assert.equal(cleared.rows.find(x => x.id === id).archived, false);
});

test('锁冲突、坏文件和符号链接不造成静默覆盖或反馈半提交', t => {
  const { db, send, change, add, mark } = setup(t);
  const id = add();
  change('samples-toggle', { enabled: true });
  writeFileSync(db.file + '.lock', 'busy');
  assert.throws(() => mark(id, 'workspace'), /样本库/);
  assert.equal(send().rows[0].feedbackVersion, 0);
  writeFileSync(db.file, 'broken');
  assert.ok(send().library.error);
  assert.throws(() => mark(id, 'correct'), /样本库/);
  assert.equal(readFileSync(db.file, 'utf8'), 'broken');
  if (process.platform !== 'win32') {
    const local = setup(t);
    symlinkSync(db.file, local.db.file);
    assert.ok(local.send().library.error);
    assert.throws(() => local.change('samples-toggle', { enabled: true }), /样本库/);
    assert.equal(readFileSync(db.file, 'utf8'), 'broken');
  }
});

test('容量达到上限淘汰最旧记录，拒绝附带自由文本的本地数据', t => {
  const { db, send, add, mark } = setup(t);
  const items = Array.from({ length: 1000 }, () => ({ id: randomUUID(), day: '2026-12-01', tool: '命令', outcome: '模型拒绝', feedback: 'intent' }));
  const data = { format: 1, enabled: true, revision: randomUUID(), items };
  writeFileSync(db.file, JSON.stringify(data));
  const current = mark(add(), 'context').library;
  assert.equal(current.items.length, 1000);
  assert.equal(current.items.at(-1).id, items[998].id);
  items[0].note = 'private-note';
  writeFileSync(db.file, JSON.stringify(data));
  assert.ok(send().library.error);
  assert.doesNotMatch(JSON.stringify(send()), /private-note/);
});
