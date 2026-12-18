/** Only explicit feedback crosses this boundary. No review or execution path reads this store. */
import { randomUUID } from 'node:crypto';
import { closeSync, constants, fstatSync, fsyncSync, lstatSync, openSync, readFileSync, renameSync, unlinkSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { categories } from './history.js';

const limit = 1000;
const uuid = value => typeof value === 'string' && /^[a-f0-9]{8}-(?:[a-f0-9]{4}-){3}[a-f0-9]{12}$/u.test(value);
const labels = new Map(categories.map(c => [c.key, c.label]));
const tools = ['命令', '读取', '写入', '其他'];
const outcomes = ['模型放行', '模型拒绝', '模型拒绝 → 人工允许一次', '模型拒绝 → 人工拒绝', '规则放行', '规则拒绝'];
const unavailable = '无法安全读写本地样本库，请检查文件格式、权限或写入锁。原文件未被重置。';
const stale = '样本库已更改，请刷新后再试。';

function sample(row, feedback) {
  const tool = ['bash', 'wsl', 'shell', 'powershell'].includes(row.tool) ? '命令'
    : ['read', 'grep', 'glob', 'read_image'].includes(row.tool) ? '读取'
    : ['write', 'edit', 'apply_patch'].includes(row.tool) ? '写入' : '其他';
  const outcome = row.reviewOutcome === 'allow' ? '模型放行'
    : row.reviewOutcome === 'deny' ? '模型拒绝' + (row.humanOutcome === 'allowed-once' ? ' → 人工允许一次' : row.humanOutcome === 'rejected' ? ' → 人工拒绝' : '')
    : row.decision === '放行' ? '规则放行' : '规则拒绝';
  const date = new Date();
  const day = new Date(date.getTime() - date.getTimezoneOffset() * 60000).toISOString().slice(0, 10);
  return { id: row.id, day, tool, outcome, feedback };
}

function validate(data) {
  if (data?.format !== 1 || !uuid(data.revision) || typeof data.enabled !== 'boolean' ||
      !Array.isArray(data.items) || data.items.length > limit || Object.keys(data).length !== 4) throw Error();
  const seen = new Set();
  for (const x of data.items) {
    if (!uuid(x?.id) || seen.has(x.id) || Object.keys(x).length !== 5 || !labels.has(x.feedback) ||
        !tools.includes(x.tool) || !outcomes.includes(x.outcome) || typeof x.day !== 'string' || !/^\d{4}-\d\d-\d\d$/u.test(x.day)) throw Error();
    seen.add(x.id);
  }
  return data;
}

// Reports use only built-in labels and counts, never locally supplied strings or identifiers.
function view(data) {
  const groups = categories.flatMap(({ key, label, advice }) => {
    const matches = data.items.filter(i => i.feedback === key);
    if (!matches.length) return [];
    const counts = tools.map(tool => [tool, matches.filter(i => i.tool === tool).length]).filter(([, n]) => n);
    const breakdown = counts.map(([tool, n]) => `${tool} ${n} 次`).join('、');
    return [{ label, count: matches.length, advice: `${breakdown}。${advice}` }];
  }).sort((a, b) => b.count - a.count);
  const report = ['# 沙箱门禁 · 用户主动标注汇总', '', `样本总数：${data.items.length}。仅统计主动标注，不代表总体误判率。`, '',
    ...groups.map(g => `- ${g.label}：${g.count} 条`)].join('\n');
  return { enabled: data.enabled, revision: data.revision, groups, report,
    items: data.items.map(({ id, tool, outcome, day, feedback }) => ({ id, tool, outcome, day, label: labels.get(feedback) })) };
}

export class SampleLibrary {
  constructor(home) { this.file = join(home, 'sandbox-gate-feedback.json'); }

  #load() {
    let fd;
    try {
      if (!lstatSync(this.file).isFile()) throw Error();
      fd = openSync(this.file, constants.O_RDONLY | (constants.O_NOFOLLOW ?? 0) | (constants.O_NONBLOCK ?? 0));
      const info = fstatSync(fd);
      if (!info.isFile() || info.size > 512 * 1024 || info.nlink !== 1) throw Error();
      return validate(JSON.parse(readFileSync(fd, 'utf8')));
    } catch (err) {
      if (err.code === 'ENOENT') return { format: 1, enabled: false, revision: 'empty', items: [] };
      throw Error(unavailable);
    } finally { if (fd !== undefined) closeSync(fd); }
  }

  #write(data) {
    const tmp = `${this.file}.${randomUUID()}.tmp`;
    let fd;
    try {
      data.revision = randomUUID();
      const json = JSON.stringify(validate(data));
      fd = openSync(tmp, 'wx', 0o600);
      try { writeFileSync(fd, json); fsyncSync(fd); } finally { closeSync(fd); }
      renameSync(tmp, this.file);
    } catch {
      if (fd !== undefined) { try { unlinkSync(tmp); } catch {} }
      throw Error(unavailable);
    }
  }

  #change(body, mutate) {
    const lock = `${this.file}.lock`;
    let fd;
    try { fd = openSync(lock, 'wx', 0o600); } catch (err) {
      if (err.code === 'EEXIST') throw Error('样本库写入锁被占用，请稍后刷新。若持续出现，请查看排障说明。');
      throw Error(unavailable);
    }
    try {
      const data = this.#load();
      if (body.libraryRevision !== data.revision) throw Error(stale);
      mutate(data);
      this.#write(data);
    } finally {
      // A cleanup error after an atomic rename must not undo the in-memory feedback.
      try { closeSync(fd); } catch { console.warn('[sandbox-gate] 关闭样本库锁失败'); }
      try { unlinkSync(lock); } catch { console.warn('[sandbox-gate] 未能移除样本库写入锁'); }
    }
  }

  #mark(body, row, feedback) {
    const data = this.#load();
    // With no opt-in and no previous sample this stays an entirely in-memory operation.
    if (!data.enabled && !data.items.some(i => i.id === row.id)) {
      if (body.libraryRevision !== undefined && body.libraryRevision !== data.revision) throw Error(stale);
      return;
    }
    this.#change(body, current => {
      current.items = current.items.filter(i => i.id !== row.id);
      if (feedback && current.enabled) current.items.unshift(sample(row, feedback));
      current.items.length = Math.min(current.items.length, limit);
    });
  }

  handle(history, body) {
    if (body.action === 'feedback') history.feedback(body, (row, tag) => this.#mark(body, row, tag));
    else if (body.action === 'clear-history') history.clear();
    else if (body.action === 'samples-toggle') {
      if (typeof body.enabled !== 'boolean') throw Error('请明确选择是否保留样本。');
      this.#change(body, data => { data.enabled = body.enabled; });
    } else if (body.action === 'samples-clear') this.#change(body, data => { data.items = []; });
    else if (body.action === 'samples-remove') this.#change(body, data => {
      if (!data.items.some(i => i.id === body.id)) throw Error(stale);
      data.items = data.items.filter(i => i.id !== body.id);
    });
    else if (body.action !== 'history') throw Error('不支持的样本操作。');

    const snapshot = history.snapshot();
    let library;
    try { library = view(this.#load()); }
    catch { library = { error: unavailable, items: [], groups: [], enabled: false, revision: '', report: '' }; }
    const saved = new Set(library.items.map(i => i.id));
    for (const row of snapshot.rows) row.archived = saved.has(row.id);
    return { ...snapshot, library };
  }
}
