/** Disk boundary for display rows. Never serialize live entries, arguments or free-form explanations. */
import { randomUUID } from 'node:crypto';
import { closeSync, constants, fstatSync, fsyncSync, lstatSync, openSync, readFileSync, renameSync, unlinkSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';

export const historyLimit = 1000;

const reasons = new Set(['标准模式：仅检查已识别路径，未额外审核未知写入', '门禁配置损坏', '命中禁访规则，禁止读写', '写入策略允许', '未触发写入限制',
  '写入命中只读策略', '审核设置无效', '审核期间取消', '模型未提供理由']);
const channels = ['配置检查', '区域规则', '模型审核', '审核故障', '模型审核 → 人工', '审核故障 → 人工'];

// Project in both directions: even a locally edited file cannot supply live callback keys.
function project(row, labels) {
  const { id, at, session, tool, area, model, retries, decision, via, reviewOutcome, humanOutcome,
    result, feedback, feedbackVersion } = row;
  if (typeof id !== 'string' || !/^[a-f0-9]{8}-(?:[a-f0-9]{4}-){3}[a-f0-9]{12}$/u.test(id) ||
      typeof session !== 'string' || !/^[a-f0-9]{10}$/u.test(session) || !Number.isSafeInteger(at) || at > Date.now() ||
      !Number.isSafeInteger(feedbackVersion) || feedbackVersion < 0 || !labels.has(feedback) ||
      !channels.includes(via) || !['放行', '拒绝', '待确认', '已取消', '审批不可用'].includes(decision) ||
      ![undefined, 'allow', 'deny', 'error'].includes(reviewOutcome) || ![undefined, 'allowed-once', 'rejected'].includes(humanOutcome) ||
      !['待回报', '未执行', '工具成功', '调用失败', '未知'].includes(result) ||
      (retries !== undefined && (!Number.isSafeInteger(retries) || retries < 0)) ||
      [tool, area, model].some(x => typeof x !== 'string' || x.length > 121)) throw Error();
  const reason = reasons.has(row.reason) ? row.reason : '（未保存自由文本理由）';
  const note = row.note ? '（未保存批注内容）' : undefined;
  return { id, at, session, tool, area, model, retries, decision, via, reason, note, reviewOutcome, humanOutcome, result, feedback, feedbackVersion,
    ...(row.strictOnly === true ? { strictOnly: true } : {}) };
}

export class HistoryStore {
  constructor(home, categories) {
    this.file = join(home, 'sandbox-gate-history.json');
    this.labels = new Set(['', ...categories.map(c => c.key)]);
  }

  read() {
    let fd;
    try {
      if (!lstatSync(this.file).isFile()) throw Error();
      fd = openSync(this.file, constants.O_RDONLY | (constants.O_NOFOLLOW ?? 0) | (constants.O_NONBLOCK ?? 0));
      const info = fstatSync(fd);
      if (!info.isFile() || info.nlink !== 1 || info.size > historyLimit * 4096 ||
          (process.platform !== 'win32' && (info.mode & 0o077))) throw Error();
      const data = JSON.parse(readFileSync(fd, 'utf8'));
      if (data?.format !== 1 || !Array.isArray(data.rows) || data.rows.length > historyLimit ||
          new Set(data.rows.map(r => r.id)).size !== data.rows.length) throw Error();
      return data.rows.map(row => project(row, this.labels));
    } catch (err) {
      if (err.code === 'ENOENT') return [];
      throw err;
    } finally { if (fd !== undefined) closeSync(fd); }
  }

  lock() {
    const path = `${this.file}.lock`;
    const fd = openSync(path, 'wx', 0o600);
    return () => {
      try { closeSync(fd); } finally { unlinkSync(path); }
    };
  }

  write(entries) {
    const rows = entries.map(({ row }) => project(row, this.labels));
    const tmp = `${this.file}.${randomUUID()}.tmp`;
    const fd = openSync(tmp, 'wx', 0o600);
    try {
      try { writeFileSync(fd, JSON.stringify({ format: 1, rows })); fsyncSync(fd); } finally { closeSync(fd); }
      renameSync(tmp, this.file);
    } catch (err) {
      try { unlinkSync(tmp); } catch {}
      throw err;
    }
  }
}
