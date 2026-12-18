/** Process-local summaries only. Never retain an execution, tool arguments, output or full paths. */
import { createHash, randomUUID } from 'node:crypto';

const lifetime = 24 * 60 * 60 * 1000;
const sessionKey = id => createHash('sha256').update(String(id)).digest('hex');
const ticket = reason => /^Sandbox gate \[([a-f0-9-]{36})\]/u.exec(reason)?.[1];

// Feedback is retrospective. No free text or permission changes flow back into review.
export const categories = [
  ['workspace', '工作区判断错了', '核对会话工作区、命令工作目录和目标路径，尤其是从仓库子目录发起的操作。'],
  ['intent', '没理解我的授权', '对照原指令和实际操作，区分明确授权和临时例外。'],
  ['context', '缺少必要信息', '检查模型是否拿到了作判断所需的信息，例如脚本内容、实际工作目录或先前的用户指令。'],
  ['workflow', '没理解操作流程', '对照脚本的执行步骤和实际写入位置，检查模型是否误解了命令或工具的行为。'],
  ['risk', '风险估计过高', '核对实际影响范围和能否恢复，例如是否把写入临时缓存当成了覆盖原始数据。'],
  ['unsafe', '本应拦截', '优先排查漏掉的写入目标和风险操作，先用无敏感数据的样例验证。'],
  ['rule', '区域规则不合适', '核对命中的区域和重叠规则。禁访优先，跨区写入按最严格的策略处理。'],
  ['exception', '只是这次例外', '保留原有保护，不把临时许可当成误判。'],
  ['correct', '模型判断正确', '可用同类操作检查后续版本是否仍然作出相同判断。'],
  ['rule-correct', '区域规则判断正确', '保留这类操作作为区域规则的验证样例。'],
].map(([key, label, advice]) => ({ key, label, advice }));

function options(row) {
  if (!['放行', '拒绝'].includes(row.decision)) return [];
  const keys = [];
  if (row.reviewOutcome === 'deny') {
    keys.push('workspace', 'intent', 'context', 'workflow', 'risk');
    if (row.humanOutcome === 'allowed-once') keys.push('exception');
  } else if (row.reviewOutcome === 'allow') keys.push('unsafe');
  else if (row.via === '区域规则') {
    keys.push('rule');
    if (row.decision === '放行') keys.push('unsafe');
  } else return [];
  keys.push(row.reviewOutcome ? 'correct' : 'rule-correct');
  return categories.filter(c => keys.includes(c.key)).map(({ key, label }) => ({ key, label }));
}

// Free text is best-effort only: suppress likely credentials wholesale before truncation.
function summary(value, limit = 240) {
  if (typeof value !== 'string') return '';
  if (/[\\/]|password|passwd|secret|token|authorization|bearer|api[-_ ]?key|private key|\bpin\b|密码|密钥|口令|令牌|验证码|(?:sk-|gh[pousr]_|github_pat_|AKIA)|[\w+-]{32,}/iu.test(value)) return '（可能含敏感内容，已隐藏）';
  const clean = value.replace(/\s+/gu, ' ').trim();
  return clean.length > limit ? clean.slice(0, limit) + '…' : clean;
}

export class DecisionHistory {
  #entries = [];
  #timer;

  #prune() {
    const cutoff = Date.now() - lifetime;
    this.#entries = this.#entries.filter(e => e.row.at > cutoff).slice(0, 200);
    clearTimeout(this.#timer);
    if (this.#entries.length) {
      const expiry = Math.min(...this.#entries.map(e => e.row.at)) + lifetime;
      this.#timer = setTimeout(() => this.#prune(), Math.max(1, expiry - Date.now()));
      this.#timer.unref();
    }
  }

  clear() { clearTimeout(this.#timer); this.#entries = []; }

  rows() {
    this.#prune();
    return this.#entries.map(({ row }) => {
      const feedbackOptions = options(row);
      const candidate = row.reviewOutcome === 'deny' && row.humanOutcome === 'allowed-once' && !row.feedback;
      return { ...row, candidate, feedbackOptions: feedbackOptions.length ? feedbackOptions : undefined };
    });
  }

  snapshot() {
    const rows = this.rows();
    const groups = categories.map(c => ({ ...c, count: rows.filter(r => r.feedback === c.key).length }))
      .filter(c => c.count).sort((a, b) => b.count - a.count);
    return { rows, insights: { pending: rows.filter(r => r.candidate).length,
      faults: rows.filter(r => r.reviewOutcome === 'error').length, groups } };
  }

  feedback({ id, feedback, version }, beforeCommit) {
    this.#prune();
    const row = this.#entries.find(e => e.row.id === id)?.row;
    if (!row) throw Error('记录已清空或过期，请刷新。');
    if (version !== row.feedbackVersion) throw Error('反馈已在其他页面更新，请刷新。');
    const allowed = options(row);
    if (!allowed.length || (feedback !== '' && !allowed.some(c => c.key === feedback))) throw Error('这条记录不支持该反馈。');
    // A failed archive write must not leave a different in-memory verdict.
    beforeCommit?.(row, feedback);
    row.feedback = feedback;
    row.feedbackVersion++;
  }

  record(exec, { area, decision, via, reason, model, retries, ask, reviewOutcome }) {
    const session = sessionKey(exec.agent.session.id);
    const row = { id: randomUUID(), at: Date.now(), session: session.slice(0, 10), reviewOutcome, feedback: '', feedbackVersion: 0,
      tool: summary(exec.name, 80), area: summary(area, 120), decision, via, reason: summary(reason),
      model: summary(model, 80), retries, result: decision === '拒绝' || decision === '已取消' ? '未执行' : '待回报' };
    this.#entries.unshift({ row, session, token: exec.token, ticket: ask && ticket(ask.reason), call: ask && sessionKey(exec.callId) });
    this.#prune();
  }

  answer(req, outcome, note) {
    const id = ticket(req.reason);
    if (!id) return;
    const entry = this.#entries.find(e => e.ticket === id && e.session === sessionKey(req.agent.session.id) && e.call === sessionKey(req.callId));
    if (!entry) return;
    entry.ticket = undefined;
    const row = entry.row;
    const explicit = !req.signal?.aborted && ['allowed-once', 'rejected'].includes(outcome);
    if (explicit) row.humanOutcome = outcome;
    row.decision = explicit ? (outcome === 'allowed-once' ? '放行' : '拒绝')
      : req.signal?.aborted || outcome === 'cancelled' ? '已取消' : '审批不可用';
    if (row.decision !== '放行') row.result = '未执行';
    if (explicit && note?.outcome === outcome && note.text) row.note = summary(note.text);
  }

  result(exec, result) {
    if (exec.token == null) return;
    const entry = this.#entries.find(e => e.token === exec.token);
    if (!entry) return;
    entry.token = undefined;
    const code = result?.error?.info?.code;
    if (entry.row.decision === '放行') {
      const blocked = ['APPROVAL_REJECTED', 'APPROVAL_CANCELLED', 'APPROVAL_UNAVAILABLE', 'ABORTED_BEFORE_DISPATCH'].includes(code);
      entry.row.result = result?.isError === false ? '工具成功' : blocked ? '未执行' : result?.isError ? '调用失败' : '未知';
    } else if (entry.row.decision === '待确认') {
      entry.ticket = undefined;
      entry.row.decision = code === 'APPROVAL_REJECTED' ? '拒绝'
        : ['APPROVAL_CANCELLED', 'ABORTED_BEFORE_DISPATCH'].includes(code) ? '已取消' : '审批不可用';
      entry.row.result = result?.isError ? '未执行' : '未知';
    }
  }
}
