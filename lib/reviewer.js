/** 审核参数独立于路径策略；会话快照不能改变区域或给只读区域开例外。 */
export const defaults = Object.freeze({ provider: '', model: '', effort: '', unattended: false, failure: 'policy', retry: false });
export const unattended = Object.freeze({ ...defaults, unattended: true, retry: true });

function text(value, max = 160) {
  if (typeof value !== 'string' || value.length > max || /[\x00-\x1f]/u.test(value)) throw Error('名称或模型参数不合法');
  return value.trim();
}

export function reviewer(raw = {}) {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) throw Error('审核设置格式错误');
  const v = { ...defaults, ...raw };
  const provider = text(v.provider), model = text(v.model), effort = text(v.effort);
  if (!!provider !== !!model || (!model && effort)) throw Error('请同时选择审核供应商和模型');
  if (typeof v.unattended !== 'boolean' || typeof v.retry !== 'boolean' || !['policy', 'deny'].includes(v.failure)) throw Error('故障策略不合法');
  return { provider, model, effort, unattended: v.unattended, failure: v.failure, retry: v.retry };
}

export function presets(rows = []) {
  if (!Array.isArray(rows) || rows.length > 40) throw Error('最多保存 40 个审核预设');
  const seen = new Set(['无人值守', '跟随全局']);
  return rows.map(row => {
    const name = text(row.name, 32);
    if (!name || seen.has(name) || !row.review) throw Error('预设名称为空、重复或已被保留');
    seen.add(name);
    return { name, review: reviewer(row.review) };
  });
}

export function selection(policy, id) {
  if (!id || !Object.hasOwn(policy.sessions ?? {}, id)) return { name: '', review: reviewer(policy.review) };
  const row = policy.sessions[id];
  if (!row?.review || !text(row.name, 32) || !Object.keys(defaults).every(k => Object.hasOwn(row.review, k))) throw Error('会话审核快照不完整');
  return { name: row.name, review: reviewer(row.review) };
}
