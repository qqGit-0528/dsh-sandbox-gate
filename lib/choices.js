// Only host-paired replies, never the rendered tool text or a model's summary.
function project(call, meta) {
  const spec = JSON.parse(call.arguments);
  if (spec.test || meta.score !== undefined || !Array.isArray(spec.questions) ||
      !Array.isArray(meta.answers) || spec.questions.length !== meta.answers.length || spec.questions.length > 8) return;
  const ids = new Set(), items = [];
  for (const [i, q] of spec.questions.entries()) {
    let n = i + 1;
    while (ids.has(`q${n}`)) n++;
    const id = q.id === undefined ? `q${n}` : q.id.trim();
    const a = meta.answers[i];
    if (!id || ids.has(id) || a.id !== id || !Array.isArray(a.selected) || typeof q.question !== 'string') return;
    ids.add(id);
    if (a.skipped === true) continue;
    const options = q.options ?? [];
    const labels = new Map(options.map(o => [o.label.trim(), o.description]));
    const notes = a.notes ?? [];
    if (labels.size !== options.length || a.selected.some(s => !labels.has(s)) ||
        (a.custom !== undefined && typeof a.custom !== 'string') || !Array.isArray(notes) ||
        notes.some(x => !labels.has(x.label) || typeof x.note !== 'string')) return;
    if (!a.selected.length && !a.custom?.trim()) continue;
    items.push({
      assistantQuestion: { question: q.question, detail: q.detail, header: q.header,
        selectedOptions: a.selected.map(label => ({ label, description: labels.get(label) })) },
      userAnswer: { selected: a.selected, custom: a.custom, notes: notes.map(({ label, note }) => ({ label, note })) },
    });
  }
  if (items.length) return { assistantTitle: spec.title, assistantDetail: spec.detail, items };
}

export function choiceContext(events) {
  const calls = new Map(), replies = [];
  let size = 0;
  const start = events.findLastIndex(e => e.type === 'user/message' && e.data?.source?.kind === 'user');
  if (start < 0) return [];
  for (const { type, data } of events.slice(start + 1)) {
    if (type === 'tool/call' && data?.callId) {
      calls.set(data.callId, calls.has(data.callId) ? null : data);
    } else if (type === 'tool/result') {
      const msg = data?.message, id = msg?.toolCallId, call = calls.get(id);
      if (!call) continue;
      calls.set(id, null);
      if (call.name !== 'let_user_choose' || msg.role !== 'tool' || msg.source?.kind !== 'tool' ||
          msg.source.callId !== id || msg.isError !== false || data.meta?.status !== 'answered' ||
          !Number.isInteger(call.turn) || !Number.isInteger(call.step) || call.turn !== data.turn || call.step !== data.step) continue;
      // Never drop the end of an answer: it may qualify or revoke permission.
      try {
        const reply = project(call, data.meta);
        if (!reply) continue;
        size += JSON.stringify(reply).length;
        if (size > 6000) return [];
        replies.push(reply);
      } catch { return []; }
    }
  }
  return replies;
}
