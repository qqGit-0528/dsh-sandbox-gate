/**
 * dsh-sandbox-gate 的 Web 客户端：在 Settings 里注册“沙箱门禁”页。
 *
 * 区域规则全局共享，输入栏只切换当前会话的审核预设：
 *   - 禁访区域（禁读写）；
 *   - 限制区域（读放行，写按各组策略）；
 *   - 其余区域（读放行，写按「其余区域」策略）。
 *
 * 未命中规则的工作区路径交给官方 permission 档位，本页不再配置。
 * 宿主侧是 link 安装，不能依赖 `@deepseek-ai/*`；设置页走插件自带的同源路由。
 *
 * @module dsh-sandbox-gate/client
 */
window.__ModuleLoader__.load({
  id: "dsh-sandbox-gate",
  factory(require) {
    const React = require("react");
    const h = React.createElement;
    const API = "/api/dsh-sandbox-gate/settings";
    const HEADERS = { "x-sandbox-gate": "1" };
    const POLICY_OPTIONS = [
      { value: "read-only", label: "只读" },
      { value: "review-deny", label: "审核后拒绝" },
      { value: "review", label: "审核后人工" },
      { value: "allow", label: "放行" },
    ];

    /** 文本域 → 路径数组；忽略空行与 # 注释。 */
    function splitLines(text) {
      return String(text ?? "")
        .split(/\r?\n/u)
        .map((line) => line.trim())
        .filter((line) => line !== "" && !line.startsWith("#"));
    }

    /** 路径数组 → 文本域。 */
    function joinLines(value) {
      return Array.isArray(value) ? value.join("\n") : "";
    }

    function normalizePolicy(value, fallback = "review") {
      return POLICY_OPTIONS.some((option) => option.value === value) ? value : fallback;
    }

    async function loadSettings() {
      const response = await fetch(API, { method: "GET", headers: HEADERS, credentials: "same-origin" });
      let body;
      try {
        body = await response.json();
      } catch {
        throw new Error(`HTTP ${response.status}`);
      }
      if (!response.ok || body?.ok !== true) throw new Error(body?.error ?? `HTTP ${response.status}`);
      return body;
    }

    async function post(payload) {
      const response = await fetch(API, {
        method: "POST",
        headers: { ...HEADERS, "content-type": "application/json" },
        credentials: "same-origin",
        body: JSON.stringify(payload),
      });
      let body;
      try {
        body = await response.json();
      } catch {
        throw new Error(`HTTP ${response.status}`);
      }
      if (!response.ok || body?.ok !== true) throw new Error(body?.error ?? `HTTP ${response.status}`);
      return body;
    }

    const border = '1px solid color-mix(in srgb, currentColor 24%, transparent)';

    function textareaStyle() {
      return {
        fontFamily: "ui-monospace, SFMono-Regular, Menlo, Consolas, monospace",
        fontSize: 13,
        lineHeight: 1.55,
        padding: 10,
        borderRadius: 8,
        border,
        background: "transparent",
        color: "inherit",
        resize: "vertical",
        width: "100%",
        boxSizing: "border-box",
      };
    }

    function buttonStyle(enabled, primary = true) {
      return {
        padding: "7px 16px",
        borderRadius: 8,
        border,
        background: enabled && primary ? 'color-mix(in srgb, var(--dsw-alias-button-info-fill, currentColor) 16%, transparent)' : 'transparent',
        color: "inherit",
        cursor: enabled ? "pointer" : "default",
        opacity: enabled ? 1 : 0.5,
        fontSize: 13,
      };
    }

    function policyRadio(name, optionValue, optionLabel, checked, disabled, onChange) {
      return h(
        "label",
        {
          style: {
            display: "flex",
            alignItems: "center",
            gap: 6,
            fontSize: 13,
            cursor: disabled ? "default" : "pointer",
            opacity: disabled ? 0.6 : 1,
          },
        },
        h("input", {
          type: "radio",
          name,
          value: optionValue,
          checked,
          disabled,
          onChange: () => onChange(optionValue),
          style: { accentColor: "var(--dsw-alias-button-info-fill, currentColor)" },
        }),
        optionLabel,
      );
    }

    const initial = { provider: '', model: '', effort: '', retry: false, unattended: false, failure: 'policy' };
    const row = { display: 'flex', gap: 10, flexWrap: 'wrap', alignItems: 'center' };
    const field = { ...textareaStyle(), width: 'auto', maxWidth: '100%', padding: 6, fontFamily: 'inherit' };

    const reviewSection = { display: 'grid', gridTemplateColumns: 'minmax(0, 1fr)', gap: 10,
      borderTop: border, paddingTop: 18, marginTop: 8, fontSize: 13, lineHeight: 1.55 };
    const reviewHelp = { fontSize: 12, opacity: 0.82, lineHeight: 1.6 };

    function ReviewEditor({ ctx, value, change, disabled }) {
      const [groups, catalog] = React.useState([]);
      const [error, warn] = React.useState('');
      React.useEffect(() => {
        let active = true;
        (async () => {
          const result = await ctx.remote.models.catalog();
          if (!result.ok) throw Error(result.error.message);
          if (!active) return;
          catalog(result.value.groups);
          if (result.value.failures?.length) warn('部分供应商不可用，已保留原选择。');
        })().catch(() => { if (active) warn('模型目录加载失败，已保留原选择。'); });
        return () => { active = false; };
      }, [ctx]);
      const models = groups.find(g => g.id === value.provider)?.models ?? [];
      const efforts = models.find(m => m.id === value.model)?.reasoning?.efforts ?? [];
      const select = (key, label, empty, options, reset = {}) => h('label', { style: { display: 'grid', gridTemplateColumns: 'minmax(0, 1fr)', gap: 5, minWidth: 0 } }, label,
        h('select', { style: { ...field, width: '100%', minWidth: 0, minHeight: 34, textOverflow: 'ellipsis' }, disabled, value: value[key], onChange: e => change({ ...value, ...reset, [key]: e.target.value }) },
          h('option', { value: '' }, empty),
          value[key] && !options.some(o => o.id === value[key]) ? h('option', { value: value[key] }, value[key]) : null,
          options.map(o => h('option', { key: o.id, value: o.id }, o.name || o.id))));
      const check = (key, label, help) => h('label', { style: { display: 'grid', gridTemplateColumns: '16px minmax(0, 1fr)',
        gap: 9, cursor: disabled ? 'default' : 'pointer' } },
        h('input', { type: 'checkbox', style: { margin: '3px 0 0', width: 15, height: 15 }, disabled,
          checked: key === 'failure' ? value.failure === 'deny' : value[key],
          onChange: e => change({ ...value, [key]: key === 'failure' ? (e.target.checked ? 'deny' : 'policy') : e.target.checked }) }),
        h('span', null, label, h('small', { style: { ...reviewHelp, display: 'block', marginTop: 2 } }, help)));
      return h(React.Fragment, null,
        h('section', { style: { ...reviewSection, borderTop: 0, paddingTop: 0 } },
          h('h4', { style: { margin: 0, fontSize: 13 } }, '模型选择'),
          h('div', { style: { display: 'grid', gap: '12px 16px', gridTemplateColumns: 'repeat(auto-fit, minmax(min(100%, 250px), 1fr))' } },
            select('provider', '供应商', '跟随会话', groups, { model: '', effort: '' }),
            value.provider && select('model', '审核模型', '请选择', models, { effort: '' }),
            value.model && h('div', { style: { gridColumnStart: 1, minWidth: 0 } }, select('effort', '推理深度', '模型默认', efforts))),
          error && h('span', { role: 'status' }, error),
          h('small', { style: reviewHelp }, '请选择可信供应商。预审会发送最近最多 6 条用户指令、相关问答、工具参数、工作目录和涉及的路径。')),
        h('section', { style: reviewSection },
          h('h4', { style: { margin: 0, fontSize: 13 } }, '人工确认'),
          check('unattended', '无人值守', '开启后，预审未通过时直接拒绝，不转人工。关闭时按区域策略处理。')),
        h('section', { style: reviewSection },
          h('h4', { style: { margin: 0, fontSize: 13 } }, '故障处理'),
          h('small', { style: reviewHelp }, '每次预审限时 20 秒。超时、接口异常或返回格式错误都算故障。'),
          check('retry', '故障时重试一次', '模型明确拒绝时不会重试。'),
          value.unattended ? h('small', { style: reviewHelp }, '无人值守已开启：审核最终失败时直接拒绝。')
            : check('failure', '故障时一律拒绝', '未勾选时按区域策略处理，可能需要你确认。')));
    }

    function summary(r) {
      return [r.provider, r.model || '会话模型', r.effort, r.unattended && '无人值守', r.retry && '重试一次',
        !r.unattended && r.failure === 'deny' && '故障拒绝'].filter(Boolean).join(' · ');
    }

    // The suggestion never becomes a dirty draft until the user chooses Save As.
    function defaultPresetName(presets) {
      const taken = new Set(presets.map(p => p.name));
      let i = 1;
      while (taken.has(`预设${i}`)) i++;
      return `预设${i}`;
    }

    function SessionPreset({ sessionId }) {
      const [data, update] = React.useState(null);
      const [busy, lock] = React.useState(false);
      const [error, warn] = React.useState('');
      const sequence = React.useRef(0);
      const fetchOptions = async (choice = {}) => {
        const id = ++sequence.current;
        lock(true); warn('');
        try {
          const result = await post({ action: 'session', sessionId, ...choice });
          if (id === sequence.current) update(result);
        } catch (err) { if (id === sequence.current) { update(null); warn(err.message); } }
        finally { if (id === sequence.current) lock(false); }
      };
      React.useEffect(() => {
        const reload = () => { void fetchOptions(); };
        reload(); window.addEventListener('sandbox-gate-saved', reload);
        return () => window.removeEventListener('sandbox-gate-saved', reload);
      }, [sessionId]);
      const current = data?.selected;
      if (!data) return error ? h('button', { type: 'button', title: error, onClick: () => fetchOptions() }, '门禁状态未知 · 重载') : h('small', null, '读取门禁…');
      const options = data?.options ?? [];
      const index = current?.name ? options.findIndex(o => o.name === current.name && JSON.stringify(o.review) === JSON.stringify(current.review)) : -1;
      const snapshot = current?.name && index < 0;
      return h(React.Fragment, null, h('select', { 'aria-label': '本会话门禁审核预设', title: current ? summary(current.review) : '门禁审核',
        style: { ...field, maxWidth: 142, fontSize: 12 }, disabled: busy || !data, value: snapshot ? 'saved' : String(index),
        onChange: e => fetchOptions(options[Number(e.target.value)] ?? { name: '' }) },
        h('option', { value: '-1' }, '门禁 · 跟随全局'), snapshot && h('option', { value: 'saved', disabled: true }, current.name + '（快照）'),
        options.map((o, i) => h('option', { key: o.name, value: String(i) }, `${o.name} · ${summary(o.review)}`))),
        error && h('button', { type: 'button', title: error, onClick: () => fetchOptions() }, '切换失败 · 重载'));
    }

    function Approval(props) {
      const p = props.matched;
      const [text, setText] = React.useState('');
      const [error, warn] = React.useState('');
      const send = async outcome => {
        try {
          if (text.trim() || error) await post({ action: 'annotation', sessionId: p.sessionId, callId: p.callId,
            toolName: p.toolName, reason: p.reason, text, outcome });
          await p.answer(outcome);
        } catch (err) { warn('提交失败：' + err.message); throw err; }
      };
      return h('div', null, h('textarea', { value: text, rows: 2, maxLength: 2000, style: textareaStyle(),
        'aria-label': '审批批注', placeholder: '可选批注 · 例如：拒绝修改原件，请改用工作区副本', onChange: e => setText(e.target.value) }),
        h('small', null, '批注摘要可在全局决策历史中查看，请勿填写敏感信息。'),
        error && h('div', { role: 'alert' }, error),
        props.renderFactorySlot('conversation.approval.card', { requestKey: p.key, title: p.displayReason?.zh ?? p.reason,
          callId: p.callId, canAnswer: () => p.answerable, onAllow: () => send('allowed-once'), onReject: () => send('rejected') }));
    }

    function HistoryEntry({ entry, disabled, onFeedback, collecting }) {
      const { at, decision, tool, area, via, result, session, reason, model, retries, note } = entry;
      const review = { allow: '模型放行', deny: '模型拒绝', error: '审核故障' }[entry.reviewOutcome];
      const human = { 'allowed-once': '人工允许一次', rejected: '人工拒绝' }[entry.humanOutcome];
      const options = Array.isArray(entry.feedbackOptions) ? entry.feedbackOptions : [];
      const label = options.find(o => o.key === entry.feedback)?.label;
      return h('details', { style: { borderTop: border, paddingBlock: 8 } },
        h('summary', { style: { cursor: 'pointer' } },
          new Date(at).toLocaleString('zh-CN', { hour12: false }), ' · ',
          h('b', null, decision), entry.strictOnly && h('strong', { style: { marginInlineStart: 6, border, borderRadius: 5, padding: '1px 5px', fontSize: 12 } }, '严格模式额外预审'),
          ` · ${tool} · ${area} · ${via} · ${result}`, note && ' · 有批注',
          entry.candidate ? ' · 待复核' : label && ` · 反馈：${label}`, entry.archived && ' · 已存入样本库'),
        h('div', { style: { padding: '6px 12px 0', whiteSpace: 'pre-wrap' } },
          h('div', null, `会话代号：${session}`),
          entry.strictOnly && h('div', null, '当时无法确定写入范围。按当时的路径规则，标准模式下门禁会直接放行。'),
          (review || human) && h('div', null, [review, human].filter(Boolean).join(' → ')),
          h('div', null, `${via.includes('人工') ? '预审理由' : '原因'}：${reason}`),
          model && h('div', null, `审核模型：${model}`),
          retries != null && h('div', null, `重试：${retries} 次`),
          note && h('div', null, `批注摘要：${note}`),
          options.length > 0 && Number.isInteger(entry.feedbackVersion) && h('label', { style: row }, '审核反馈',
            h('select', { style: field, disabled, value: entry.feedback, onChange: e => {
              const feedback = e.target.value;
              if (!disabled && feedback !== entry.feedback) onFeedback(entry, feedback);
            } }, h('option', { value: '' }, entry.feedback ? '撤回标注' : '未标注'),
            options.map(o => h('option', { key: o.key, value: o.key }, o.label))),
            h('small', null, collecting ? '选择即存入本地样本库，撤回会删除样本。'
              : entry.archived ? '已关闭收集，改选或撤回会删除原样本。' : '仅保留在短期历史中，可改或撤回。'))));
    }

    function SampleLibrary({ library, busy, confirming, confirm, load }) {
      const { enabled, items, groups, report, revision } = library;
      const [index, setIndex] = React.useState(0);
      const pages = Math.max(1, Math.ceil(items.length / 10));
      const page = Math.min(index, pages - 1);
      const summary = { cursor: 'pointer' };
      const button = (label, onClick, disabled = false) => h('button', { type: 'button',
        style: buttonStyle(!disabled, false), disabled, onClick }, label);
      const submit = (action, data) => load(action, { ...data, libraryRevision: revision });
      const ask = (key, label, question, run) => confirming === key
        ? h('div', { role: 'alert', style: row }, question, button('取消', () => confirm('')), button(`确认${label}`, run, busy))
        : button(label, () => confirm(key), busy || !!confirming);
      const locked = busy || !!confirming;
      return h('details', { style: { border, borderRadius: 8, padding: 10, overflowWrap: 'anywhere' },
        onToggle: e => { if (e.target === e.currentTarget && !e.currentTarget.open && confirming.startsWith('samples-')) confirm(''); } },
        h('summary', { style: summary }, h('b', null, '本地纠错样本库'), ` · ${enabled ? '已开启' : '已关闭'} · ${items.length} / 1000 条`),
        h('div', { style: { display: 'grid', gridTemplateColumns: 'minmax(0, 1fr)', gap: 8, marginTop: 8 } },
          h('div', null, '默认关闭。仅保存开启后主动标注的样本，不追溯、不上传、不改变权限。最多 1000 条，满时替换最旧的样本。'),
          h('div', null, '关闭后保留已有样本；关闭期间改选或撤回标注，会移除对应的旧样本。'),
          h('div', { style: row }, enabled
            ? button('关闭收集', () => submit('samples-toggle', { enabled: false }), locked)
            : ask('samples-toggle', '开启收集', '确认开启？随机编号、标注日期、操作大类、判断结果和反馈类别将以明文保存在本机，重启后保留。不存路径、命令或批注。共用同一 DSH 数据目录的用户可在设置页查看。', () => submit('samples-toggle', { enabled: true })),
            items.length > 0 && ask('samples-clear', '清空样本', `永久删除全部 ${items.length} 条样本？短期历史和标注会保留，收集开关不变。`, () => submit('samples-clear'))),
          groups.length > 0 && h('details', null, h('summary', { style: summary }, '样本分析与建议'),
            groups.map(g => h('div', { key: g.label }, h('b', null, `${g.label}（${g.count} 条）：`), g.advice))),
          items.length > 0 && report && h('details', { key: revision }, h('summary', { style: summary }, '预览脱敏汇总报告（Markdown）'),
            h('pre', { style: { maxHeight: '28vh', overflowY: 'auto', whiteSpace: 'pre-wrap', fontSize: 12 } }, report),
            h('div', null, '下载内容与当前预览一致。若其他页面改过样本，请先刷新并核对。下载仅保存到本机，打开 GitHub 不会附带报告。'),
            h('div', { style: row }, !busy && h('a', { style: { color: 'inherit', textDecoration: 'underline' },
              download: 'sandbox-gate-summary.md', href: `data:text/markdown;charset=utf-8,${encodeURIComponent(report)}` }, '下载 Markdown'),
              h('a', { style: { color: 'inherit', textDecoration: 'underline' }, target: '_blank', rel: 'noopener noreferrer',
                href: 'https://github.com/qqGit-0528/dsh-sandbox-gate/issues/new' }, '去 GitHub 手动反馈（仓库公开后可用）'))),
          !items.length && h('div', null, '暂无样本。'),
          items.slice(page * 10, page * 10 + 10).map(item => h('div', { key: item.id, style: { ...row, borderTop: border, paddingTop: 6 } },
            h('div', { style: { flex: '1 1 16em', minWidth: 0 } }, `${item.day} · ${item.tool} · ${item.label}`, h('div', null, item.outcome)),
            ask(`samples-remove:${item.id}`, '删除', '永久删除这条样本？短期历史和标注会保留。', () => submit('samples-remove', { id: item.id })))),
          pages > 1 && h('div', { style: row }, button('上一页', () => setIndex(page - 1), locked || !page),
            `${page + 1} / ${pages} 页`, button('下一页', () => setIndex(page + 1), locked || page + 1 >= pages))));
    }

    // 历史、样本和反馈共用请求锁，不触发设置重载，也不参与草稿保存。
    function DecisionHistory() {
      const [open, setOpen] = React.useState(false);
      const [entries, setEntries] = React.useState([]);
      const [historyWarning, setHistoryWarning] = React.useState('');
      const [insights, setInsights] = React.useState(null);
      const [library, setLibrary] = React.useState(null);
      const [onlyPending, setOnlyPending] = React.useState(false);
      const [onlyStrict, setOnlyStrict] = React.useState(false);
      const [notice, setNotice] = React.useState('');
      const inFlight = React.useRef(null);
      const [decision, setDecision] = React.useState('');
      const [query, setQuery] = React.useState('');
      const [pending, setPending] = React.useState('');
      const [error, setError] = React.useState('');
      const [confirming, setConfirming] = React.useState('');
      const busy = !!pending;
      const load = async (action, data = {}) => {
        if (inFlight.current) return;
        const request = Symbol();
        inFlight.current = request;
        setConfirming('');
        setPending(action);
        setError('');
        setNotice('');
        try {
          const { rows, insights, library: next, historyWarning } = await post({ action, ...data });
          if (inFlight.current !== request) return;
          if (!Array.isArray(rows)) throw Error('请检查门禁后端版本。');
          setEntries(rows);
          setHistoryWarning(historyWarning || '');
          setLibrary(next ?? null);
          setInsights(insights ?? null);
          if (!insights) setOnlyPending(false);
          if (next?.error) return;
          if (action === 'samples-toggle') setNotice(next.enabled ? '已开启本地收集。' : '已关闭收集，保留已有样本。');
          if (action === 'samples-remove') setNotice('样本已删除。');
          if (action === 'samples-clear') setNotice('样本已清空。');
          if (action === 'feedback') setNotice(!data.feedback ? '标注已撤回。' : onlyPending
            ? '已标注，取消“只看待复核”可查看或修改。' : '反馈已保存。');
        } catch (err) {
          if (inFlight.current !== request) return;
          setEntries([]); setInsights(null); setLibrary(null); setOnlyPending(false);
          const conflict = ['历史暂不可用，请刷新后再标注。', '反馈已在其他页面更新，请刷新。', '记录已清空或过期，请刷新。', '样本库已更改，请刷新后再试。',
            '样本库写入锁被占用，请稍后刷新。若持续出现，请查看排障说明。', '无法安全读写本地样本库，请检查文件格式、权限或写入锁。原文件未被重置。'].includes(err.message);
          setError(conflict ? err.message : (action.startsWith('samples-') ? '样本库更改未确认' : action === 'feedback' ? '反馈保存未确认' : action === 'clear-history' ? '清空未确认' : '读取失败') + '，请刷新后重试。');
        } finally {
          if (inFlight.current === request) {
            inFlight.current = null;
            setPending('');
          }
        }
      };
      const keyword = query.trim().toLowerCase();
      const visible = entries.filter(e => (!onlyStrict || e.strictOnly) && (!onlyPending || e.candidate) && (!decision || e.decision === decision) && (!keyword ||
        [e.session, e.tool, e.area, e.via, e.result, e.reason, e.model, e.note].join(' ').toLowerCase().includes(keyword)));
      return h('section', { style: { flexShrink: 0, fontSize: 13, lineHeight: 1.6, minWidth: 0 } },
        h('button', { type: 'button', disabled: busy && pending !== 'history', style: buttonStyle(!busy || pending === 'history'), 'aria-expanded': open, onClick: () => {
          setOpen(!open);
          if (!open) void load('history');
          else {
            inFlight.current = null;
            setEntries([]); setInsights(null); setPending(''); setOnlyPending(false);
            setLibrary(null); setConfirming(''); setQuery(''); setDecision(''); setOnlyStrict(false);
          }
        } }, open ? '▾ 决策历史' : '▸ 决策历史'),
        open && h('div', { style: { display: 'grid', gridTemplateColumns: 'minmax(0, 1fr)', gap: 8, marginTop: 8, border, borderRadius: 10, padding: 12 } },
          h('div', null, '本机保留最近 7 天内最多 1000 条顶层门禁记录。重启后记录还在，批注和模型原话不保留。'),
          historyWarning && h('div', { role: 'alert' }, historyWarning),
          insights && h('div', null,
            h('b', null, `全部记录：待复核 ${insights.pending} 条 · 审核故障 ${insights.faults} 条`),
            h('div', null, '模型拒绝后人工允许一次，不代表模型误判。展开记录可标注，反馈不改变权限。短期标注随历史清空。'),
            insights.groups?.length > 0 && h('details', null,
              h('summary', { style: { cursor: 'pointer' } }, '已标注反馈与建议'),
              insights.groups.map(g => h('div', { key: g.key }, h('b', null, `${g.label}（${g.count} 条）：`), g.advice)))),
          library?.error ? h('div', { role: 'alert', style: { overflowWrap: 'anywhere' } }, `本地纠错样本库不可用：${library.error} 已暂停样本操作和标注，请修复后刷新。`)
            : library && h(SampleLibrary, { library, busy, confirming, confirm: setConfirming, load }),
          h('div', { style: row },
            insights && h('label', null, h('input', { type: 'checkbox', checked: onlyPending, disabled: busy,
              onChange: e => { setOnlyPending(e.target.checked); setDecision(''); setNotice(''); } }), ' 只看待复核'),
            h('label', null, h('input', { type: 'checkbox', checked: onlyStrict, disabled: busy,
              onChange: e => setOnlyStrict(e.target.checked) }), ' 只看严格模式额外预审'),
            h('select', { style: field, 'aria-label': '按决策筛选', disabled: onlyPending, value: decision, onChange: e => setDecision(e.target.value) },
              h('option', { value: '' }, '全部决策'),
              ['放行', '拒绝', '待确认', '状态未知', '已取消', '审批不可用'].map(d => h('option', { key: d, value: d }, d))),
            h('input', { type: 'search', style: { ...field, flex: '1 1 14em', minWidth: 0 }, value: query,
              'aria-label': '搜索决策历史', placeholder: '搜索会话代号、工具、区域或批注', onChange: e => setQuery(e.target.value) }),
            h('button', { type: 'button', style: buttonStyle(!busy), disabled: busy, onClick: () => load('history') }, '刷新'),
            h('button', { type: 'button', style: buttonStyle(!busy && !confirming && !!(entries.length || historyWarning), false), disabled: busy || !!confirming || !(entries.length || historyWarning),
              onClick: () => setConfirming('clear-history') }, '清空短期历史')),
          confirming === 'clear-history' && h('div', { role: 'alert', style: row },
            '清空所有会话的短期历史和标注？包括筛选外的记录，无法恢复。', library && '不会删除样本库中的样本。',
            h('button', { type: 'button', style: buttonStyle(true, false), onClick: () => setConfirming('') }, '取消'),
            h('button', { type: 'button', style: buttonStyle(true), onClick: () => load('clear-history') }, '确认清空')),
          error ? h('div', { role: 'alert' }, error) : h('div', { role: 'status' },
            busy ? (pending.startsWith('samples-') ? '正在更新样本库…' : pending === 'feedback' ? '正在保存反馈…' : pending === 'clear-history' ? '正在清空…' : '正在读取…') :
              notice + (!entries.length ? '暂无决策记录。' : !visible.length ? '没有符合条件的记录。' :
                `显示 ${visible.length} / ${entries.length} 条 · 最新在前，点击记录查看详情`)),
          visible.length > 0 && h('div', { style: { maxHeight: '42vh', overflowY: 'auto' } },
            visible.map(entry => h(HistoryEntry, { key: entry.id, entry, collecting: library?.enabled, disabled: busy || !!confirming || !!error || !!library?.error || !!historyWarning,
              onFeedback: (item, feedback) => load('feedback', { id: item.id, feedback, version: item.feedbackVersion, libraryRevision: library?.revision }) })))));
    }

    function RuleGuide({ guide, mode }) {
      const [index, pick] = React.useState(1);
      const cases = ['普通文件', '信任项目', '项目里的禁访目录', '项目里的脚本'];
      const reasons = ['文件在只读盘上，没有额外放行。', '信任项目可以写入，即便整盘只读。', '禁访优先，即使在信任项目里也不能读写。',
        mode === 'strict' ? '脚本在信任项目里，但它可能写到别处。' : '只检查识别出的路径，不额外审核脚本内部的未知写入。'];
      const example = guide.examples[index];
      const verdict = { 'read-only': '只读，不能写', deny: '禁止读写', allow: '门禁放行', review: '需要预审', 'review-deny': '需要预审' };
      return h('div', { style: { fontSize: 13, lineHeight: 1.65, overflowWrap: 'anywhere' } },
        h('div', null, h('b', null, '优先级：'), '禁访区域 > 信任区域（白名单） > 限制区域 > 工作区 > 其余区域'),
        h('details', { style: { marginTop: 6 } },
          h('summary', { style: { cursor: 'pointer', fontWeight: 600 } }, '示例：在只读区域下设置可写的局部工作区'),
          h('div', { style: { display: 'grid', gap: 8, padding: 12, border, borderRadius: 8, marginTop: 6 } },
            h('div', null, '假设整盘只读，信任 project，禁访 project/private。点选下方示例，不会实际执行或修改配置。'),
            h('div', { style: row, role: 'group', 'aria-label': '选择示例' }, cases.map((name, i) => h('button', {
              key: name, type: 'button', 'aria-pressed': index === i, onClick: () => pick(i),
              style: { ...buttonStyle(true, index === i), padding: '4px 9px' } }, name))),
            h('div', { 'aria-live': 'polite' }, h('code', null, `${index === 3 ? '运行' : '写入'} ${example.path}`),
              h('div', null, h('b', null, `${mode === 'strict' ? '严格' : '标准'} · ${verdict[example[mode]]}。`), reasons[index])),
            example.strict !== example.standard && h('div', null, `严格：${verdict[example.strict]}　｜　标准：${verdict[example.standard]}`),
            h('small', null, '示例只跟随下方检查模式，不使用你的路径。一次操作涉及多个目标时，逐个判断，按最严格的结果处理。'))));
    }

    function StrictGuide({ guide, update, mode }) {
      const [note, setNote] = React.useState('');
      const generation = React.useRef(0);
      async function refresh(event) {
        const current = ++generation.current;
        if (!event.currentTarget.open) return;
        setNote('正在核对当前门禁的检查项…');
        try {
          const { guide: next } = await loadSettings();
          if (current !== generation.current) return;
          if (!Array.isArray(next?.checks) || next.examples?.length !== 4) throw Error();
          update(next); setNote('');
        } catch { if (current === generation.current) setNote('更新失败，以下为上次读取的内容。收起再展开可重试。'); }
      }
      return h('details', { style: { flexBasis: '100%', minWidth: 0, fontSize: 13, lineHeight: 1.6 }, onToggle: refresh },
        h('summary', { style: { cursor: 'pointer', fontWeight: 600 } }, '严格模式还会检查什么？'),
        mode === 'standard' && h('b', null, '当前选择「标准」，以下额外检查未启用。'),
        h('div', null, '严格模式下，如果门禁看不出会写到哪里，即使脚本在白名单里，也至少要预审。其余区域设为只读时直接拒绝。'),
        note && h('div', { role: 'status' }, note),
        guide.checks.map(({ title, detail, example }) => h('div', { key: title, style: { marginTop: 8, overflowWrap: 'anywhere' } },
          h('b', null, title), ' · ', detail, example && h('code', { style: { display: 'block', whiteSpace: 'pre-wrap' } }, example))),
        h('small', null, '以上是当前门禁能识别的情况，不会运行这些例子。每次展开都会重新读取。'));
    }

    const zoneKinds = {
      deny: ['禁访区域', '（黑名单）', '禁止读取和写入。移除路径后，原来的文件可能恢复读写。', '~/private'],
      trust: ['信任区域', '（白名单）', '仅主会话可用。信任路径优先于只读限制，但不能越过禁访。建议只填需要的项目目录。', '/mnt/d/projects/demo'],
      limit: ['限制区域', '管理', '可读取。命中多个限制组时，按最严格的写入策略处理。', '每行一条路径或 re: 正则'],
    };
    const encodeGroup = z => ({ name: z.name.trim(), paths: splitLines(z.text), enabled: z.enabled });

    function ZoneList({ kind, groups, update, add, busy, pending, ask }) {
      const [title, suffix, hint, placeholder] = zoneKinds[kind];
      const locked = busy || !!pending;
      const canAdd = !locked && groups.length < 32;
      return h(React.Fragment, null,
        h('b', { style: { fontSize: 14 } }, `${title}${suffix} · ${groups.filter(g => g.enabled).length}/${groups.length} 组已启用`),
        h('small', null, hint),
        groups.map((z, i) => {
          const fixed = kind === 'deny' && i === 0;
          const label = z.name.trim() || `${title} ${i+1}`;
          const paths = splitLines(z.text);
          const patch = change => update(groups.map(g => g === z ? { ...g, ...change } : g));
          const toggle = () => patch({ enabled: !z.enabled, open: !z.enabled });
          const action = pending?.id === z.id && pending.action;
          const risk = kind === 'deny' ? '原本禁访的文件可能被读取或修改。' : kind === 'limit'
            ? '部分路径可能恢复写入权限。' : '这些路径将按剩余规则判断。';
          const button = (name, click, disabled = busy) => h('button', { type: 'button', disabled, style: buttonStyle(!disabled, false), onClick: click }, name);
          return h('section', { key: z.id, style: { display: 'grid', gridTemplateColumns: 'minmax(0, 1fr)', gap: 8, borderRadius: 10, padding: 12, border } },
            h('div', { style: row },
              h('button', { type: 'button', 'aria-expanded': z.open, style: { ...buttonStyle(true, false), padding: '5px 0', border: 0,
                flex: '1 1 9em', minWidth: 0, overflowWrap: 'anywhere', textAlign: 'left', fontWeight: 600, opacity: z.enabled ? 1 : 0.7 },
                onClick: () => update(groups.map(g => g === z ? { ...g, open: !z.open } : g), false) },
                h('span', { 'aria-hidden': true }, z.open ? '▾ ' : '▸ '), label, ` · ${paths.length} 条`,
                !z.open && kind === 'limit' && ` · ${POLICY_OPTIONS.find(o => o.value === z.policy)?.label ?? ''}`),
              !fixed && h('button', { type: 'button', role: 'switch', 'aria-checked': z.enabled, 'aria-label': `启用${label}`,
                disabled: locked, style: { ...buttonStyle(!locked, z.enabled), display: 'inline-flex', alignItems: 'center', gap: 6, padding: '5px 9px' },
                onClick: () => kind === 'deny' && z.enabled ? ask({ id: z.id, label, action: '禁用' }) : toggle() },
                h('span', { 'aria-hidden': true, style: { display: 'flex', justifyContent: z.enabled ? 'flex-end' : 'flex-start',
                  width: 26, padding: 2, borderRadius: 10, background: z.enabled ? 'var(--dsw-alias-button-info-fill, #3973cc)' : 'color-mix(in srgb, currentColor 36%, transparent)' } },
                  h('span', { style: { width: 11, height: 11, borderRadius: '50%', background: 'white' } })), z.enabled ? '已启用' : '已禁用'),
              !fixed && button('删除', () => ask({ id: z.id, label, action: '删除' }), locked)),
            action && h('div', { role: 'alert', style: row },
              h('small', { style: { flexBasis: '100%' } }, `${action}「${label}」并保存后，${z.enabled ? risk : '将移除这组已停用的规则。'}${action === '删除' ? '不会删除文件。' : ''}`),
              button('取消', () => ask(null)), button(`确认${action}`, () => action === '删除' ? update(groups.filter(g => g !== z)) : toggle())),
            !z.enabled && kind === 'limit' && h('small', null, `此组不参与判断。${risk}`),
            z.open && h(React.Fragment, null,
              h('div', { style: row },
                h('input', { style: { ...field, flex: 1, minWidth: 100 }, disabled: locked, maxLength: 32, value: z.name,
                  'aria-label': `第 ${i+1} 个${title}名称`, onChange: e => patch({ name: e.target.value }) }),
                kind === 'limit' && h('select', { style: field, disabled: locked, 'aria-label': `${label} 写策略`, value: z.policy,
                  onChange: e => patch({ policy: e.target.value }) }, POLICY_OPTIONS.map(o => h('option', { key: o.value, value: o.value }, o.label)))),
              h('textarea', { rows: Math.min(9, Math.max(3, paths.length)), spellCheck: false, disabled: locked, style: textareaStyle(), placeholder,
                'aria-label': `${label} 路径`, value: z.text, onChange: e => patch({ text: e.target.value }) }),
              kind === 'trust' && paths.some(p => p.startsWith('re:')) && h('small', { role: 'alert' }, '启用后，正则匹配的所有路径都会获得信任，请核对范围。')));
        }),
        h('button', { type: 'button', style: buttonStyle(canAdd), disabled: !canAdd, onClick: add }, `＋ 添加${title}${groups.length >= 32 ? '（已达 32 组）' : ''}`));
    }

    function GateSettings({ ctx }) {
      const [review, setReview] = React.useState(initial);
      const [presets, setPresets] = React.useState([]);
      const [draftName, namePreset] = React.useState('');
      const [original, remember] = React.useState(initial);
      const [status, setStatus] = React.useState("loading");
      const [path, setPath] = React.useState("");
      const [promptPath, setPromptPath] = React.useState("");
      const [denied, setDenied] = React.useState([]);
      const revision = React.useRef();
      const reviewHeading = React.useRef(null);
      const nextId = React.useRef(0);
      const [zones, setZones] = React.useState([]);
      const [trusted, setTrusted] = React.useState([]);
      const [guide, setGuide] = React.useState(null);
      const [pending, ask] = React.useState(null);
      const [otherPolicy, setOtherPolicy] = React.useState("review");
      const [mode, setMode] = React.useState('strict');
      const [dirty, setDirty] = React.useState(false);
      const [saving, setSaving] = React.useState(false);
      const [message, setMessage] = React.useState("");

      const applyValue = React.useCallback((value) => {
        const config = { ...initial, ...value.review };
        remember(config); setReview(config); setPresets(value.presets ?? []); namePreset('');
        const draft = (items, expanded) => items.map(z => ({ id: nextId.current++, name: z.name, text: joinLines(z.paths),
          enabled: z.enabled, open: expanded && z.enabled, policy: z.policy }));
        setDenied(draft(value.denyZones, false));
        setZones(draft(value.zones, true));
        setTrusted(draft(value.trustedZones, true));
        ask(null);
        const policies = value.policies;
        setOtherPolicy(normalizePolicy(policies.other, "review"));
        setMode(policies.mode === 'standard' ? 'standard' : 'strict');
        setDirty(false);
      }, []);

      const reload = React.useCallback(async () => {
        setStatus("loading");
        setMessage("");
        try {
          const body = await loadSettings();
          if (body.reviewApi !== 2 || body.modeApi !== 1 || body.groupApi !== 1 || !body.value?.denyZones?.length || !Array.isArray(body.value?.trustedZones) || !Array.isArray(body.guide?.checks) || body.guide.examples?.length !== 4) throw Error('门禁后端尚未更新，请重启 DSH Web 后刷新页面。');
          setGuide(body.guide);
          revision.current = body.revision;
          applyValue(body.value);
          setPath(typeof body.path === "string" ? body.path : "");
          setPromptPath(typeof body.reviewPromptPath === "string" ? body.reviewPromptPath : "");
          setStatus("ready");
        } catch (error) {
          setStatus("error");
          setMessage(error instanceof Error ? error.message : String(error));
        }
      }, [applyValue]);

      React.useEffect(() => {
        void reload();
      }, [reload]);

      const markDirty = () => { setDirty(true); setMessage('有未保存的修改'); };

      const zoneList = (kind, groups, change) => {
        const update = (items, dirty = true) => {
          change(items);
          if (dirty) { ask(null); markDirty(); }
        };
        const add = () => {
          const names = new Set([...denied, ...zones, ...trusted].map(z => z.name.trim()));
          const label = n => zoneKinds[kind][0] + ('一二三四五六七八九十'[n - 1] ?? n);
          let i = groups.length + 1;
          while (names.has(label(i))) i++;
          update([...groups, { id: nextId.current++, name: label(i), text: '', enabled: true, open: true, policy: 'read-only' }]);
        };
        return h(ZoneList, { kind, groups, update, add, busy, pending, ask });
      };
      const save = async () => {
        if (review.provider && !review.model) return setMessage('请先选择审核模型。');
        if (draftName.trim()) return setMessage('请先点击“另存为预设”，或清空新预设名称。');
        setSaving(true);
        setMessage("");
        try {
          const body = await post({ revision: revision.current, groupApi: 1,
            denyZones: denied.map((z, i) => i ? encodeGroup(z) : { ...encodeGroup(z), primary: true }),
            zones: zones.map(z => ({ ...encodeGroup(z), policy: z.policy })), trustedZones: trusted.map(encodeGroup),
            policies: { other: otherPolicy, mode }, review, presets });
          window.dispatchEvent(new Event('sandbox-gate-saved'));
          revision.current = body.revision;
          applyValue(body.value);
          setPath(typeof body.path === "string" ? body.path : path);
          setPromptPath(typeof body.reviewPromptPath === "string" ? body.reviewPromptPath : promptPath);
          setMessage("已保存，立即生效。");
        } catch (error) {
          setMessage(`保存失败：${error instanceof Error ? error.message : String(error)}`);
        } finally {
          setSaving(false);
        }
      };

      const reset = () => {
        setDirty(false);
        setMessage("");
        void reload();
      };

      if (status === "loading") {
        return h("div", { style: { padding: 24 } }, "沙箱门禁设置加载中…");
      }

      if (status === "error") {
        return h(
          "div",
          { style: { display: "flex", flexDirection: "column", gap: 12, padding: 24 } },
          h("h2", { style: { margin: 0, fontSize: 18 } }, "沙箱门禁"),
          h("p", { style: { margin: 0, fontSize: 13, opacity: 0.8 } }, `加载失败：${message}`),
          h("button", { type: "button", onClick: reset, style: buttonStyle(true) }, "重试"),
          h(DecisionHistory),
        );
      }

      const busy = saving;

      const disclosure = { cursor: 'pointer', fontWeight: 600, fontSize: 14 };
      const divider = () => h('hr', { 'aria-hidden': true, style: {
        alignSelf: 'stretch', flexShrink: 0, margin: '4px 0 0', border: 0, borderTop: border,
      } });
      const suggested = defaultPresetName(presets);
      const presetForm = (location) => h('div', { style: row },
        h('input', { style: { ...field, flex: '1 1 14em', minWidth: 0, minHeight: 34 }, disabled: busy, value: draftName, maxLength: 32, placeholder: suggested, 'aria-label': `预设名称（${location}），留空使用 ${suggested}`, onChange: e => { namePreset(e.target.value); markDirty(); } }),
        h('button', { type: 'button', style: buttonStyle(!busy), disabled: busy, onClick: () => {
          const name = draftName.trim() || suggested;
          if (['跟随全局', '无人值守'].includes(name) || presets.some(o => o.name === name)) return setMessage('该名称已使用，请换一个。');
          if (review.provider && !review.model) return setMessage('请先选择审核模型。');
          setPresets([...presets, { name, review }]); namePreset(''); setReview(original); markDirty(); setMessage(`已添加「${name}」到草稿，请保存。`);
        } }, '另存为预设'));
      const stack = { display: 'flex', flexDirection: 'column', gap: 12 };
      // 底栏单独占一行，内容滚到底时仍能完整看到最后一个字段。
      const content = h('div', { style: { ...stack, overflowY: 'auto', minHeight: 0, flex: 1, padding: '20px clamp(12px, 4%, 24px)' } },
        h('h2', { style: { margin: 0, fontSize: 18 } }, '沙箱门禁'),
        h(DecisionHistory),
        h(RuleGuide, { guide, mode }),
        divider(),
        h('div', { style: row },
          h('b', { style: { fontSize: 14 } }, '会话预设'),
          h('button', { type: 'button', style: buttonStyle(!busy, false), disabled: busy,
            onClick: () => reviewHeading.current?.focus() }, '调整审核参数')),
        h('div', { style: { fontSize: 13, lineHeight: 1.65 } }, '严格模式也会检查工作区内脚本的未知写入。'),
        h('details', { style: { fontSize: 13, lineHeight: 1.65, marginBlock: 4 } },
          h('summary', { style: disclosure }, '无人值守时'),
          h('div', { style: { ...stack, gap: 6, padding: '8px 0 4px 1.3em' } },
            h('div', null, '在输入栏选择「无人值守」，从下次预审起，未通过的操作直接拒绝，不转人工。其他审批和助手提问不受影响。'),
            h('div', null, '离开前可交代助手：“超出授权范围的操作先跳过并记录，其他已授权的事继续做。”'))),
        h('section', { style: { ...stack, gap: 8, padding: 14, borderRadius: 10, overflowWrap: 'anywhere',
          background: 'color-mix(in srgb, currentColor 5%, transparent)' } },
          h('b', { style: { fontSize: 13 } }, '新建预设'),
          h('small', { style: reviewHelp }, summary(review)),
          presetForm('会话预设'),
          h('small', { style: reviewHelp }, '另存后全局参数恢复原值。点击底部「保存」后，预设才会生效。')),
        h('small', { style: reviewHelp }, '在「沙箱门禁」输入栏选择预设，仅改变当前会话的审核方式，不改变区域规则。'),
        presets.map(o => h('div', { key: o.name, style: { ...row, justifyContent: 'space-between' } },
          h('div', { style: { ...stack, gap: 3, flex: '1 1 15em', minWidth: 0, overflowWrap: 'anywhere' } },
            h('b', null, o.name), h('small', { style: reviewHelp }, summary(o.review))),
          h('div', { style: { ...row, gap: 6 } },
            h('button', { type: 'button', disabled: busy, style: buttonStyle(!busy), onClick: () => {
              setReview(o.review); markDirty(); reviewHeading.current?.focus();
            } }, '载入全局草稿'),
            h('button', { type: 'button', disabled: busy, style: buttonStyle(!busy, false), onClick: () => { setPresets(presets.filter(x => x !== o)); markDirty(); } }, '移除')))),
        divider(),
        h('div', { style: { ...stack, gap: 8 } },
          h('b', { style: { fontSize: 14 } }, '写入策略'),
          h('fieldset', { style: { ...row, gap: 14, minWidth: 0, border, borderRadius: 8, padding: 12 } },
            h('legend', { style: { fontSize: 13 } }, '检查模式'),
            ...[['strict', '严格（默认）'], ['standard', '标准']].map(([id, label]) => h(React.Fragment, { key: id },
              policyRadio('sandbox-gate-mode', id, label, mode === id, busy, v => { setMode(v); markDirty(); }))),
            h('small', { style: { flexBasis: '100%' } }, mode === 'standard'
              ? '适合经常运行可信脚本的场景。只检查已识别的路径，脚本内部的未知写入可能直接执行。'
              : '额外检查写入范围不明的操作，包括信任区域里的脚本。可能增加预审次数，部分操作会请你确认。'),
            h('small', null, '保存后对所有使用沙箱门禁的主会话生效。切换为标准不会取消路径规则要求的审核。'),
            h(StrictGuide, { guide, update: setGuide, mode })),
          h('small', null, '这里设置限制区域和其余区域的写入方式。下方可以管理禁访、信任和限制路径。'),
          ...[...zones.map(z => [(z.name.trim() || '未命名区域') + (z.enabled ? '' : ' · 已禁用'), z.id, z.policy, policy => setZones(zones.map(g => g === z ? { ...g, policy } : g))]), ['其余区域', 'other', otherPolicy, setOtherPolicy]].map(
            ([label, key, current, update]) => h('fieldset', { key, style: { ...row, gap: 18, minWidth: 0, border, borderRadius: 8, padding: 12 } },
              h('legend', { style: { fontSize: 13 } }, label),
              ...POLICY_OPTIONS.map(option => h(React.Fragment, { key: option.value },
                policyRadio('sandbox-gate-' + key, option.value, option.label, current === option.value, busy, v => { update(v); markDirty(); }))))),
          h('small', null, '两种审核通过后都执行；未通过时分别直接拒绝或交你确认。跨多个写入目标时取最严格的一档。')),
        h('details', null,
          h('summary', { style: disclosure }, '路径怎么填？查看示例和正则写法'),
          h('div', { style: { ...stack, marginTop: 8, fontSize: 13 } },
            h('span', null, '每行一条。空行和以 # 开头的整行注释不会保存。'),
            h('div', { style: { ...stack, gap: 14, border, borderRadius: 8, padding: '12px 16px',
              background: 'color-mix(in srgb, currentColor 4%, transparent)', lineHeight: 1.7 } },
              [
                ['原生 Windows 下 D 盘的 projects 目录', 'D:/projects'],
                ['WSL 下 D 盘的 projects 目录', '/mnt/d/projects'],
                ['主目录里的 archive 目录', '~/archive'],
                ['正则：匹配 reports-2026 这类以四位年份结尾的目录', 're:^/mnt/d/reports-[0-9]{4}(?:/|$)'],
              ].map(([comment, rule]) => h('div', { key: rule, style: { whiteSpace: 'pre-wrap', overflowWrap: 'anywhere' } },
                h('span', { style: { fontStyle: 'italic', opacity: 0.72 } }, `# ${comment}`), '\n',
                h('code', { style: { fontFamily: textareaStyle().fontFamily, fontSize: 'inherit' } }, rule)))),
            h('span', null, '普通路径匹配自身和下级路径，不匹配同名前缀的其他目录。~ 或 $HOME 表示主目录。'),
            h('span', null, 're: 后的正则匹配展开后的绝对路径，正则里的 ~ 不展开。^ 表示开头，$ 表示结尾。不限定边界时，只匹配路径中的一段也会命中。'))),
        divider(),
        h('small', null, '点组名展开或收起。只有启用的组参与判断；禁用保留内容，点底部「保存」后生效。'),
        zoneList('deny', denied, setDenied),
        divider(),
        zoneList('trust', trusted, setTrusted),
        divider(),
        zoneList('limit', zones, setZones),
        divider(),
        h('h3', { ref: reviewHeading, tabIndex: -1, style: { margin: 0, fontSize: 14 } }, '全局审核设置'),
        h('small', { style: reviewHelp }, '底部「保存」会更新全局默认值。只想给个别会话用？请先在下方另存为预设。'),
        h(ReviewEditor, { ctx, value: review, change: v => { setReview(v); markDirty(); }, disabled: busy }),
        h('section', { style: { ...reviewSection, border, borderRadius: 10, padding: 14, marginBlock: 10 } },
          h('h4', { style: { margin: 0, fontSize: 13 } }, '创建会话预设'),
          h('small', { style: reviewHelp }, '名称与顶部「会话预设」同步。另存后，上方参数会恢复为已保存的全局值。'),
          presetForm('全局审核设置'),
          h('small', { style: reviewHelp }, '最后点底部「保存」，新预设才会生效。')),
        divider(),
        h('b', { style: { fontSize: 14 } }, '高级说明和配置路径'),
        h('small', null, '未匹配清单的工作区路径由原生权限决定。门禁不是系统级隔离，shell 动态拼接、脚本内部写文件可能绕过检查。'),
        path && h('div', null, h('small', null, '配置文件'), h('code', { style: { display: 'block', fontSize: 13 } }, path)),
        promptPath && h('div', null, h('small', null, '预审提示词'), h('code', { style: { display: 'block', fontSize: 13 } }, promptPath),
          h('small', null, '可直接编辑，下一次预审生效。DSH 更新不会覆盖。')),
      );
      return h('div', { style: { ...stack, gap: 0, height: '100%', minHeight: 0, maxWidth: 820, overflowWrap: 'anywhere' } },
        content,
        h('div', { style: { ...row, flexShrink: 0, padding: '12px clamp(12px, 4%, 24px)', borderTop: border } },
          h(
            "button",
            { type: "button", onClick: save, disabled: busy || !dirty || !!pending, style: buttonStyle(!busy && dirty && !pending) },
            saving ? "保存中…" : "保存",
          ),
          h(
            "button",
            { type: "button", onClick: reset, disabled: busy || !dirty, style: buttonStyle(!busy && dirty, false) },
            "放弃修改",
          ),
          pending || message ? h("span", { role: 'status', style: { fontSize: 12, opacity: 0.8, flex: "1 1 10em", maxHeight: "4.5em", overflow: "auto" } }, pending ? `请先确认或取消${pending.action}「${pending.label}」的操作。` : message) : null,
          pending && h('button', { type: 'button', style: buttonStyle(true, false), onClick: () => ask(null) }, `取消${pending.action}`),
        ),
      );
    }

    const gatePath = 'M2 4 6.6 2.15Q8 1.62 9.4 2.15L14 4V7.1Q14 12.25 8 14.55 2 12.25 2 7.1ZM5.35 5.7v4.6M8 4.8v6.4M10.65 5.7v4.6M4.4 7.5h7.2';
    function GateSectionIcon({ size = 16 }) {
      return h('svg', { width: size, height: size, viewBox: '0 0 16 16', fill: 'none',
        stroke: 'currentColor', strokeWidth: 1.3, strokeLinejoin: 'round', 'aria-hidden': true },
        h('path', { d: gatePath }));
    }

    // DSH's picker has a private glyph table. Decorate only its unadorned
    // controls; never replace React children or intercept permission actions.
    function installGateGlyph() {
      const mask = width => `url("data:image/svg+xml,${encodeURIComponent(
        `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 16 16" fill="none" stroke="black" stroke-width="${width}" stroke-linejoin="round"><path d="${gatePath}"/></svg>`
      )}") center / contain no-repeat`;
      const style = document.createElement('style');
      const row = 'button[role="menuitem"][data-sandbox-gate-glyph]';
      // PermissionSelect localizes the prefix; the title is optional profile copy.
      const trigger = 'button:is([aria-label$="：沙箱门禁"],[aria-label$=": 沙箱门禁"]):has(> span:nth-child(2):last-child[aria-hidden="true"] > svg)';
      const bare = ':has(> span:first-child:not([aria-hidden]))';
      style.textContent = `@supports (mask-image: linear-gradient(black, black)) {
        ${row}${bare}::before, ${trigger}${bare}::before {
          content: ''; flex: none; width: 14px; height: 14px; pointer-events: none;
          background: var(--dsw-alias-menu-icon, currentColor); mask: ${mask(1.15)};
        }
        ${trigger}${bare}::before {
          width: 16px; height: 16px; background: currentColor; mask: ${mask(1.3)};
        }
      }`;
      document.head.append(style);
      // The portal does not expose preset IDs. Require the label and another
      // permission shield, not a row index, translated sibling or hashed class.
      const popup = '[role="menu"][data-anchor-side]';
      function mark(menu) {
        const buttons = menu.querySelectorAll('button[role="menuitem"]');
        const shields = [...buttons].some(b => b.querySelector(':scope > span[aria-hidden="true"]:first-child > svg[viewBox="0 0 16 16"] > path[vector-effect="non-scaling-stroke"]'));
        for (const b of buttons) b.toggleAttribute('data-sandbox-gate-glyph', shields && b.textContent.trim() === '沙箱门禁');
      }
      // Watch late rows only inside mounted portal menus, never the chat stream.
      const menus = new Map();
      function watch(menu) {
        if (menus.has(menu) || menu.parentNode !== document.body) return;
        const rows = new MutationObserver(() => mark(menu));
        menus.set(menu, rows);
        rows.observe(menu, { childList: true, subtree: true, characterData: true });
        mark(menu);
      }
      const observer = new MutationObserver(records => {
        for (const record of records) {
          for (const node of record.removedNodes) {
            menus.get(node)?.disconnect();
            menus.delete(node);
          }
          for (const node of record.addedNodes) {
            if (node.nodeType === 1 && node.matches(popup)) watch(node);
          }
        }
      });
      document.body.querySelectorAll(`:scope > ${popup}`).forEach(watch);
      observer.observe(document.body, { childList: true });
      return () => {
        observer.disconnect();
        for (const rows of menus.values()) rows.disconnect();
        menus.clear();
        style.remove();
        document.querySelectorAll(row).forEach(b => b.removeAttribute('data-sandbox-gate-glyph'));
      };
    }

    return {
      inject: ["slots", "remote", "remote.models"],
      apply(ctx) {
        ctx.effect(installGateGlyph);
        ctx.slots.inject('settings.section.icon', () => ctx.slots.register(
          { name: 'settings.section.icon', id: 'sandbox-gate' }, GateSectionIcon));
        const input = 'conversation.input.left';
        ctx.slots.inject(input, () => ctx.slots.register({ name: input, id: 'sandbox-gate-review', order: 40 },
          props => props.useProjection('permissions')?.currentValue === 'sandbox-open' && props.sessionId
            ? h(SessionPreset, { key: props.sessionId, sessionId: props.sessionId }) : null));
        ctx.slots.inject('conversation.composer', () => {
          // 顶部挂载可能晚于审批到达。路由变化时重注册，让已显示的请求也重新选择输入区。
          const routeKey = Symbol.for('dsh.top-pending.gate.v1');
          const register = route => ctx.slots.register({ name: 'conversation.composer', priority: -1,
            select: ({ pendingInteraction: p, sessionId }) => {
              if (p?.kind !== 'approval' || !p.callId || !p.reason?.startsWith('Sandbox gate [')) return null;
              return sessionId && p.sessionId === sessionId && p.key &&
                route === JSON.stringify([sessionId, p.key, p.callId]) ? null : p;
            },
          }, props => h(Approval, { ...props, key: props.matched.key }));
          let release = register(window[routeKey]);
          const refresh = () => {
            const previous = release;
            release = register(window[routeKey]);
            previous();
          };
          window.addEventListener('dsh:top-pending-gate', refresh);
          return () => {
            window.removeEventListener('dsh:top-pending-gate', refresh);
            release();
          };
        });
        ctx.effect(() =>
          ctx.slots.inject("settings.section", () =>
            ctx.slots.register(
              {
                name: "settings.section",
                id: "sandbox-gate",
                order: 36,
                label: () => "沙箱门禁",
              },
              () => h(GateSettings, { ctx }),
            ),
          ),
        );
      },
    };
  },
});
