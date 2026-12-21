import assert from "node:assert/strict";
import test from 'node:test';
import { __test } from "../lib/index.js";

const { SandboxGate, readGateDecision, GATE_PRESET, DEFAULT_POLICIES, normalizePolicies, stricterPolicy } = __test;

function makeStream(text) {
  return (async function* stream() {
    yield { type: "block-start", index: 0, blockType: "text" };
    yield { type: "text-delta", index: 0, text };
    yield { type: "block-end", index: 0, block: { type: "text", text } };
    yield { type: "finish", reason: { kind: "stop" } };
  })();
}

function fakeSession() {
  return {
    header: { cwd: "/workspace/demo" },
    requestHeader: () => ({ config: { provider: "deepseek-official", model: "deepseek-flash" } }),
    snapshotEvents: () => [
      {
        type: "user/message",
        data: { source: { kind: "user" }, content: [{ type: "text", text: "把备份写到 /mnt/d/backup" }] },
      },
    ],
  };
}

function fakeExec(name, args, callId = "call-1") {
  return { name, arguments: args, callId, signal: new AbortController().signal, agent: { session: fakeSession() } };
}

const POLICY_READ_ONLY = {
  denyRegions: ["~/vault"],
  readOnlyRegions: ["/mnt/d"],
  policies: { zone: "read-only", other: "review" },
};
const POLICY_REVIEW = {
  denyRegions: ["~/vault"],
  readOnlyRegions: ["/mnt/d"],
  policies: { zone: "review", other: "review" },
};
const POLICY_ALLOW = {
  denyRegions: ["~/vault"],
  readOnlyRegions: ["/mnt/d"],
  policies: { zone: "allow", other: "allow" },
};

function makeGate(preset, responseText, policy = POLICY_REVIEW) {
  const ctx = {
    permissionPresets: {
      current: () => preset,
      names: ["read-only", "workspace-write", "sandbox-open", "danger-full-access", "auto"],
    },
    llm: { stream: () => makeStream(responseText) },
  };
  return new SandboxGate(ctx, policy);
}

const allowNext = async () => ({ kind: "allow" });

// 只传递命令文本给门禁；绝不执行样本。
const tempCommands = [
  `python3 -c 'import tempfile\nwith tempfile.NamedTemporaryFile(dir="/tmp", prefix="dsh-popup-check-") as f: print("temporary file created")\nprint("automatic cleanup complete")'`,
  `python3 -B -c 'import tempfile,os\nwith tempfile.NamedTemporaryFile(dir="/tmp",prefix="dsh-gate-check-") as f:\n f.write(b"gate test"); f.flush()\nprint("write executed; cleaned:",not os.path.exists(f.name))'`,
];
const checkCommand = (gate, command) => gate.preExecute(fakeExec('bash', { command }), allowNext);

test('临时文件回放：提取真实目录、不拼接代码路径、预审拒绝后转人工', async () => {
  for (const command of tempCommands) {
    const hit = __test.classifyCall(fakeExec('bash', { command }), { cwd: '/workspace/demo' });
    assert.deepEqual(hit.writeTargets, ['/tmp']);
    assert.equal(hit.uncertainWrite, true);
    const gate = makeGate(GATE_PRESET, '{"decision":"deny","reason":"范围不明"}');
    const result = await checkCommand(gate, command);
    assert.equal(result.kind, 'ask');
    assert.match(result.reason, /范围不明/u);
  }
});

test('未知目标至少预审，保留更严格区域策略', async () => {
  const command = `node -e 'save(destination())'`;
  for (const other of ['allow', 'review', 'review-deny', 'read-only']) {
    const gate = makeGate(GATE_PRESET, '{"decision":"deny","reason":"范围不明"}',
      { ...POLICY_READ_ONLY, policies: { zone: 'read-only', other } });
    let reviews = 0;
    const review = gate.review.bind(gate);
    gate.review = (...args) => { reviews++; return review(...args) };
    const result = await checkCommand(gate, command);
    assert.equal(result.kind, ['allow', 'review'].includes(other) ? 'ask' : 'deny');
    assert.equal(reviews, other === 'read-only' ? 0 : 1);
    assert.doesNotMatch(result.reason, /undefined/u);
  }
  const gate = makeGate(GATE_PRESET, '{"decision":"allow"}', POLICY_READ_ONLY);
  for (const path of ['~/vault/key', '/mnt/d/x']) {
    assert.equal((await checkCommand(gate, `python3 -c 'save("${path}")'`)).kind, 'deny');
    assert.equal((await checkCommand(gate, `python3 -E -c 'save("${path}")'`)).kind, 'deny');
  }
});

test('标准只跳过未知范围，保留禁访、只读和已知目标预审，老配置默认严格', async () => {
  const standard = makeGate(GATE_PRESET, '{"decision":"deny"}', { ...POLICY_READ_ONLY, policies: { ...POLICY_READ_ONLY.policies, mode: 'standard' } });
  assert.equal((await checkCommand(standard, 'python tools/check.py')).kind, 'allow');
  assert.equal((await checkCommand(standard, 'python ~/vault/check.py')).kind, 'deny');
  assert.equal((await checkCommand(standard, 'python tools/check.py > /mnt/d/out')).kind, 'deny');
  assert.equal((await checkCommand(standard, 'python tools/check.py > /outside/result')).kind, 'ask');
  assert.equal((await checkCommand(makeGate(GATE_PRESET, '{"decision":"deny"}', POLICY_READ_ONLY), 'python tools/check.py')).kind, 'ask');
});

test('严格归因只比较规则，不重复预审；已知目标本来就要审时不推荐切换', async () => {
  for (const mode of ['strict','standard']) {
    for (const output of ['', ' > /outside/result', ' > /mnt/d/out', ' > ~/vault/key']) {
      for (const decision of ['allow','deny','error']) {
        const gate = makeGate(GATE_PRESET, '', { ...POLICY_READ_ONLY, policies: { ...POLICY_READ_ONLY.policies, mode } });
        let calls = 0;
        gate.review = async () => { calls++; return { decision, reason: '测试理由' }; };
        const result = await checkCommand(gate, 'python tools/check.py' + output);
        const strictOnly = mode === 'strict' && !output;
        const reviewed = strictOnly || output.includes('/outside/');
        assert.equal(calls, Number(reviewed));
        assert.equal(result.kind, reviewed ? decision === 'allow' ? 'allow' : 'ask' : output ? 'deny' : 'allow');
        assert.equal(gate.history.rows()[0].strictOnly === true, strictOnly);
        if (result.kind !== 'ask') continue;
        assert.match(result.displayReason.zh.slice(0,100), /测试理由/);
        assert.ok(result.displayReason.zh.includes(strictOnly ? '预审触发原因：写入范围不确定，严格模式要求额外预审。' : '预审触发原因：已识别的写入目标'));
        assert.ok(result.displayReason.zh.includes(decision === 'error' ? '\n故障原因：测试理由' : '\n模型判断理由：测试理由'));
        assert.ok(result.displayReason.en.includes(decision === 'error' ? '\nReview error: ' : '\nReviewer rationale: '));
        assert.equal(result.displayReason.zh.includes('严格模式额外预审'), strictOnly);
        assert.equal(result.displayReason.zh.includes('设置 → 沙箱门禁 → 写入策略 → 检查模式'), strictOnly);
        assert.equal(result.displayReason.en.includes('Strict mode'), strictOnly);
        assert.equal(result.reason.includes('strict mode'), strictOnly);
      }
    }
  }
});

test('连续执行四个 Python 检查：入口只读，放行区域仍审核未知范围，答复前不是最终拒绝', async () => {
  const gate = makeGate(GATE_PRESET, '', POLICY_ALLOW);
  let payload;
  gate.ctx.llm.stream = req => {
    payload = JSON.parse(req.messages[0].content[0].text);
    return makeStream('{"decision":"deny","reason":"缺少脚本行为信息"}');
  };
  const scripts = ['tools/a.py', 'tools/b.py', 'tools/c.py', 'tools/d.py'];
  const result = await checkCommand(gate, scripts.map(p => `.venv/bin/python -B ${p}`).join(' && '));
  assert.equal(result.kind, 'ask');
  assert.match(result.reason, /\] pending:/);
  assert.match(result.displayReason.zh, /等你确认.*写入范围未确定/);
  assert.equal(gate.history.rows()[0].decision, '待确认');
  assert.equal(payload.uncertainWrite, true);
  assert.deepEqual(payload.writeTargets, []);
  for (const p of scripts) assert.ok(payload.readTargets.some(r => r.path === `/workspace/demo/${p}`));
});

test('脚本入口和输出分别判断；禁访、重定向、参数和同名写入不能忽略', async () => {
  const gate = makeGate(GATE_PRESET, '{"decision":"deny"}', POLICY_READ_ONLY);
  assert.equal((await checkCommand(gate, 'python /mnt/d/check.py')).kind, 'ask');
  for (const command of ['python ~/vault/check.py', 'python ./check.py > /mnt/d/result',
    'python /mnt/d/check.py --output=/mnt/d/out', 'python /mnt/d/check.py /mnt/d/check.py',
    'python -m check /mnt/d/output.py', `python -c 'pass' /mnt/d/output.py`]) {
    assert.equal((await checkCommand(gate, command)).kind, 'deny', command);
  }
  const definite = await checkCommand(gate, 'echo hi > /outside/file');
  assert.equal(definite.kind, 'ask');
  assert.doesNotMatch(definite.displayReason.zh, /范围未确定/);
});

test('仅匹配旧版完整默认预审模板，自定义内容保留', () => {
  const old = __test.DEFAULT_REVIEW_POLICY.replace(__test.NEW_REVIEW_FIRST_LINE, __test.PREVIOUS_REVIEW_FIRST_LINE);
  assert.equal(__test.isPreviousDefault(old.replaceAll('\n', '\r\n') + '\r\n'), true);
  assert.equal(__test.isPreviousDefault(old + '\n自定义规则'), false);
  assert.equal(__test.isPreviousDefault(__test.DEFAULT_REVIEW_POLICY), false);
});

test('动态目标、标准输入、解释器和嵌套命令不会静默放行', async () => {
  const gate = makeGate(GATE_PRESET, '{"decision":"deny","reason":"范围不明"}');
  for (const command of [
    `env /usr/bin/python3.12 -c 'save(target)'`, `node --eval='save(target)'`,
    `ruby -e 'save(target)'`, `php -r 'save($target);'`, `perl -e 'save($target)'`,
    `python3 - <<'PY'\nsave(target)\nPY`, `sh -lc 'node -e "save(target)"'`,
    `pwd\npython3 -c 'save(target)'`, `printf hi > "$DEST"`, `python3 ./job.py`,
  ]) assert.equal((await checkCommand(gate, command)).kind, 'ask', command);
});

test('源码只取当前命令，保留原地编辑目标与标准输入中的禁访路径', async () => {
  const gate = makeGate(GATE_PRESET, '{"decision":"allow"}', POLICY_READ_ONLY);
  assert.equal((await checkCommand(gate, `cat "/mnt/d/note"; node -e 'save(target)'`)).kind, 'allow');
  assert.equal((await checkCommand(gate, `python3 - <<'PY'\nsave("~/vault/key")\nPY`)).kind, 'deny');
  const strict = makeGate(GATE_PRESET, '{"decision":"allow"}', {
    ...POLICY_READ_ONLY, readOnlyRegions: ['/workspace/demo/locked'],
  });
  assert.equal((await checkCommand(strict, `perl -pi -e 's/a/b/' locked`)).kind, 'deny');
});

test('正常工作区操作和版本查询无需预审', async () => {
  const gate = makeGate(GATE_PRESET, '{"decision":"deny"}');
  for (const command of ['pwd', 'git status', 'node --version', 'python3 -V', 'mkdir build',
    'printf ok > ./out.txt', `bash -c 'touch ./out.txt'`, 'cat /tmp/note', 'bwrap -- /bin/sh -c "pwd"']) {
    assert.equal((await checkCommand(gate, command)).kind, 'allow', command);
  }
});

// 1. 工作区写入：门禁不干预
{
  const gate = makeGate(GATE_PRESET, '{"decision":"deny"}');
  const result = await gate.preExecute(fakeExec("write", { file_path: "/workspace/demo/x" }), allowNext);
  assert.equal(result.kind, "allow");
}

// 2. 禁访区域：读/写都硬拒
{
  const gate = makeGate(GATE_PRESET, '{"decision":"allow"}');
  const result = await gate.preExecute(fakeExec("read", { file_path: "~/vault/key" }), allowNext);
  assert.equal(result.kind, "deny");
  assert.match(result.reason, /禁访区域/u);
}

// 3. 只读区域读：放行
{
  const gate = makeGate(GATE_PRESET, '{"decision":"deny"}');
  const result = await gate.preExecute(fakeExec("read", { file_path: "/mnt/d/x" }), allowNext);
  assert.equal(result.kind, "allow");
}

// 4. 只读区域写，zone=read-only：硬拒
{
  const gate = makeGate(GATE_PRESET, '{"decision":"allow"}', POLICY_READ_ONLY);
  const result = await gate.preExecute(fakeExec("write", { file_path: "/mnt/d/x" }), allowNext);
  assert.equal(result.kind, "deny");
  assert.match(result.reason, /只读/u);
}

// 5. 只读区域写，zone=review：预审 allow → 放行
{
  const gate = makeGate(GATE_PRESET, '{"decision":"allow"}');
  const result = await gate.preExecute(fakeExec("write", { file_path: "/mnt/d/x" }), allowNext);
  assert.equal(result.kind, "allow");
}

// 6. 只读区域写，zone=review：预审 deny → ask
{
  const gate = makeGate(GATE_PRESET, '{"decision":"deny","reason":"用户没有授权这个写入"}');
  const result = await gate.preExecute(fakeExec("write", { file_path: "/mnt/d/x" }), allowNext);
  assert.equal(result.kind, "ask");
  assert.match(result.reason, /用户没有授权/u);
  assert.match(result.displayReason.zh, /受管写入/u);
}

// 7. 只读区域写，zone=allow：放行
{
  const gate = makeGate(GATE_PRESET, '{"decision":"deny"}', POLICY_ALLOW);
  const result = await gate.preExecute(fakeExec("write", { file_path: "/mnt/d/x" }), allowNext);
  assert.equal(result.kind, "allow");
}

// 8. 其余区域写，other=review：allow / deny 两条
{
  const allow = await makeGate(GATE_PRESET, '{"decision":"allow"}').preExecute(
    fakeExec("write", { file_path: "/etc/passwd" }),
    allowNext,
  );
  assert.equal(allow.kind, "allow");
  const deny = await makeGate(GATE_PRESET, '{"decision":"deny","reason":"外部写入"}').preExecute(
    fakeExec("write", { file_path: "/etc/passwd" }),
    allowNext,
  );
  assert.equal(deny.kind, "ask");
}

// 9. 其余区域写，other=read-only：硬拒
{
  const policy = { ...POLICY_REVIEW, policies: { zone: "review", other: "read-only" } };
  const gate = makeGate(GATE_PRESET, '{"decision":"allow"}', policy);
  const result = await gate.preExecute(fakeExec("write", { file_path: "/etc/passwd" }), allowNext);
  assert.equal(result.kind, "deny");
}

// 10. 非门禁档位：完全不干预
{
  const gate = makeGate("workspace-write", '{"decision":"deny"}');
  const result = await gate.preExecute(fakeExec("write", { file_path: "/mnt/d/x" }), allowNext);
  assert.equal(result.kind, "allow");
}

// 11. shell：cat 禁访路径硬拒；echo 说明字符串不命中
{
  const denied = await makeGate(GATE_PRESET, '{"decision":"allow"}').preExecute(
    fakeExec("bash", { command: "cat ~/vault/key" }),
    allowNext,
  );
  assert.equal(denied.kind, "deny");
  const allowed = await makeGate(GATE_PRESET, '{"decision":"allow"}').preExecute(
    fakeExec("bash", { command: "echo '=== ~/vault ==='" }),
    allowNext,
  );
  assert.equal(allowed.kind, "allow");
}

// 12. shell：cp 到只读区域，zone=read-only 硬拒
{
  const gate = makeGate(GATE_PRESET, '{"decision":"allow"}', POLICY_READ_ONLY);
  const result = await gate.preExecute(fakeExec("bash", { command: "cp /tmp/x /mnt/d/y" }), allowNext);
  assert.equal(result.kind, "deny");
}

// 13. 流组装：delta-only 也能解析
{
  const stream = (async function* deltaOnly() {
    yield { type: "text-delta", index: 0, text: '{"decision":"allow"}' };
    yield { type: "finish", reason: { kind: "stop" } };
  })();
  assert.deepEqual(await readGateDecision(stream), { decision: "allow" });
}

// 14. 策略归一化与严格度
{
  assert.deepEqual(normalizePolicies({ zone: "review", other: "allow" }), { zone: "review", other: "allow" });
  assert.equal(normalizePolicies({ zone: "review" }), undefined);
  assert.equal(normalizePolicies({ zone: "bad", other: "allow" }), undefined);
  assert.deepEqual(DEFAULT_POLICIES, { zone: "read-only", other: "review" });
  assert.equal(stricterPolicy(["allow", "review", "read-only"]), "read-only");
  assert.equal(stricterPolicy(["allow", "review"]), "review");
  assert.equal(stricterPolicy(["allow"]), "allow");
}

// 15. /gate 命令输出新清单与策略
{
  const gate = makeGate(GATE_PRESET, '{"decision":"allow"}');
  const status = gate.command({ session: {} }, "status");
  assert.equal(status.kind, "success");
  assert.match(status.text, /sandbox-open/u);
  assert.match(status.text, /限制区域一 · review/u);
  assert.match(status.text, /禁访区域/u);
  const paths = gate.command({ session: {} }, "paths");
  assert.match(paths.text, /\/mnt\/d/u);
  assert.match(paths.text, /~\/vault/u);
}

// 16. 老版本普通分叉可能有 parentSession，但仍是顶层会话。
{
  const gate = makeGate(GATE_PRESET, '{"decision":"deny","reason":"越权"}');
  const fork = fakeExec("bash", { command: "cp a /mnt/d/b" });
  fork.agent.session.header.parentSession = "ordinary-fork-source";
  assert.equal((await gate.preExecute(fork, allowNext)).kind, "ask");
}

console.log("gate tests: 16 scenarios passed");
