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
