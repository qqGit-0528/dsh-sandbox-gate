import assert from "node:assert/strict";
import { mkdir, mkdtemp, readFile, realpath, rm, writeFile } from "node:fs/promises";
import { createRequire } from "node:module";
import { dirname, join } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import test from "node:test";

const install = process.env.DSH_INSTALL_DIR;

test("门禁预设装卸、委派档位、权限投影和真实文件工具", { skip: !install && "需要 DSH_INSTALL_DIR" }, async t => {
  // This must not sit in /tmp: native workspace-write explicitly grants it.
  const base = await realpath(dirname(fileURLToPath(import.meta.url)));
  const root = await mkdtemp(join(base, ".sandbox-gate-test-"));
  t.after(async () => {
    assert.equal(dirname(await realpath(root)), base);
    await rm(root, { recursive: true });
  });
  const workspace = join(root, "workspace");
  const blocked = join(workspace, "simulated-deny");
  await mkdir(blocked, { recursive: true });
  await writeFile(join(blocked, "sample.txt"), "synthetic fixture only");
  await writeFile(join(root, "sandbox-gate.json"), JSON.stringify({
    denyRegions: [blocked],
    readOnlyRegions: [],
    policies: { zone: "review", other: "allow" },
  }));
  process.env.DSH_HOME = root;

  const resolve = createRequire(join(install, "package.json"));
  const load = async name => import(pathToFileURL(resolve.resolve(`@deepseek-ai/${name}`)).href);
  const { Context } = await load("cordis");
  const ctx = new Context();
  const mount = async (name, config) => {
    const mod = await load(name);
    await ctx.plugin(mod.default ?? mod, config);
  };
  await mount("dsh-session-data-persisted");
  await mount("dsh-session-store");
  await mount("dsh-session-projection");
  await mount("dsh-sandbox-policy");
  await mount("dsh-user-approval");
  await mount("dsh-agent");
  await mount("dsh-session-query-sqlite", { path: ":memory:" });
  await mount("dsh-system-prompt");
  await mount("dsh-tools");
  await mount("dsh-tool-registry-native");
  await mount("dsh-fs-sandbox");
  await mount("dsh-working-directory");
  await mount("dsh-tool-fs");
  const bashEnabled = process.platform === "linux";
  if (bashEnabled) {
    await mount("dsh-subprocess-local");
    await mount("dsh-sandbox-local");
    await mount("dsh-bash-sandbox");
    await mount("dsh-shell-env");
    await mount("dsh-tool-bash");
  } else {
    ctx.provide("shell", { sandboxMode: "read-only" });
  }
  ctx.provide("llm", { stream: () => assert.fail("不得调用模型") });
  let settings;
  ctx.provide("webServer", { register: route => { settings = route.handler; return () => {}; } });
  async function post(body) {
    const { Readable } = await import('node:stream');
    if (body && !body.action && !body.revision) body = { ...body, revision: (await post()).revision };
    const req = Object.assign(Readable.from([Buffer.from(JSON.stringify(body ?? {}))]), {
      method: body ? 'POST' : 'GET', headers: { 'x-sandbox-gate': '1', host: 'localhost', origin: 'http://localhost' },
    });
    let reply;
    await settings(req, { writeHead() {}, end: text => { reply = JSON.parse(text); } });
    return reply;
  }
  await mount("dsh-permission-presets", {
    defaultPreset: "workspace-write",
    presets: {
      "danger-full-access": { sandbox: "danger-full-access", approval: "never" },
      "read-only": { sandbox: "read-only", approval: "ask" },
      "workspace-write": { sandbox: "workspace-write", approval: "never" },
    },
  });
  const { childSessionMeta, captureDelegatedPolicyOverrides, appendDelegatedPolicyOverrides } = await load("dsh-subagent");

  async function create(meta = {}, setup = () => {}, source = "startup", seedOptions = {}) {
    const data = await ctx.sessionData.create(crypto.randomUUID(), { cwd: workspace, ...meta }, seedOptions);
    const session = ctx.sessions.prepare(data, { mode: "create" });
    t.after(ctx.sessions.enter(session));
    ctx.sessions.announce(session);
    const agent = { id: session.id, session, ctx };
    setup(session);
    const detach = ctx.agents.enter(agent);
    t.after(detach);
    await ctx.agents.announce(agent, source);
    return agent;
  }
  function makeChild(parent, setup = () => {}) {
    return create(childSessionMeta(parent, (parent.session.header.delegationDepth ?? 0) + 1), session => {
      appendDelegatedPolicyOverrides(session, captureDelegatedPolicyOverrides(parent));
      setup(session);
    });
  }
  let callNumber = 0;
  async function run(agent, name, args) {
    const response = await ctx.tools.execute({ agent, signal: new AbortController().signal, calls: [{
      type: "tool-call", name, id: `test-${++callNumber}`, arguments: JSON.stringify(args),
    }] });
    return response.results[0].result;
  }
  const put = (agent, file_path, extra = {}) => run(agent, "write", { file_path, content: "ok", ...extra });
  const get = (agent, file_path) => run(agent, "read", { file_path });
  const text = result => result.content.map(block => block.text).join("\n");

  const before = ctx.permissionPresets.catalog();
  assert.ok(!before.options.some(option => option.value === "sandbox-open"));
  const existing = await create();
  ctx.permissionPresets.set(existing.session, "read-only");
  const gate = await ctx.plugin(await import("../lib/index.js"));
  const loaded = ctx.permissionPresets.catalog();
  assert.equal(loaded.defaultPreset, "workspace-write");
  assert.deepEqual(loaded.options.filter(option => option.value !== "sandbox-open"), before.options);
  assert.equal(loaded.options.filter(option => option.value === "sandbox-open").length, 1);
  assert.equal(ctx.permissionPresets.current(existing.session), "read-only");
  const parent = await create();
  assert.equal(ctx.permissionPresets.current(parent.session), "workspace-write");
  assert.equal(ctx.sandboxPolicy.resolve({ session: parent.session }).mode, "workspace-write");
  assert.equal(ctx.permissionPresets.setPreset({ sessionId: parent.id, preset: "sandbox-open" }).currentValue, "sandbox-open");
  assert.equal(ctx.sandboxPolicy.resolve({ session: parent.session }).mode, "danger-full-access");
  const child = await makeChild(parent);
  assert.equal(ctx.permissionPresets.current(parent.session), "sandbox-open");
  assert.equal(ctx.permissionPresets.current(child.session), "workspace-write");
  assert.equal(ctx.sandboxPolicy.resolve({ session: child.session }).mode, "workspace-write");

  const inside = await put(child, "inside.txt");
  assert.ok(!inside.isError, text(inside));
  assert.equal(await readFile(join(workspace, "inside.txt"), "utf8"), "ok");
  const outside = join(root, "outside.txt");
  assert.match(text(await put(child, outside)), /workspace-write/);
  await assert.rejects(readFile(outside), { code: "ENOENT" });
  assert.ok(!(await put(parent, outside)).isError);
  assert.equal(await readFile(outside, "utf8"), "ok");
  const history = async () => (await post({ action: 'history' })).rows;
  assert.deepEqual((await history()).map(r => [r.tool, r.decision, r.result]), [['write', '放行', '工具成功']]);
  assert.ok((await get(parent, 'absent.txt')).isError);
  assert.equal((await history())[0].result, '调用失败');
  const denied = await get(parent, join(blocked, 'sample.txt'));
  assert.ok(denied.isError);
  assert.match(text(denied), /禁访区域/);
  assert.equal((await history())[0].result, '未执行');
  assert.equal(JSON.stringify(await history()).includes(root), false);
  const beforeFeedback = (await post()).revision;
  const tag = { action: 'feedback', id: (await history())[0].id, version: 0, feedback: 'rule' };
  for (const feedback of [null, 'allow', '__proto__', { text: 'fixture' }]) {
    assert.equal((await post({ ...tag, feedback })).ok, false);
  }
  const tagged = await post(tag);
  assert.equal(tagged.rows[0].feedback, 'rule');
  assert.equal(tagged.insights.groups[0].count, 1);
  assert.equal((await post(tag)).ok, false);
  assert.equal(tagged.library.enabled, false);
  assert.equal(tagged.library.items.length, 0);
  assert.equal((await post({ action: 'samples-toggle', enabled: 'true', libraryRevision: 'empty' })).ok, false);
  const opted = await post({ action: 'samples-toggle', enabled: true, libraryRevision: tagged.library.revision });
  assert.deepEqual(opted.library.items, []);
  assert.equal((await post({ ...tag, version: 1 })).ok, false);
  const archived = await post({ ...tag, version: 1, feedback: 'rule-correct', libraryRevision: opted.library.revision });
  assert.equal(archived.rows[0].archived, true);
  assert.equal(archived.library.items.length, 1);
  assert.equal(archived.library.report.includes(root), false);
  assert.equal((await post()).revision, beforeFeedback);
  assert.deepEqual((await post({ action: 'clear-history' })).rows, []);
  const retained = await post({ action: 'history' });
  assert.equal(retained.library.items.length, 1);
  const removed = await post({ action: 'samples-remove', id: tag.id, libraryRevision: retained.library.revision });
  assert.deepEqual(removed.library.items, []);
  assert.equal((await post({ ...tag, version: 1 })).ok, false);
  assert.deepEqual(await history(), []);
  if (bashEnabled) {
    const shell = command => run(child, "bash", { command, description: "Check synthetic workspace write boundary" });
    const shellInside = await shell("printf ok > bash-inside.txt");
    assert.equal(await readFile(join(workspace, "bash-inside.txt"), "utf8").catch(() => text(shellInside)), "ok");
    const shellOutside = await shell("printf blocked > ../bash-outside.txt");
    assert.match(text(shellOutside), /denied|read-only file system/i);
    await assert.rejects(readFile(join(root, "bash-outside.txt")), { code: "ENOENT" });
  }

  for (const result of [await get(child, join(blocked, "sample.txt")), await put(child, join(blocked, "new.txt"))]) {
    assert.match(text(result), /禁访区域/);
    assert.ok(result.isError);
  }
  await assert.rejects(readFile(join(blocked, "new.txt")), { code: "ENOENT" });
  assert.match(text(await put(child, "escalation.txt", { sandbox_permissions: "danger-full-access", justification: "fixture" })), /不允许逐次提权/);

  // Simulate a lower-priority tool policy asking for approval: a child must
  // return deny before the host's answerers are entered.
  const offAsk = ctx.on("tools/pre-execute", (_exec, _next) => Promise.resolve({ kind: "ask", reason: "fixture" }));
  assert.match(text(await put(child, "must-not-run.txt")), /子会话无法转人工审批/);
  offAsk();
  await assert.rejects(readFile(join(workspace, "must-not-run.txt")), { code: "ENOENT" });

  ctx.permissionPresets.set(child.session, "danger-full-access");
  const changedBeforeRepair = ctx.tools.checkGuards({ name: "write", arguments: {}, agent: child });
  assert.match(changedBeforeRepair?.reason ?? "", /超过委派上限/);
  await Promise.resolve();
  assert.equal(ctx.permissionPresets.current(child.session), "workspace-write");

  ctx.permissionPresets.set(parent.session, "read-only");
  const reader = await makeChild(parent);
  assert.equal(ctx.sandboxPolicy.resolve({ session: reader.session }).mode, "read-only");
  assert.match(text(await put(reader, "reader.txt")), /read-only/);
  const grandchild = await makeChild(reader);
  assert.equal(ctx.sandboxPolicy.resolve({ session: grandchild.session }).mode, "read-only");
  const restored = await create({ origin: "subagent", parentSession: parent.id, delegationDepth: 1 }, session => {
    session.append([["sandbox/mode", { mode: "read-only", source: "delegation" }],
      ["sandbox/mode", { mode: "danger-full-access" }]]);
  }, "resume");
  assert.equal(ctx.sandboxPolicy.resolve({ session: restored.session }).mode, "read-only");

  assert.equal(ctx.permissionPresets.current(parent.session), "read-only");
  ctx.permissionPresets.set(parent.session, "sandbox-open");
  const view = await ctx.sessionQuery.observeSession(parent.id, { projectionMode: "none" });
  const seed = view.events;
  view[Symbol.dispose]();
  const forkedChild = await create({ ...childSessionMeta(parent, 1), isSeeded: true }, session => {
    appendDelegatedPolicyOverrides(session, captureDelegatedPolicyOverrides(parent));
  }, "startup", { seed, inheritedEventCount: seed.length });
  assert.equal(ctx.permissionPresets.current(forkedChild.session), "workspace-write");

  const oldFork = await create({ parentSession: parent.id });
  ctx.permissionPresets.set(oldFork.session, "danger-full-access");
  await Promise.resolve();
  assert.equal(ctx.permissionPresets.current(oldFork.session), "danger-full-access");
  assert.equal(ctx.permissionPresets.current(parent.session), "sandbox-open");

  // No model route on this fixture: the real pre-execute pipeline must handle a fault, not silently run.
  const primary = { name: '禁访区域一', paths: [blocked], primary: true, enabled: true };
  const config = { groupApi: 1, denyZones: [primary], trustedZones: [], zones: [], policies: { other: 'review-deny' } };
  const initialSettings = await post();
  assert.equal(initialSettings.groupApi, 1);
  assert.deepEqual(initialSettings.value.denyZones, [primary]);
  assert.equal(initialSettings.value.zones[0].enabled, true);
  assert.equal((await post({ ...config, groupApi: undefined })).ok, false);
  assert.equal((await post({ ...config, denyRegions: [] })).ok, false);
  assert.equal((await post({ ...config, denyZones: [] })).ok, false);
  assert.equal((await post({ ...config, denyZones: [{...primary, enabled:false}] })).ok, false);
  assert.equal((await post({ ...config, trustedZones: [{name:'误传', paths:[workspace]}] })).ok, false);
  assert.deepEqual(initialSettings.value.trustedZones, []);
  assert.ok(initialSettings.guide.checks.length > 0);
  assert.deepEqual(initialSettings.guide.examples.map(x => [x.strict, x.standard]), [
    ['read-only','read-only'], ['allow','allow'], ['deny','deny'], ['review','allow'],
  ]);
  assert.equal((await post()).value.policies.mode, 'strict');
  assert.equal((await post({ ...config, policies: { other: 'review-deny', mode: 'invalid' } })).ok, false);
  assert.equal((await post({ ...config, policies: { other: 'review-deny', mode: 'standard' } })).value.policies.mode, 'standard');
  assert.equal((await post(config)).value.policies.mode, 'standard');
  config.policies.mode = 'strict';
  const stale = (await post()).revision;
  config.zones.push({ name: '工作区示例', paths: [workspace], policy: 'allow', enabled: true });
  assert.equal((await post(config)).ok, true);
  assert.equal((await post({ ...config, revision: stale })).ok, false);
  assert.ok(!(await put(child, 'allowed-zone.txt')).isError);
  config.zones.push({ name: '重叠', paths: [workspace], policy: 'read-only', enabled: true });
  assert.equal((await post(config)).ok, true);
  assert.match(text(await put(child, 'blocked-zone.txt')), /委派权限/);
  assert.equal((await post({ denyRegions: [], readOnlyRegions: [], policies: { zone: 'allow', other: 'allow' } })).ok, false);
  await assert.rejects(readFile(join(workspace, 'blocked-zone.txt')), { code: 'ENOENT' });
  const beforeTrust = (await post()).revision;
  const trustedZones = [{ name: '信任项目', paths: [workspace], enabled: true }];
  assert.equal((await post({ ...config, trustedZones })).ok, true);
  assert.deepEqual((await post()).value.trustedZones, trustedZones);
  assert.equal((await post({ ...config, trustedZones: [], revision: beforeTrust })).ok, false);
  assert.equal((await post({ ...config, trustedZones: undefined })).ok, false);
  assert.ok(!(await put(parent, 'trusted.txt')).isError);
  assert.ok((await put(parent, join(blocked, 'forbidden.txt'))).isError);
  assert.match(text(await put(child, 'delegated.txt')), /委派权限/);
  const extra = {name:'临时禁访', paths:[join(workspace,'trusted.txt')], enabled:true};
  config.denyZones.push(extra);
  config.trustedZones = [{...trustedZones[0], enabled:false}];
  const saved = await post(config);
  assert.equal(saved.groupApi, 1);
  for (const key of ['denyZones','zones','trustedZones']) assert.deepEqual(saved.value[key], config[key]);
  assert.ok((await put(parent, 'disabled-trust.txt')).isError);
  for (const who of [parent, child]) assert.ok((await get(who, 'trusted.txt')).isError);
  extra.enabled = false;
  config.zones[1].enabled = false;
  assert.equal((await post(config)).ok, true);
  assert.equal((await post({ ...config, revision:saved.revision })).ok, false);
  for (const who of [parent, child]) {
    assert.equal(text(await get(who, 'trusted.txt')).includes('ok'), true);
    assert.ok(!(await put(who, 'disabled-limit.txt')).isError);
  }
  assert.equal((await post({action:'session', sessionId:parent.id, name:''})).ok, true);
  const disk = JSON.parse(await readFile(join(root, 'sandbox-gate.json'), 'utf8'));
  assert.deepEqual(disk.denyRegions, [blocked]);
  assert.deepEqual(disk.trustedZones[0].paths, []);
  assert.deepEqual(disk.zones[1].paths, []);
  const recovered = (await post()).value;
  for (const key of ['denyZones','zones','trustedZones']) assert.deepEqual(recovered[key], config[key]);
  config.zones[1].enabled = true;
  config.trustedZones = [];
  assert.equal((await post({ ...config, trustedZones: [] })).ok, true);
  assert.ok((await put(parent, 'untrusted.txt')).isError);
  config.zones = [];
  assert.equal((await post(config)).ok, true);
  const target = join(root, 'reviewed.txt');
  assert.match(text(await put(parent, target)), /审核故障/);
  await assert.rejects(readFile(target), { code: 'ENOENT' });
  config.policies.other = 'review';
  assert.equal((await post(config)).ok, true);
  const request = { action: 'session', sessionId: parent.id };
  const [preset] = (await post(request)).options;
  assert.equal((await post({ ...request, ...preset })).selected.review.unattended, true);
  assert.match(text(await put(parent, target)), /审核故障/);
  assert.equal((await post({ ...request, name: '' })).selected.review.unattended, false);
  const messages = [];
  parent.inject = msg => messages.push(msg);
  let outcome = 'rejected', note;
  const stop = ctx.on('approval/request', async req => {
    note = { action: 'annotation', sessionId: parent.id, toolName: req.toolName, reason: req.reason,
      callId: req.callId, outcome, text: '只处理此次测试' };
    assert.equal((await post({ ...note, sessionId: child.id })).ok, false);
    assert.equal((await post(note)).ok, true);
    return outcome;
  });
  parent.session.append([['turn/start', { turn: 1 }]]);
  const rejected = await put(parent, target);
  assert.ok(rejected.isError);
  assert.ok(note, text(rejected));
  assert.equal(messages.length, 1);
  assert.match(messages[0].content[0].text, /拒绝.*只处理此次测试/);
  assert.equal((await post(note)).ok, false);
  await assert.rejects(readFile(target), { code: 'ENOENT' });
  outcome = 'allowed-once';
  assert.ok(!(await put(parent, target)).isError);
  assert.match(messages[1].content[0].text, /仅允许一次/);
  assert.equal(await readFile(target, 'utf8'), 'ok');
  stop();
  parent.session.append([['turn/end', { turn: 1, reason: { kind: 'stop' } }]]);
  await gate.dispose();
  assert.deepEqual(ctx.permissionPresets.catalog(), before);
  assert.equal(ctx.permissionPresets.current(existing.session), "read-only");
  const reloaded = await ctx.plugin(await import('../lib/index.js'));
  const recoveredRows = await history();
  assert.ok(recoveredRows.some(row => row.humanOutcome === 'allowed-once' && row.result === '工具成功'));
  assert.ok(recoveredRows.some(row => row.humanOutcome === 'rejected' && row.decision === '拒绝'));
  assert.equal(JSON.stringify(recoveredRows).includes('只处理此次测试'), false);
  await reloaded.dispose();
});
