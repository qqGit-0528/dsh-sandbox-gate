import test from 'node:test';
import assert from 'node:assert/strict';
import { __test } from '../lib/index.js';
import { writeRules } from '../lib/policy.js';

const base = { denyRegions: ['/demo/private'], zones: [
  { name: '项目', paths: ['/demo'], policy: 'allow' },
  { name: '归档', paths: ['re:^/demo/archive(?:/|$)'], policy: 'read-only' },
  { name: '外部', paths: ['/external'], policy: 'review-deny' },
], policies: { other: 'review' } };
const session = { id: 'unit', header: { cwd: '/demo' }, requestHeader: () => ({ config: { provider: 'test', model: 'fixture' } }),
  snapshotEvents: () => [{ type: 'user/message', data: { source: { kind: 'user' }, content: [{ type: 'text', text: 'test' }] } }] };
function run(name, args, policy = base, capture = () => {}) {
  const gate = new __test.SandboxGate({ permissionPresets: { current: () => 'sandbox-open' }, llm: {
    async *stream(req) {
      capture(req.messages[0].content[0].text);
      yield { type: 'text-delta', index: 0, text: '{"decision":"deny"}' };
      yield { type: 'finish', reason: { kind: 'stop' } };
    },
  } }, policy);
  return gate.preExecute({ name, arguments: args, agent: { session }, signal: new AbortController().signal }, () => ({ kind: 'allow' }));
}

test('旧限制区域原样迁移，零组保留工作区和其余区域', async () => {
  const old = __test.regions({ readOnlyRegions: ['/data'], policies: { zone: 'review-deny', other: 'allow' } });
  assert.deepEqual(old.zones, [{ name: '限制区域一', paths: ['/data'], policy: 'review-deny', enabled: true }]);
  const none = { ...base, zones: [] };
  assert.equal((await run('write', { file_path: 'archive/a' }, none)).kind, 'allow');
  assert.equal((await run('write', { file_path: '/external/a' }, none)).kind, 'ask');
});
test('信任分组拒绝跨组重名、相对路径、错误格式和超过上限的配置', () => {
  const group = { name: '例外', paths: ['~/app', 're:^/data/'] };
  assert.deepEqual(__test.regions({ ...base, trustedZones: [group] }).trustedZones, [{ ...group, enabled: true }]);
  for (const trustedZones of [null, [group, group], [{ ...group, name: '项目' }], [{ ...group, paths: ['.'] }],
    [{ ...group, paths: ['re:('] }], [{ ...group, policy: 'read-only' }], Array.from({length:33}, (_,i)=>({...group,name:`组${i}`}))]) {
    assert.throws(() => __test.regions({ ...base, trustedZones }));
  }
});
test('禁止重名、无效正则和未知策略', () => {
  for (const z of [base.zones[0], { name: 'bad', paths: ['re:('], policy: 'allow' }, { name: 'bad', paths: [], policy: 'invalid' }]) {
    assert.throws(() => __test.regions({ ...base, zones: [...base.zones, z] }));
  }
});
test('禁访首组迁移避开旧组名，允许改名和清空，但不允许关闭、移位或移除', () => {
  const old = __test.regions({ ...base, trustedZones: [{ name: '禁访区域一', paths: ['/app'] }] });
  assert.deepEqual(old.denyZones, [{ name: '禁访区域2', paths: base.denyRegions, enabled: true, primary: true }]);
  assert.ok([...old.zones, ...old.trustedZones].every(z => z.enabled));
  const fixed = { name: '保密', paths: [], enabled: true, primary: true };
  const extra = { name: '临时', paths: ['/temp'], enabled: false };
  const config = { denyZones: [fixed, extra], trustedZones: [], zones: [], policies: base.policies };
  assert.deepEqual(__test.regions(config).denyRegions, []);
  for (const denyZones of [[], [extra], [extra, fixed], [{...fixed, enabled:false}], [fixed, {...extra,primary:true}],
    [fixed,{...extra, enabled:1}], [fixed,{...extra,enabled:undefined}], [fixed,{...extra,paths:['re:(']}],
    [fixed, ...Array.from({length:32}, (_,i)=>({...extra, name:`组${i}`}))]]) {
    assert.throws(() => __test.regions({ ...config, denyZones }));
  }
  for (const field of ['zones','trustedZones']) {
    for (const enabled of [null,'false', 0, undefined]) {
      const z = { ...extra, paths: ['/demo'], enabled, ...(field === 'zones' ? {policy:'allow'} : {}) };
      assert.throws(() => __test.regions({ ...config, [field]:[z] }));
    }
  }
});
test('禁用后逐层回退，/gate 展示路径和实际开关，shell 不再补扫已停用的限制', async () => {
  const path = '/demo/data';
  const group = name => ({ name, paths:[path], enabled:true });
  const config = { denyZones:[{ name:'主组', paths:[], enabled:true, primary:true },group('临时禁访')],
    trustedZones:[group('临时信任')], zones:[{...group('临时限制'),policy:'read-only'}], policies:base.policies };
  const put = async () => (await run('write', {file_path:path}, config)).kind;
  assert.equal(await put(), 'deny');
  config.denyZones[1].enabled = false;
  assert.equal(await put(), 'allow');
  config.trustedZones[0].enabled = false;
  assert.equal(await put(), 'deny');
  config.zones[0].enabled = false;
  assert.equal(await put(), 'allow');
  assert.equal((await run('bash', {command:`echo ok > ${path}`}, config)).kind, 'allow');
  const gate = new __test.SandboxGate({permissionPresets:{names:[]}}, config);
  for (const action of ['status','paths']) {
    const {text} = gate.command(undefined, action);
    assert.match(text, /主组 · 禁访（固定） · 已启用/);
    assert.equal(text.match(/已禁用/g).length, 3);
    assert.ok(text.includes(path));
  }
});
test('重叠与顺序无关；显式规则优先于工作区；禁止跨区移动', async () => {
  for (const zones of [base.zones, [...base.zones].reverse()]) {
    const policy = { ...base, zones };
    assert.equal((await run('read', { file_path: 'private/a' }, policy)).kind, 'deny');
    assert.equal((await run('write', { file_path: 'archive/a' }, policy)).kind, 'deny');
    assert.equal((await run('write', { file_path: 'normal' }, policy)).kind, 'allow');
    assert.equal((await run('bash', { command: 'mv /demo/archive/a /demo/a' }, policy)).kind, 'deny');
    const input = '*** Begin Patch\n*** Add File: normal\n+x\n*** Update File: src\n*** Move to: archive/y\n*** End Patch';
    assert.equal((await run('apply_patch', { input }, policy)).kind, 'deny');
    assert.equal(writeRules(__test.classifyCall({ name: 'apply_patch', arguments: { input } }, { ...policy, cwd: '/demo' }), policy).length, 4);
  }
});
test('审核不发送无关的禁访清单、正则、区域名称', async () => {
  let payload;
  assert.equal((await run('write', { file_path: '/external/x' }, base, s => { payload = s; })).kind, 'deny');
  assert.match(payload, /external\/x/);
  assert.doesNotMatch(payload, /private|archive|归档|外部/);
});
