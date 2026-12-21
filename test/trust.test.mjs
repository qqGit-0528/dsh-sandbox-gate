import test from 'node:test';
import assert from 'node:assert/strict';
import { classifyCall, writeRules, STRICT_CHECKS } from '../lib/policy.js';

const policy = {
  cwd: '/mnt/d/app', denyRegions: ['/mnt/d/app/private'],
  trustedZones: [{ name: '开发', paths: ['/mnt/d/app'] }, { name: '输出', paths: ['re:^/mnt/d/app/out(?:/|$)'] }],
  zones: [{ name: '盘', paths: ['/mnt/d'], policy: 'read-only' }],
  policies: { zone: 'read-only', other: 'review' },
};
const hit = (name, args, config = policy) => classifyCall({ name, arguments: args }, config);
// 只传入命令字符串，不创建、移动、读取或执行任何样本。
const shell = command => hit('bash', { command });
const rules = (result, mode = 'strict') => writeRules(result, policy, { mode }).map(r => r.policy);

test('禁访优先；信任可覆盖父组和工作区，路径边界及多组命中可追溯', () => {
  for (const name of ['read', 'write', 'edit']) {
    assert.deepEqual(hit(name, { file_path: 'private/k' }).deny, ['/mnt/d/app/private/k']);
    assert.equal(hit(name, { file_path: '../app-old/k' }).targets[0].region, 'readOnly');
  }
  const result = hit('edit', { file_path: 'src/../out/a' });
  assert.deepEqual(result.targets[0], { path: '/mnt/d/app/out/a', access: 'write', region: 'trusted',
    zones: [{ name: '开发', policy: 'allow' }, { name: '输出', policy: 'allow' }] });
  assert.deepEqual(rules(result), ['allow', 'allow']);
  assert.deepEqual(rules(hit('write', { file_path: 'file' }, { ...policy, zones: undefined, readOnlyRegions: ['/mnt/d'] })), ['allow']);
});

test('一次调用逐目标核对：读源、移动两端、跨区补丁和信任区外的输出', () => {
  assert.deepEqual(rules(shell('cp /mnt/d/source /mnt/d/app/a')), ['allow']);
  assert.deepEqual(rules(shell('mv /mnt/d/app/a /mnt/d/b')), ['allow', 'read-only']);
  assert.deepEqual(rules(shell('mv --target-directory=/mnt/d/b /mnt/d/app/a')), ['read-only', 'allow']);
  assert.deepEqual(rules(shell('cp -t/mnt/d/app /mnt/d/source')), ['allow']);
  assert.deepEqual(rules(shell('touch /mnt/d/app/a /elsewhere/b')), ['allow', 'review']);
  assert.deepEqual(rules(hit('apply_patch', {input:'*** Update File: /mnt/d/b\n*** Move to: /mnt/d/app/a'})), ['read-only', 'allow']);
});

test('shell 兜底不能用信任路径掩盖同一盘符下未解析的只读或禁访目标', () => {
  assert.deepEqual(rules(shell('tool /mnt/d/app/a --custom=/mnt/d/file')), ['allow', 'read-only']);
  assert.deepEqual(shell('tool /mnt/d/app/a --custom=/mnt/d/app/private/x').deny, ['/mnt/d/app/private/x']);
  assert.deepEqual(rules(shell('tool /mnt/d/app/a --out=/elsewhere/file')), ['allow', 'review']);
  assert.deepEqual(rules(shell('echo /mnt/d/description; touch /mnt/d/app/file')), ['allow']);
  assert.deepEqual(rules(shell('cat /mnt/d/file')), []);
});

test('严格检查目录逐项回放：严格额外审核，标准不增加未知写入限制', () => {
  assert.equal(STRICT_CHECKS.length, 5);
  for (const {title, detail, example} of STRICT_CHECKS) {
    assert.ok(title && detail && example);
    const result = shell(example);
    assert.equal(result.uncertainWrite, true, example);
    assert.deepEqual(rules(result), [...rules(result, 'standard'), 'review'], example);
  }
  const mixed = shell('python tools/check.py > /mnt/d/app/log');
  assert.deepEqual(rules(mixed), ['allow', 'review']);
  assert.deepEqual(rules(mixed, 'standard'), ['allow']);
  assert.deepEqual(rules(shell('python tools/check.py > /mnt/d/log'), 'standard'), ['read-only']);
  assert.equal(shell('python --version').uncertainWrite, false);
});

test('未显式传入信任区域时，原限制不变，传给 writeRules 的策略不能补授信任', () => {
  const {cwd, denyRegions, zones} = policy;
  for (const trustedZones of [undefined, []]) {
    const result = hit('write', { file_path: 'out/a' }, {cwd, denyRegions, zones, trustedZones});
    assert.deepEqual(rules(result), ['read-only']);
  }
});
