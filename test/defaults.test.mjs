import test from 'node:test';
import assert from 'node:assert/strict';
import { __test as gate } from '../lib/index.js';

const mounts = () => [
  '1 0 0:1 / /mnt/d rw - 9p D:\\134 rw,aname=drvfs;path=D:',
  '2 0 0:2 / /mnt/c rw - drvfs C: rw',
  '3 0 0:3 / /mnt/e rw - 9p drvfs rw,aname=drvfs;path=E:',
  '4 0 0:4 / /mnt/f rw - 9p F: rw',
  '5 0 0:5 / /mnt/g rw - drvfs G: rw',
  '6 0 0:6 / /mnt/x rw - ext4 /dev/example rw',
  '7 0 0:7 / /mnt/y rw - 9p share rw',
  '8 0 0:8 / /mnt/wsl rw - drvfs share rw',
].join('\n');

test('默认限制区来自宿主，旧版自定义和主动清空的路径不变', () => {
  assert.deepEqual(gate.defaultZonePaths('win32', '10'), ['C:/Windows', 'C:/Program Files', 'C:/Program Files (x86)']);
  assert.deepEqual(gate.defaultZonePaths('win32', '10', { SystemDrive: 'D:', SystemRoot: 'D:\\Win', ProgramFiles: 'E:/Apps', 'ProgramFiles(x86)': 'C:/' }),
    ['D:/Win', 'E:/Apps', 'D:/Program Files (x86)']);
  for (const kernel of ['6.1-microsoft-standard-WSL2', '4.4.0-Microsoft']) {
    assert.deepEqual(gate.defaultZonePaths('linux', kernel, {}, mounts), ['/mnt/c', '/mnt/d', '/mnt/e', '/mnt/f', '/mnt/g']);
    assert.deepEqual(gate.defaultZonePaths('linux', kernel, {}, () => ''), []);
    assert.deepEqual(gate.defaultZonePaths('linux', kernel, {}, () => { throw Error(); }), ['re:^/mnt/[A-Za-z](?:/|$)']);
  }
  assert.deepEqual(gate.defaultZonePaths('linux', '6.6-generic'), ['/etc', '/usr', '/bin', '/sbin', '/opt']);
  assert.deepEqual(gate.defaultZonePaths('darwin', '24'), ['/System', '/Library', '/Applications', '/usr', '/etc']);
  const defaults = gate.regions(gate.DEFAULT_POLICY);
  assert.equal(defaults.zones[0].policy, 'read-only');
  assert.equal(defaults.policies.other, 'review');
  assert.equal(gate.regions({ readOnlyRegions: ['/mnt/c'] }).zones[0].policy, 'review');
  for (const paths of [[], ['D:/my-project'], ['/mnt/c']]) {
    assert.deepEqual(gate.regions({ readOnlyRegions: paths }).zones[0].paths, paths);
  }
});

test('WSL 实挂 Windows 盘包括盘内工作区可读不可写，其余区域拒绝转人工', async () => {
  const service = new gate.SandboxGate({ permissionPresets: { current: () => gate.GATE_PRESET } },
    { ...gate.DEFAULT_POLICY, readOnlyRegions: gate.defaultZonePaths('linux', 'WSL2', {}, mounts) });
  let reviews = 0;
  service.review = async () => { reviews++; return { decision: 'deny' }; };
  const run = (name, file_path) => service.preExecute({ name, token: Symbol(), callId: file_path,
    signal: new AbortController().signal, agent: { session: { id: 'example', header: { cwd: '/mnt/c/project' } } },
    arguments: { file_path } }, async () => ({ kind: 'allow' }));
  for (const file of ['/mnt/c/project/file', '/mnt/d/data', '/mnt/e/file', '/mnt/f/data', '/mnt/g/file']) {
    assert.equal((await run('read', file)).kind, 'allow');
    assert.equal((await run('write', file)).kind, 'deny');
  }
  assert.equal(reviews, 0);
  assert.equal((await run('write', '/mnt/copy/file')).kind, 'ask');
  assert.equal(reviews, 1);
});

test('只回收本插件提供的选项，不动已有、后续替换的同名项或 auto', () => {
  const key = gate.GATE_PRESET;
  let changes = 0;
  const host = { presets: { original: {} }, get names() { return [...Object.keys(this.presets), 'auto']; },
    emitCatalogChanged() { changes++; } };
  const off = gate.offerGatePreset(host);
  assert.deepEqual(host.names, ['original', key, 'auto']);
  gate.offerGatePreset(host)();
  assert.equal(host.presets[key].approval, 'ask');
  off(); off();
  assert.deepEqual(host.names, ['original', 'auto']);
  assert.equal(changes, 2);
  const release = gate.offerGatePreset(host);
  const custom = { sandbox: 'workspace-write', approval: 'ask' };
  host.presets[key] = custom;
  release(); gate.offerGatePreset(host)();
  assert.equal(host.presets[key], custom);
});
