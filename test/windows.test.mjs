import test from 'node:test';
import assert from 'node:assert/strict';
import { registerHooks } from 'node:module';
import { win32 } from 'node:path';
import { __test as gate } from '../lib/index.js';

// 只为这次策略模块加载替换路径实现，不改进程平台或其它模块。
const url = new URL('../lib/policy.js?win32', import.meta.url).href;
const hook = registerHooks({
  resolve(specifier, context, next) {
    if (context.parentURL === url && specifier === 'node:path') {
      return { url: 'node:path/win32', shortCircuit: true };
    }
    return next(specifier, context);
  },
});
const { classifyCall, normalizeTarget, textHitsPath } = await import(url).finally(() => hook.deregister());
const cwd = 'D:/Work/Repo/';
const zones = ['C:/', 'D:/'].map(path => ({ name: path, paths: [path], policy: 'read-only' }));
const write = (file_path, rules = {}) => classifyCall({ name: 'write', arguments: { file_path } }, { cwd, ...rules }).targets[0];

test('Windows 默认只读系统和程序目录，不覆盖用户目录或整个项目盘', () => {
  const rules = { zones: [{ name: '限制区域一', paths: gate.defaultZonePaths('win32', '10'), policy: 'read-only' }] };
  for (const file of ['c:/WINDOWS/test', 'C:\\Program Files\\app', 'C:/Program Files (x86)/app']) {
    assert.equal(write(file, rules).region, 'readOnly');
  }
  for (const file of ['C:/Users/Example/a', 'C:/Windows-old/test', 'D:/other']) assert.equal(write(file, rules).region, 'other');
  assert.equal(write('D:/Work/Repo/file', rules).region, 'workspace');
});

test('Windows 盘根保留分隔符，显式限制优先于工作区且不跨盘', () => {
  for (const path of ['C:/', 'c:\\Windows/file', 'D:\\', 'd:/work/REPO/a', 'file', '\\temp\\a']) {
    const target = write(path, { zones });
    assert.equal(target.path, win32.resolve(cwd, path));
    assert.equal(target.region, 'readOnly');
    assert.deepEqual(target.zones.map(zone => zone.name), [target.path[0].toUpperCase() + ':/']);
  }
  assert.equal(write('E:/file', { zones }).region, 'other');
});

test('Windows 工作区及禁访目录忽略大小写和尾斜杠，仍按目录边界匹配', () => {
  assert.equal(normalizeTarget('D:/Work/Repo/', cwd), 'D:\\Work\\Repo');
  for (const path of ['d:\\WORK/repo', '.\\sub/file', 'D:/work/REPO/a']) assert.equal(write(path).region, 'workspace');
  for (const path of ['../a', 'd:/work/Repo2', 'C:/Work/Repo']) assert.equal(write(path).region, 'other');
  assert.equal(write('private/file', { denyRegions: ['d:/WORK/repo/PRIVATE/'], zones }).region, 'deny');
});

test('Windows shell 盘根匹配支持混合分隔符且保留读写区别', () => {
  const shell = command => classifyCall({ name: 'pwsh', arguments: { command } }, { cwd, zones });
  assert.equal(textHitsPath('cmd c:\\temp\\a', 'C:/'), true);
  assert.equal(textHitsPath('cmd C:/temp2/a', 'c:\\temp\\'), false);
  assert.deepEqual(shell('echo c:\\temp\\a').readOnlyWrites, []);
  assert.deepEqual(shell('cat c:\\temp\\a').readOnlyWrites, []);
  assert.deepEqual(shell('echo test > c:\\temp\\a').readOnlyWrites, ['c:\\temp\\a']);
});
