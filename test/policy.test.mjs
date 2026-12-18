import { homedir } from "node:os";
import assert from "node:assert/strict";
import { classifyCall, isUnder, textHitsPath, validateGuard } from "../lib/policy.js";

const DENY = ["~/vault", "~/secrets"];
const READ_ONLY = ["/mnt/c", "/mnt/d"];
const CWD = "/workspace/demo";

function call(name, args) {
  return { name, arguments: args };
}

function classify(name, args) {
  return classifyCall(call(name, args), { cwd: CWD, denyRegions: DENY, readOnlyRegions: READ_ONLY });
}

const has = (list, value) => list.includes(value);

// 1. 文件工具：禁访区域读写都硬命中
assert.equal(has(classify("read", { file_path: "~/vault/key" }).deny, `${homedir()}/vault/key`), true);
assert.equal(has(classify("write", { file_path: "~/vault/key" }).deny, `${homedir()}/vault/key`), true);

// 2. 只读区域：读放行，写进 readOnlyWrites
{
  const read = classify("read", { file_path: "/mnt/d/x" });
  assert.deepEqual(read.deny, []);
  assert.deepEqual(read.readOnlyWrites, []);
  assert.equal(read.targets.some((t) => t.path === "/mnt/d/x" && t.access === "read"), true);
  const write = classify("write", { file_path: "/mnt/d/x" });
  assert.deepEqual(write.deny, []);
  assert.equal(has(write.readOnlyWrites, "/mnt/d/x"), true);
}

// 3. 其余区域：读放行，写进 otherWrites
{
  assert.deepEqual(classify("read", { file_path: "/etc/passwd" }).otherWrites, []);
  assert.equal(has(classify("write", { file_path: "/etc/passwd" }).otherWrites, "/etc/passwd"), true);
}

// 4. 工作区写入：只记 writeTargets，不进门禁策略
{
  const hit = classify("write", { file_path: "/workspace/demo/x" });
  assert.equal(has(hit.writeTargets, "/workspace/demo/x"), true);
  assert.deepEqual(hit.readOnlyWrites, []);
  assert.deepEqual(hit.otherWrites, []);
}

// 5. shell：读禁访 / echo 说明字符串 / 重定向写
assert.equal(has(classify("bash", { command: "cat ~/vault/key" }).deny, `${homedir()}/vault/key`), true);
assert.deepEqual(classify("bash", { command: "echo '=== ~/vault ==='" }).deny, []);
assert.equal(has(classify("bash", { command: "echo hi > ~/vault/x" }).deny, `${homedir()}/vault/x`), true);

// 6. cp：源读、目标写；只读区域的写被识别
{
  const hit = classify("bash", { command: "cp /tmp/x /mnt/d/y" });
  assert.equal(has(hit.readOnlyWrites, "/mnt/d/y"), true);
  assert.equal(hit.targets.some((t) => t.path === "/tmp/x" && t.access === "read"), true);
}

// 7. cat / ls 读只读区域不产生写
assert.deepEqual(classify("bash", { command: "cat /mnt/d/y" }).readOnlyWrites, []);
assert.deepEqual(classify("bash", { command: "ls /mnt/d" }).readOnlyWrites, []);

// 8. workdir 解析：touch foo 在 /mnt/d 下应落到 /mnt/d/foo
{
  const hit = classify("bash", { command: "touch foo", workdir: "/mnt/d" });
  assert.equal(has(hit.readOnlyWrites, "/mnt/d/foo"), true);
}

// 9. workdir 本身在禁访区域：直接命中
assert.equal(has(classify("bash", { command: "ls", workdir: "~/vault" }).deny, `${homedir()}/vault`), true);

// 10. mv：源和目标都算写
{
  const hit = classify("bash", { command: "mv /mnt/d/a /tmp/b" });
  assert.equal(has(hit.readOnlyWrites, "/mnt/d/a"), true);
  assert.equal(has(hit.otherWrites, "/tmp/b"), true);
}

// 11. git 写子命令：相对路径按 workdir 落点
{
  const hit = classify("bash", { command: "git -C /mnt/d/repo add file" });
  assert.equal(has(hit.readOnlyWrites, "/mnt/d/repo"), true);
}

// 12. sh -c 内层命令递归分析
assert.equal(has(classify("bash", { command: "sh -c 'cat ~/vault/key'" }).deny, `${homedir()}/vault/key`), true);

// 13. bwrap 诊断：~/vault 只出现在 echo 说明字符串里，不应硬命中
{
  const command =
    "bwrap --ro-bind / / --tmpfs /tmp/maskprobe --dev /dev --proc /proc -- /bin/sh -c 'echo \"=== tmpfs 遮罩下读 ~/vault 的表现 ===\"; cat /tmp/maskprobe/secret 2>&1'";
  assert.deepEqual(classify("bash", { command }).deny, []);
}

// 14. Python 代码字符串里的只读区域写：兜底按写处理
{
  const hit = classify("bash", { command: "python3 -c \"open('/mnt/d/x','w').write('x')\"" });
  assert.equal(has(hit.readOnlyWrites, "/mnt/d/x"), true);
}

// 15. 同一路径同时落在禁访/只读：禁访优先
{
  const hit = classifyCall(
    call("read", { file_path: "/mnt/d/secret" }),
    { cwd: CWD, denyRegions: ["/mnt/d/secret"], readOnlyRegions: ["/mnt/d"] },
  );
  assert.equal(has(hit.deny, "/mnt/d/secret"), true);
  assert.deepEqual(hit.readOnlyWrites, []);
}

// 16. 路径边界：/mnt/c2 不命中 /mnt/c
assert.equal(textHitsPath("cp foo /mnt/c.bak", "/mnt/c"), false);
assert.equal(textHitsPath("cp foo /mnt/c/ok", "/mnt/c"), true);
assert.equal(isUnder(`${homedir()}/vault`, "~/vault"), true);
assert.equal(isUnder(`${homedir()}/vault2`, "~/vault"), false);

// 17. re: 正则守卫：禁访区域可用正则表达
{
  const hit = classifyCall(
    call("read", { file_path: "/mnt/d/tmp/x" }),
    { cwd: CWD, denyRegions: ["re:^/mnt/d"], readOnlyRegions: [] },
  );
  assert.equal(has(hit.deny, "/mnt/d/tmp/x"), true);
}

// 18. 补集正则：禁 /mnt/d，但放行其中单个仓库（字面清单做不到——
//     deny 一旦命中就直接返回，readOnly 无法为它开例外）
{
  const REPO = "/mnt/d/example/projects/demo";
  const denyRegions = ["re:^/mnt/d(?:/(?!example/projects/demo(?:/|$))|$)"];
  const gate = (name, args) =>
    classifyCall(call(name, args), { cwd: CWD, denyRegions, readOnlyRegions: [] });
  // /mnt/d 根与其下其它路径：禁读写
  assert.equal(has(gate("read", { file_path: "/mnt/d" }).deny, "/mnt/d"), true);
  assert.equal(has(gate("write", { file_path: "/mnt/d/tmp/x" }).deny, "/mnt/d/tmp/x"), true);
  assert.equal(has(gate("read", { file_path: "/mnt/d/example/other" }).deny, "/mnt/d/example/other"), true);
  // 洞口：不进门禁清单，落到其余区域（不是自动放行，按 policies.other 走）
  const root = gate("read", { file_path: REPO });
  assert.deepEqual(root.deny, []);
  assert.equal(root.targets.some((t) => t.region === "other"), true);
  const inside = gate("write", { file_path: `${REPO}/TODO.md` });
  assert.deepEqual(inside.deny, []);
  assert.equal(has(inside.otherWrites, `${REPO}/TODO.md`), true);
}

// 19. 正则用在只读区域：读放行，写进 readOnlyWrites
{
  const hit = classifyCall(
    call("write", { file_path: "/mnt/c/proj/x" }),
    { cwd: CWD, denyRegions: [], readOnlyRegions: ["re:^/mnt/c/proj"] },
  );
  assert.deepEqual(hit.deny, []);
  assert.equal(has(hit.readOnlyWrites, "/mnt/c/proj/x"), true);
}

// 20. 非法正则：运行时不抛错、按不匹配处理；validateGuard 在保存前拦住
{
  const hit = classifyCall(
    call("read", { file_path: "/mnt/d/x" }),
    { cwd: CWD, denyRegions: ["re:^(unclosed"], readOnlyRegions: [] },
  );
  assert.deepEqual(hit.deny, []);
  assert.equal(typeof validateGuard("re:^(unclosed"), "string");
  assert.equal(validateGuard("re:^/mnt/d"), null);
  assert.equal(validateGuard("/mnt/d"), null);
  assert.equal(validateGuard("re:"), "re: 之后缺少正则内容");
}

// 21. 正则不带锚点是子串语义，带 ^ 才按绝对路径开头
{
  const loose = classifyCall(call("read", { file_path: "/mnt/d/x" }), {
    cwd: CWD, denyRegions: ["re:tmp"], readOnlyRegions: [],
  });
  assert.deepEqual(loose.deny, []);
  const hit = classifyCall(call("read", { file_path: "/mnt/d/tmp/x" }), {
    cwd: CWD, denyRegions: ["re:tmp"], readOnlyRegions: [],
  });
  assert.equal(has(hit.deny, "/mnt/d/tmp/x"), true);
}

// 22. 正则不展开 ~：匹配的是展开后的绝对路径
{
  const hit = classifyCall(call("read", { file_path: "~/vault/key" }), {
    cwd: CWD, denyRegions: ["re:^~/vault"], readOnlyRegions: [],
  });
  assert.deepEqual(hit.deny, []);
}

// 23. shell 兜底：正则守卫下，代码字符串里的只读路径仍按写处理
{
  const hit = classifyCall(
    call("bash", { command: "python3 -c \"open('/mnt/d/x','w')\"" }),
    { cwd: CWD, denyRegions: [], readOnlyRegions: ["re:^/mnt/d"] },
  );
  assert.equal(has(hit.readOnlyWrites, "/mnt/d/x"), true);
}

console.log("policy tests: 23 scenarios passed");
