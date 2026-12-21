/**
 * 沙箱门禁的区域策略层。
 *
 * 区域按每个路径独立匹配：
 *   - denyRegions（禁访区域）：禁读写；
 *   - trustedZones（信任区域）：仅顶层显式传入，已识别的路径放行；
 *   - zones（限制区域）：读放行，写按命中的最严策略；
 *   - other（其余区域）：读放行，写按 other 策略。
 *
 * 工作区本身由官方 permission preset 负责，这里只把工作区路径标成
 * `workspace`，宿主层直接放行；如果同一路径同时落在禁访/信任/限制清单里，
 * 清单优先（例如工作区里再划一条禁访目录）。
 *
 * 清单里的每一行是一条**守卫**：默认按字面路径解释（`~` / `$HOME` 展开后做
 * “路径 + 前缀”判断）；以 `re:` 开头时，`re:` 之后的部分编译成正则，对展开
 * 后的绝对路径做 `test`。正则让“补集”可以被表达，例如一条
 * `re:^/mnt/d(?:/(?!example/projects/demo(?:/|$))|$)` 就能禁掉 /mnt/d 却放行其中的
 * 单个仓库——单靠字面清单做不到，因为 deny 命中后会直接返回，readOnly 无法
 * 为它开例外。
 *
 * 两种守卫都不解析符号链接，也不是内核边界；shell 部分额外做了一层轻量命令
 * 分析，用来判断一次调用是读还是写。不要把它当成完整的 shell 解析器：动态
 * 拼接、eval、脚本内部写文件都可能绕过。
 *
 * @module dsh-sandbox-gate/policy
 */
import { homedir } from "node:os";
import { isAbsolute, normalize, parse, resolve, sep } from "node:path";

const WINDOWS = sep === "\\";
const HOME = homedir();
const SHELL_TOOLS = new Set(["bash", "pwsh"]);
const READ_TOOLS = new Set(["read", "read_image", "glob", "grep"]);
const WRITE_TOOLS = new Set(["write", "edit", "apply_patch"]);

/** 展开 `~`、`$HOME`、`${HOME}`；其它值原样返回。 */
export function expandHome(value) {
  if (typeof value !== "string") return "";
  const trimmed = value.trim();
  if (trimmed === "~") return HOME;
  if (trimmed.startsWith("~/") || (WINDOWS && trimmed.startsWith("~\\"))) return HOME + trimmed.slice(1);
  return trimmed;
}

function stripTrailing(value) {
  // 盘根的分隔符不能去掉：C: 表示盘内当前目录，而非 C:\。
  if (WINDOWS) return value.endsWith(sep) && value !== parse(value).root ? value.slice(0, -1) : value;
  if (value.length > 1 && value.endsWith(sep)) return value.replace(/\/+$/u, "") || "/";
  return value;
}

/**
 * 把路径规范成绝对、无尾斜杠的形式；相对路径按 cwd 解析。
 *
 * @param value - 原始路径（可含 `~` / `$HOME`）。
 * @param cwd - 相对路径的基准目录。
 * @returns 规范化路径；空值返回 undefined。
 */
export function normalizeTarget(value, cwd) {
  if (typeof value !== "string" || value.trim() === "") return undefined;
  const expanded = expandHome(value)
    .replace(/\$\{HOME\}/gu, HOME)
    .replace(/\$HOME/gu, HOME);
  // Windows 的单斜杠根路径也要由工作目录补齐盘符。
  const absolute = !WINDOWS && isAbsolute(expanded) ? expanded : resolve(cwd ?? HOME, expanded);
  return stripTrailing(normalize(absolute));
}

function comparisonPath(value) {
  const path = stripTrailing(normalize(expandHome(value)));
  return WINDOWS ? path.toLowerCase() : path;
}

/** target 是否等于 root 或位于 root 之下（按路径边界，不解析符号链接）。 */
export function isUnder(target, root) {
  const p = comparisonPath(target);
  const r = comparisonPath(root);
  if (p === r) return true;
  return p.startsWith(r.endsWith(sep) ? r : r + sep);
}

/** 正则守卫的前缀；前缀之后的内容原样编译为 `RegExp`。 */
const REGEX_GUARD_PREFIX = "re:";

/**
 * 拆分一条守卫：`re:` 开头的是正则，其余按字面路径处理。
 *
 * @param guard - 清单里的原始条目。
 * @returns `{ kind: "regex", pattern }` 或 `{ kind: "literal", value }`；
 *   非字符串按空字面返回，由调用方过滤。
 */
export function parseGuard(guard) {
  if (typeof guard !== "string") return { kind: "literal", value: "" };
  const trimmed = guard.trim();
  if (trimmed.startsWith(REGEX_GUARD_PREFIX)) {
    return { kind: "regex", pattern: trimmed.slice(REGEX_GUARD_PREFIX.length) };
  }
  return { kind: "literal", value: trimmed };
}

/** 已编译正则的缓存：`pattern → RegExp`，编译失败存 `null` 避免重复报错。 */
const REGEX_GUARD_CACHE = new Map();
const REGEX_GUARD_WARNED = new Set();

/** 非法正则只警告一次，避免每次工具调用都刷日志。 */
function warnInvalidGuard(pattern, source) {
  if (REGEX_GUARD_WARNED.has(pattern)) return;
  REGEX_GUARD_WARNED.add(pattern);
  console.warn(`[dsh-sandbox-gate] 正则无法编译，已忽略: re:${pattern} (${source})`);
}

/**
 * 编译正则守卫，带缓存。
 *
 * 非法正则按“永不匹配”处理而不是抛错：配置文件被手改坏时，不能让一次语法
 * 错误把整个门禁变成异常源。保存路径另有 `validateGuard` 提前拦截。
 *
 * @param pattern - `re:` 之后的模式串。
 * @returns 编译后的 `RegExp`；非法或空模式返回 undefined。
 */
function compileGuard(pattern) {
  if (typeof pattern !== "string" || pattern === "") return undefined;
  if (REGEX_GUARD_CACHE.has(pattern)) {
    const cached = REGEX_GUARD_CACHE.get(pattern);
    return cached === null ? undefined : cached;
  }
  let compiled = null;
  try {
    // 固定 u 标志：不引入 g，保证 test 无状态、可重复调用。
    compiled = new RegExp(pattern, "u");
  } catch (error) {
    warnInvalidGuard(pattern, String(error?.message ?? error));
  }
  REGEX_GUARD_CACHE.set(pattern, compiled);
  return compiled ?? undefined;
}

/**
 * 校验一条守卫是否可用，供保存接口在落盘前拦截。
 *
 * @param guard - 清单里的原始条目。
 * @returns 可用时返回 null，否则返回人话错误说明。
 */
export function validateGuard(guard) {
  const parsed = parseGuard(guard);
  if (parsed.kind === "literal") {
    return parsed.value === "" ? "空路径" : null;
  }
  if (parsed.pattern === "") return "re: 之后缺少正则内容";
  try {
    new RegExp(parsed.pattern, "u");
    return null;
  } catch (error) {
    return String(error?.message ?? error);
  }
}

function escapeRegExp(value) {
  return value.replace(/[.*+?^${}()|[\]\\]/gu, "\\$&");
}

function windowsGuardIndex(text, candidate) {
  const token = stripTrailing(normalize(candidate));
  if (token === sep) return -1;
  const boundary = token.endsWith(sep) ? "" : "(?![\\w.-])";
  return text.replaceAll("/", sep).search(new RegExp(escapeRegExp(token) + boundary, "iu"));
}

/**
 * 在一段命令文本里查找约束路径的字面出现。
 *
 * 边界用 `(?![\\w.-])`：`/mnt/c` 不会误命中 `/mnt/c2` 或 `/mnt/c.bak`，
 * 但会命中 `/mnt/c/...`。同时检查展开后的绝对路径和原始 `~` 写法。
 */
export function textHitsPath(text, guard) {
  if (typeof text !== "string" || text === "") return false;
  const normalizedText = text
    .replace(/\$\{HOME\}/gu, HOME)
    .replace(/\$HOME/gu, HOME);
  const candidates = new Set();
  const expanded = expandHome(guard);
  if (expanded !== "") candidates.add(expanded);
  const trimmedGuard = typeof guard === "string" ? guard.trim() : "";
  if (trimmedGuard.startsWith("~")) candidates.add(trimmedGuard);
  for (const candidate of candidates) {
    if (WINDOWS) {
      if (windowsGuardIndex(normalizedText, candidate) >= 0) return true;
      continue;
    }
    const token = stripTrailing(candidate);
    if (token === "" || token === "/") continue;
    const pattern = new RegExp(`${escapeRegExp(token)}(?![\\w.-])`, "u");
    if (pattern.test(normalizedText)) return true;
  }
  return false;
}

/**
 * 建立“路径 → 区域”的解析器；字面根只规范化一次，正则只编译一次。
 *
 * @param cwd - 当前工作区，同时作为 `workspace` 区域的根与相对路径基准。
 * @param denyRegions - 禁访清单，元素是字面路径或 `re:` 正则。
 * @param readOnlyRegions - 只读清单，元素同上。
 * @returns `(value, base) => { path, region }`，`region` ∈ deny / trusted / readOnly / workspace / other。
 */
function makeResolver(cwd, denyRegions, readOnlyRegions, zones, trustedZones) {
  const compileList = (list) => {
    const literals = [];
    const regexes = [];
    for (const guard of Array.isArray(list) ? list : []) {
      const parsed = parseGuard(guard);
      if (parsed.kind === "regex") {
        const compiled = compileGuard(parsed.pattern);
        if (compiled !== undefined) regexes.push(compiled);
        continue;
      }
      const root = normalizeTarget(parsed.value, cwd);
      if (root !== undefined) literals.push(root);
    }
    return { literals, regexes };
  };
  const deny = compileList(denyRegions);
  const trusted = trustedZones?.map(({ name, paths }) => ({ name, guards: compileList(paths) }));
  const readOnly = compileList(readOnlyRegions);
  const groups = zones?.map(zone => ({ ...zone, guards: compileList(zone.paths) }));
  const workspace = normalizeTarget(cwd, cwd) ?? cwd;
  // 字面按路径边界前缀判断；正则对整个绝对路径做 test（不带锚点即子串语义）。
  const hits = (group, target) =>
    group.literals.some((root) => isUnder(target, root)) || group.regexes.some((regex) => regex.test(target));
  return (value, base = cwd) => {
    const target = normalizeTarget(value, base);
    if (target === undefined) return undefined;
    if (hits(deny, target)) return { path: target, region: "deny" };
    const trust = trusted?.filter(group => hits(group.guards, target));
    if (trust?.length) return { path: target, region: 'trusted', zones: trust.map(({ name }) => ({ name, policy: 'allow' })) };
    if (groups) {
      const matches = groups.filter(group => hits(group.guards, target));
      if (matches.length) return { path: target, region: 'readOnly', zones: matches.map(({name, policy}) => ({name, policy})) };
    }
    if (hits(readOnly, target)) return { path: target, region: "readOnly" };
    if (workspace !== undefined && isUnder(target, workspace)) return { path: target, region: "workspace" };
    return { path: target, region: "other" };
  };
}

/** 去掉 shell token 末尾常见的闭合标点。 */
function cleanShellPath(value) {
  return typeof value === "string" ? value.replace(/[),;]+$/u, "") : value;
}

/** 一个 token 看起来是不是路径（读命令/未知命令用）。 */
function isPathLike(value) {
  if (typeof value !== "string" || value === "" || value.startsWith("-")) return false;
  return (
    value.includes("/") ||
    (WINDOWS && value.includes("\\")) ||
    value.startsWith("~") ||
    value.startsWith("$HOME") ||
    value.startsWith("${HOME}") ||
    value === "." ||
    value === ".." ||
    value.startsWith("./") ||
    value.startsWith("../")
  );
}

/**
 * 轻量 shell 词法：保留 &、|、;、>、< 这些操作符，去掉引号。
 * token 形状 `{ value, quoted, operator?, separator? }`。
 */
function lexShell(command) {
  const tokens = [];
  let current = "";
  let quoted = false;
  let quote = null;
  const push = () => {
    if (current !== "") {
      tokens.push({ value: current, quoted });
      current = "";
      quoted = false;
    }
  };
  for (let i = 0; i < command.length; i += 1) {
    const c = command[i];
    if (quote !== null) {
      if (c === quote) quote = null;
      else {
        current += c;
        quoted = true;
      }
      continue;
    }
    if (c === "'" || c === '"') {
      quote = c;
      quoted = true;
      continue;
    }
    if (!WINDOWS && c === "\\") {
      if (i + 1 < command.length) {
        current += command[i + 1];
        i += 1;
      }
      continue;
    }
    if (c === ">" || c === "<") {
      push();
      if (command[i + 1] === "&") {
        tokens.push({ value: `${c}&`, quoted: false, operator: true });
        i += 1;
        continue;
      }
      let op = c;
      if (command[i + 1] === c) {
        op += c;
        i += 1;
      }
      tokens.push({ value: op, quoted: false, operator: true, offset: i });
      continue;
    }
    if (c === "&" && command[i + 1] === ">") {
      push();
      tokens.push({ value: ">", quoted: false, operator: true });
      i += 1;
      continue;
    }
    if (c === "|" || c === ";" || c === "&" || c === "\n") {
      push();
      tokens.push({ value: c, quoted: false, separator: true });
      continue;
    }
    if (/\s/u.test(c)) {
      push();
      continue;
    }
    current += c;
  }
  push();
  return tokens;
}

/** 按 ; | & 切简单命令。 */
function splitSegments(tokens) {
  const segments = [];
  let current = [];
  for (const token of tokens) {
    if (token.separator) {
      if (current.length > 0) segments.push(current);
      current = [];
    } else {
      current.push(token);
    }
  }
  if (current.length > 0) segments.push(current);
  return segments;
}

const WRITE_COMMANDS = new Set([
  "rm", "rmdir", "mkdir", "touch", "chmod", "chown", "truncate", "install", "tee",
]);
const READ_COMMANDS = new Set([
  "cat", "less", "more", "head", "tail", "ls", "stat", "file", "wc", "md5sum",
  "sha1sum", "sha256sum", "sha512sum", "diff", "cmp", "readlink", "realpath", "pwd",
  "test", "[", "true", "false", "basename", "dirname", "tree",
]);
const GIT_READ_SUBCOMMANDS = new Set([
  "status", "log", "diff", "show", "branch", "remote", "rev-parse", "ls-files",
  "blame", "grep", "describe", "tag", "fetch",
]);
const WRAPPER_COMMANDS = new Set([
  "sudo", "command", "builtin", "exec", "time", "nohup", "nice", "env",
]);

const INTERPRETER = /^(?:pythonw?(?:\d+(?:\.\d+)*)?|pypy\d*|py|node(?:js)?|ruby|php|perl)(?:\.exe)?$/iu;
const executableName = value => value.split(/[\\/]/u).pop();

// Only recognize unambiguous Python file mode. Never scan ahead through -c,
// -m, stdin or options that could consume the apparent script as a value.
function pythonEntry(cmd, args) {
  if (!/^py/i.test(cmd)) return -1;
  let i = 0;
  while (/^-[bBdEhiIOPqRsStuvVx]+$/.test(args[i]?.value)) i++;
  if (args[i]?.value === '--') i++;
  const path = args[i]?.value;
  return path && !path.startsWith('-') && !/[$`*?]/u.test(path) && /\.py[zw]?$/iu.test(path) ? i : -1;
}

function codeOption(cmd, value) {
  if (/^py/iu.test(cmd)) return /^-[a-zA-Z]*c$/u.test(value);
  if (/^php/iu.test(cmd)) return value === '-r';
  if (/^node/iu.test(cmd)) return ['-e', '-p', '-pe', '--eval', '--print'].includes(value);
  return /^-[a-zA-Z]*[eE]$/u.test(value);
}

// 源码不是相对路径。字面量用于命中更严格的区域，不能证明所有写入均已找到。
function codePaths(source) {
  return Array.from(source.matchAll(/(["'`])((?:\/|~\/|\$HOME\/|\$\{HOME\}\/|\.\.?\/)[^"'`\r\n]*)\1/gu), match => match[2]);
}

/** 提取当前解释器的标准输入正文，不扫描相邻命令的读参数。 */
function hereDoc(command, operator, delimiter) {
  if (!delimiter) return '';
  const start = command.indexOf('\n', operator.offset);
  if (start < 0) return '';
  const lines = command.slice(start + 1).split('\n');
  const end = lines.findIndex(line => line.trimEnd() === delimiter);
  return lines.slice(0, end < 0 ? lines.length : end).join('\n');
}

// 分析器返回实际命中的检查项，设置页从同一个目录读取说明。示例仅用于展示。
const checks = {
  interpreter: { title: '运行脚本或代码', detail: 'Python、Node 等可在运行时决定写到哪里。脚本放在信任区域也不代表输出都在那里。', example: 'python tools/check.py' },
  shell: { title: '运行 Shell 脚本', detail: '只看到脚本入口，无法直接分析脚本里的操作。', example: 'bash build.sh' },
  wrapper: { title: '无法拆出内部命令', detail: '使用 bwrap 时，未找到分隔参数和内部命令的双横线。', example: 'bwrap --ro-bind / / true' },
  nested: { title: '命令嵌套过深', detail: '连续进入四层内部命令时，不再继续展开。', example: 'bwrap -- bwrap -- bwrap -- bwrap -- true' },
  dynamic: { title: '写入路径要临时计算', detail: '已识别的写入路径中仍含变量或命令替换，无法确定最终位置。', example: 'echo ok > "$OUT"' },
};
export const STRICT_CHECKS = Object.freeze(Object.values(checks).map(item => Object.freeze(item)));

/**
 * 分析一条 shell 命令，返回候选读/写路径（原始写法，由调用方按 workdir 解析）。
 * 只追求“常见命令可判”，不追求完整 shell 语义。
 */
function analyzeShell(command, workdir, depth = 0, tokens = lexShell(command)) {
  if (depth > 3) return { reads: [], writes: [], uncertainty: checks.nested };
  let uncertainty;
  const reads = [];
  const writes = [];
  for (const segment of splitSegments(tokens)) {
    if (segment.length === 0) continue;

    // 重定向：> / >> 写，< 读；2>&1 这类不是路径。
    const consumed = new Set();
    for (let i = 0; i < segment.length; i += 1) {
      const value = segment[i].value;
      if (value === ">" || value === ">>") {
        const next = segment[i + 1];
        if (next && !next.operator && !next.separator) {
          writes.push(next.value);
          consumed.add(i + 1);
        }
        consumed.add(i);
      } else if (value === "<") {
        const next = segment[i + 1];
        if (next && !next.operator && !next.separator) {
          reads.push(next.value);
          consumed.add(i + 1);
        }
        consumed.add(i);
      } else if (value === ">&" || value === "<&") {
        consumed.add(i);
        if (segment[i + 1] !== undefined) consumed.add(i + 1);
      }
    }

    // 跳过 sudo/env/nice 等包装与前置赋值。
    let start = 0;
    while (start < segment.length) {
      const value = segment[start].value;
      if (/^[A-Za-z_][A-Za-z0-9_]*=/u.test(value)) {
        start += 1;
        continue;
      }
      if (!WRAPPER_COMMANDS.has(executableName(value))) break;
      start += 1;
      while (start < segment.length) {
        const next = segment[start].value;
        if (next.startsWith("-") || /^[A-Za-z_][A-Za-z0-9_]*=/u.test(next) || /^\d+$/u.test(next)) start += 1;
        else break;
      }
    }
    const rawCommand = segment[start]?.value ?? "";
    const base = executableName(rawCommand);
    const cmd = INTERPRETER.test(base) || ['sh', 'bash', 'zsh', 'bwrap'].includes(base) ? base : rawCommand;
    if (cmd === "") continue;
    const rest = segment.slice(start + 1).filter((_, index) => !consumed.has(start + 1 + index));
    const operands = rest.filter((token) => !token.value.startsWith("-")).map((token) => token.value);
    const has = (name) => rest.some((token) => token.value === name || token.value.startsWith(`${name}=`));

    const addReads = (values, options = {}) => {
      for (const value of values) {
        if (options.all || isPathLike(value)) reads.push(cleanShellPath(value));
      }
    };
    const addWrites = (values, options = {}) => {
      for (const value of values) {
        if (options.all || isPathLike(value)) writes.push(cleanShellPath(value));
      }
    };

    if (cmd === "echo" || cmd === "printf") continue;
    if (cmd === "cp" || cmd === 'mv') {
      const end = rest.findIndex(token => token.value === '--');
      const flags = end < 0 ? rest : rest.slice(0, end);
      const inline = flags.find(token => /^(?:--target-directory=|-t).+/u.test(token.value));
      if (inline) {
        addWrites([inline.value.replace(/^(?:--target-directory=|-t)/u, '')], { all: true });
        if (cmd === 'mv') addWrites(operands, { all: true });
        else addReads(operands, { all: true });
        continue;
      }
      if (cmd === 'mv') {
        addWrites(operands, { all: true });
        continue;
      }
      const targetIndex = flags.findIndex((token) => token.value === "-t" || token.value === "--target-directory");
      if (targetIndex >= 0 && rest[targetIndex + 1] !== undefined) {
        const target = rest[targetIndex + 1].value;
        addWrites([target], { all: true });
        addReads(operands.filter((value) => value !== target), { all: true });
      } else if (operands.length > 0) {
        addWrites([operands[operands.length - 1]], { all: true });
        addReads(operands.slice(0, -1), { all: true });
      }
      continue;
    }
    if (cmd === "rm" || cmd === "rmdir" || cmd === "mkdir" || cmd === "touch" || cmd === "truncate" || cmd === "tee") {
      addWrites(operands, { all: true });
      continue;
    }
    if (cmd === "chmod" || cmd === "chown") {
      addWrites(operands.slice(1), { all: true });
      continue;
    }
    if (cmd === "install") {
      if (operands.length > 0) {
        addWrites([operands[operands.length - 1]], { all: true });
        addReads(operands.slice(0, -1), { all: true });
      }
      continue;
    }
    if (cmd === "ln") {
      if (operands.length > 0) {
        addWrites([operands[operands.length - 1]], { all: true });
        addReads(operands.slice(0, -1), { all: true });
      }
      continue;
    }
    if (cmd === "sed") {
      if (has("-i") || has("--in-place")) addWrites(operands.slice(1), { all: true });
      else addReads(operands.slice(1), { all: true });
      continue;
    }
    if (cmd === "find") {
      if (has("-delete") || has("-exec") || has("-execdir")) addWrites(operands, { all: true });
      else addReads(operands, { all: true });
      continue;
    }
    if (cmd === "git") {
      const subIndex = operands.findIndex((value) => GIT_READ_SUBCOMMANDS.has(value) || isGitWriteSubcommand(value));
      const sub = subIndex >= 0 ? operands[subIndex] : undefined;
      const paths = operands.filter((_, index) => index !== subIndex);
      if (sub !== undefined && isGitWriteSubcommand(sub)) addWrites(paths, { all: true });
      else addReads(paths.filter(isPathLike), { all: false });
      continue;
    }
    if (cmd === "rsync" || cmd === "scp") {
      if (operands.length > 0) {
        addWrites([operands[operands.length - 1]], { all: true });
        addReads(operands.slice(0, -1), { all: true });
      }
      continue;
    }
    if (cmd === "tar") {
      if (has("-x") || has("--extract") || has("-c") || has("--create")) addWrites(operands, { all: true });
      else addReads(operands, { all: true });
      continue;
    }
    if (cmd === "unzip") {
      if (operands.length > 0) {
        addReads([operands[0]], { all: true });
        addWrites(operands.slice(1), { all: true });
      }
      continue;
    }
    if (cmd === "dd") {
      for (const token of rest) {
        if (token.value.startsWith("if=")) addReads([token.value.slice(3)], { all: true });
        if (token.value.startsWith("of=")) addWrites([token.value.slice(3)], { all: true });
      }
      continue;
    }
    if (cmd === "curl" || cmd === "wget") {
      for (let i = 0; i < rest.length; i += 1) {
        const value = rest[i].value;
        if (value === "-o" || value === "--output-document" || value === "-O" || value === "--output") {
          if (rest[i + 1] !== undefined) addWrites([rest[i + 1].value], { all: true });
        }
      }
      addReads(operands.filter(isPathLike), { all: false });
      continue;
    }
    if (INTERPRETER.test(cmd)) {
      if (rest.length === 1 && ["--version", "-V", "--help"].includes(rest[0].value)) continue;
      // 脚本、模块、内联代码和 stdin 均可能生成动态目标。不要用脚本位置推断写入范围。
      uncertainty ??= checks.interpreter;
      const entry = pythonEntry(cmd, rest);
      const perlEdit = /^perl(?:\.exe)?$/iu.test(cmd) && rest.some(t => /^-[a-zA-Z]*i/u.test(t.value));
      for (const [i, { value }] of rest.entries()) {
        if (i === entry) {
          reads.push(value);
          continue;
        }
        if (entry >= 0 && i > entry && value.startsWith('-') && value.includes('=')) {
          const arg = value.slice(value.indexOf('=') + 1);
          if (isPathLike(arg) || /^--(?:output|out|dest|target)=/u.test(value)) writes.push(arg);
        }
        if (rest[i].operator && value === '<<') {
          writes.push(...codePaths(hereDoc(command, rest[i], rest[i + 1]?.value)));
          continue;
        }
        if ((i > 0 && codeOption(cmd, rest[i - 1].value)) || value.startsWith('-')) {
          writes.push(...codePaths(value));
          continue;
        }
        if (perlEdit || isPathLike(value)) writes.push(cleanShellPath(value));
      }
      continue;
    }
    if (cmd === 'bwrap') {
      const separator = rest.findIndex(token => token.value === '--');
      if (separator < 0) {
        addReads(operands, { all: false });
        uncertainty ??= checks.wrapper;
      } else {
        addReads(rest.slice(0, separator).map(token => token.value), { all: false });
        const child = analyzeShell(command, workdir, depth + 1, rest.slice(separator + 1));
        reads.push(...child.reads);
        writes.push(...child.writes);
        uncertainty ??= child.uncertainty;
      }
      continue;
    }
    if (cmd === "bash" || cmd === "sh" || cmd === "zsh") {
      const cIndex = rest.findIndex((token) => /^-[a-zA-Z]*c$/u.test(token.value));
      if (cIndex >= 0 && rest[cIndex + 1] !== undefined) {
        const inner = analyzeShell(rest[cIndex + 1].value, workdir, depth + 1);
        reads.push(...inner.reads);
        writes.push(...inner.writes);
        uncertainty ??= inner.uncertainty;
      } else uncertainty ??= checks.shell;
      if (cIndex < 0) addReads(operands, { all: true });
      continue;
    }
    if (cmd === "grep" || cmd === "rg") {
      addReads(operands.slice(1).filter(isPathLike), { all: false });
      continue;
    }
    if (cmd === "awk") {
      addReads(operands.slice(1).filter(isPathLike), { all: false });
      continue;
    }
    if (READ_COMMANDS.has(cmd)) {
      addReads(operands.filter(isPathLike), { all: false });
      continue;
    }
    if (WRITE_COMMANDS.has(cmd)) {
      addWrites(operands, { all: true });
      continue;
    }
    // 未知命令：受管路径一律按写处理，避免把潜在写入当成读放行。
    addWrites(operands.filter(isPathLike), { all: false });
    for (const { value } of rest) {
      if (value === '--') break;
      if (/^--(?:out|output|dest|target|target-directory)=./u.test(value)) writes.push(value.slice(value.indexOf('=') + 1));
    }
  }
  if (writes.some(value => /\$|`/u.test(value.replace(/^\$(?:HOME|\{HOME\})(?=\/|$)/u, '')))) uncertainty ??= checks.dynamic;
  return { reads, writes, uncertainty };
}

function isGitWriteSubcommand(value) {
  return new Set([
    "add", "am", "apply", "checkout", "clean", "clone", "commit", "merge", "mv",
    "pull", "rebase", "reset", "restore", "rm", "stash", "switch", "cherry-pick",
    "revert", "init", "push", "tag",
  ]).has(value);
}

/**
 * 在命令文本里定位一条守卫的首次出现位置。
 *
 * @param command - 原始 shell 命令。
 * @param guard - 字面路径或 `re:` 正则。
 * @returns 命中处的下标；没命中、或是无法编译的正则返回 -1。
 */
function findGuardIndex(command, guard) {
  const parsed = parseGuard(guard);
  if (parsed.kind === "regex") {
    const regex = compileGuard(parsed.pattern);
    if (regex === undefined) return -1;
    const match = regex.exec(command);
    return match === null ? -1 : match.index;
  }
  const candidates = [parsed.value, expandHome(parsed.value), parsed.value.replace(/^~/u, "$HOME")];
  let index = -1;
  for (const candidate of candidates) {
    if (typeof candidate !== "string" || candidate === "") continue;
    const found = WINDOWS ? windowsGuardIndex(command, candidate) : command.indexOf(candidate);
    if (found >= 0 && (index < 0 || found < index)) index = found;
  }
  return index;
}

/**
 * 判断命令里 `index` 处所在的简单命令是不是 echo/printf 的说明字符串。
 *
 * @param command - 原始 shell 命令。
 * @param index - 守卫在命令中的位置。
 * @returns 是纯说明字符串时 true。
 */
function isEchoLiteralAt(command, index) {
  if (index < 0) return false;
  const before = command.slice(0, index);
  const segmentStart =
    Math.max(
      before.lastIndexOf(";"),
      before.lastIndexOf("\n"),
      before.lastIndexOf("&&"),
      before.lastIndexOf("||"),
      before.lastIndexOf("|"),
    ) + 1;
  const segment = command.slice(segmentStart);
  const head = segment.trimStart();
  const cmd = head.split(/\s+/u)[0];
  if (cmd !== "echo" && cmd !== "printf") return false;
  const segmentBefore = command.slice(segmentStart, index);
  if (segmentBefore.includes("$(") || segmentBefore.includes("`")) return false;
  if (/(?:^|\s)(?:>>?|2>|&>)\s*$/u.test(segmentBefore)) return false;
  return true;
}

/** 判断某个受管路径是不是只出现在 echo/printf 的说明字符串里。 */
function isEchoLiteral(command, guard) {
  return isEchoLiteralAt(command, findGuardIndex(command, guard));
}

/** 命令文本里疑似路径的片段：以 `/` 或 `~` 开头，到空白或 shell 元字符为止。 */
const PATH_TOKEN_PATTERN = /(?:~|\/)[^\s;|&<>"'`)]*/gu;

/**
 * 抽出命令文本里被正则守卫命中的路径片段。
 *
 * 正则守卫没有“守卫路径”可以直接落成目标，只能反过来从命令文本里找出疑似
 * 路径片段逐个 test。用于 `classifyCall` 的兜底：解析器漏判时也要把潜在写入
 * 按写处理，不能因为清单改成了正则就把兜底关掉。
 *
 * @param command - 原始 shell 命令。
 * @param regex - 已编译的正则守卫。
 * @returns 命中的路径片段（去重、去尾部标点）。
 */
function regexPathSamples(command, regex) {
  const tokens = command.match(PATH_TOKEN_PATTERN);
  if (tokens === null) return [];
  const seen = new Set();
  const hits = [];
  for (const token of tokens) {
    const value = cleanShellPath(token);
    if (typeof value !== "string" || value.length < 2 || seen.has(value)) continue;
    seen.add(value);
    if (regex.test(value)) hits.push(value);
  }
  return hits;
}

/**
 * 判定一次工具调用命中哪些区域/读写。
 *
 * @param exec - `{ name, arguments }`
 * @param options - `{ cwd, denyRegions, readOnlyRegions, zones, trustedZones }`
 * @returns `{ tool, targets, deny, readOnlyWrites, otherWrites, writeTargets, uncertainWrite }`
 */
export function classifyCall(exec, options) {
  const args = exec?.arguments !== null && typeof exec?.arguments === "object" ? exec.arguments : {};
  const tool = typeof exec?.name === "string" ? exec.name : "";
  const cwd = options?.cwd ?? HOME;
  // Exclude disabled paths from both direct resolution and shell fallback scans.
  const active = z => z.enabled !== false;
  const zones = options?.zones?.filter(active);
  const trustedZones = options?.trustedZones?.filter(active);
  const denyRegions = options?.denyZones?.filter(active).flatMap(z => z.paths) ?? options?.denyRegions;
  const guards = zones?.flatMap(zone => zone.paths) ?? options?.readOnlyRegions ?? [];
  const resolveRegion = makeResolver(cwd, denyRegions, zones ? [] : guards, zones, trustedZones);
  const targets = [];
  let uncertainWrite = false;
  const seen = new Set();
  const add = (value, access, base = cwd) => {
    if (typeof value !== "string" || value.trim() === "") return;
    const info = resolveRegion(value, base);
    if (info === undefined) return;
    const key = `${info.path}\u0000${access}`;
    if (seen.has(key)) return;
    seen.add(key);
    targets.push({ ...info, access });
  };

  const pathArg =
    typeof args.file_path === "string"
      ? args.file_path
      : typeof args.path === "string"
        ? args.path
        : undefined;

  if (SHELL_TOOLS.has(tool)) {
    const command = typeof args.command === "string" ? args.command : "";
    const workdir = typeof args.workdir === "string" && args.workdir.trim() !== "" ? args.workdir : cwd;
    if (command !== "") {
      const analysis = analyzeShell(command, workdir);
      uncertainWrite = !!analysis.uncertainty;
      for (const value of analysis.reads) add(value, "read", workdir);
      for (const value of analysis.writes) add(value, "write", workdir);
      // 同一受限根目录下，已识别的信任路径不能遮住另一个未解析的目标。
      // 只用补扫结果收紧权限，不从命令说明或路径子串推断额外信任。
      if (trustedZones?.length) {
        const samples = WINDOWS ? /(?:[A-Za-z]:[\\/]|~[\\/])[^\s;|&<>"'`)]*/gu : PATH_TOKEN_PATTERN;
        for (const match of command.matchAll(samples)) {
          const sample = cleanShellPath(match[0]);
          if (sample.length < 2 || isEchoLiteralAt(command, match.index)) continue;
          const info = resolveRegion(sample, workdir);
          if (!info || !['deny', 'readOnly'].includes(info.region)) continue;
          if (targets.some(t => t.path === info.path || (t.path.startsWith(info.path + ' ') && command.startsWith(t.path, match.index)))) continue;
          add(sample, 'write', workdir);
        }
      }
      // 兜底：只读区域出现在命令里但解析器没归到目标（例如 Python 代码字符串）时，
      // 如果这条命令没有该区域的读目标，就按写处理，避免把潜在写入当读放行。
      // 正则守卫没有“守卫路径”可以直接落成目标，改为把命令里命中的路径片段当写目标。
      for (const guard of guards) {
        const parsed = parseGuard(guard);
        if (parsed.kind === "regex") {
          const regex = compileGuard(parsed.pattern);
          if (regex === undefined) continue;
          for (const sample of regexPathSamples(command, regex)) {
            if (isEchoLiteralAt(command, command.indexOf(sample))) continue;
            const normalized = normalizeTarget(sample, workdir);
            if (normalized === undefined) continue;
            if (targets.some((target) => isUnder(target.path, normalized))) continue;
            add(sample, "write", workdir);
          }
          continue;
        }
        if (!textHitsPath(command, guard) || isEchoLiteral(command, guard)) continue;
        const root = normalizeTarget(guard, cwd);
        if (root !== undefined && targets.some((target) => isUnder(target.path, root))) continue;
        add(guard, "write", cwd);
      }
    }
    add(workdir, "read", cwd);
  } else if (tool === 'apply_patch' && typeof args.input === 'string') {
    // A single patch can modify several files, including both sides of a rename.
    for (const line of args.input.split(/\r?\n/u)) {
      const header = /^\*\*\* (?:Add File|Update File|Delete File|Move to):\s*(.+)$/u.exec(line.trim());
      if (header) add(header[1].trim(), 'write');
    }
  } else if (READ_TOOLS.has(tool) || WRITE_TOOLS.has(tool)) {
    if (pathArg !== undefined) add(pathArg, WRITE_TOOLS.has(tool) ? "write" : "read");
  } else if (pathArg !== undefined) {
    // 其它暴露 path/file_path 的工具：保守按读处理。
    add(pathArg, "read");
  }

  const deny = [];
  const readOnlyWrites = [];
  const otherWrites = [];
  const writeTargets = [];
  for (const target of targets) {
    if (target.region === "deny") {
      if (!deny.includes(target.path)) deny.push(target.path);
      continue;
    }
    if (target.access !== "write") continue;
    if (!writeTargets.includes(target.path)) writeTargets.push(target.path);
    if (target.region === "readOnly" && !readOnlyWrites.includes(target.path)) readOnlyWrites.push(target.path);
    if (target.region === "other" && !otherWrites.includes(target.path)) otherWrites.push(target.path);
  }
  return { tool, targets, deny, readOnlyWrites, otherWrites, writeTargets, uncertainWrite };
}

/** Collect all matching write policies, including overlaps and legacy single-region configurations. */
export function writeRules(hit, policy, { mode = 'strict' } = {}) {
  const rules = hit.targets.flatMap(target => {
    if (target.access !== 'write') return [];
    if (target.region === 'other') return [{ path: target.path, name: '其余区域', policy: policy.policies.other }];
    if (target.region !== 'readOnly' && target.region !== 'trusted') return [];
    return (target.zones ?? [{ name: '限制区域一', policy: policy.policies.zone }])
      .map(rule => ({ ...rule, path: target.path }));
  });
  if (hit.uncertainWrite && mode !== 'standard') {
    const other = policy.policies.other;
    rules.push({ name: '写入范围未确定', policy: ['read-only', 'review-deny'].includes(other) ? other : 'review' });
  }
  return rules;
}
