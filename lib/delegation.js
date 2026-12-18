import { classifyCall, writeRules } from "./policy.js";

const READ_ONLY = "read-only";
const WORKSPACE_WRITE = "workspace-write";
const NO_APPROVAL = "never";
// These local helper tools do not use the native DSH file/subprocess policy.
const UNCONFINED_WSL_TOOLS = new Set([
  "wsl", "wsl-term", "wsl-read", "wsl-write", "wsl-edit", "wsl-glob", "wsl-grep",
]);

export function isDelegated(session) {
  const header = session?.header;
  return header?.origin === "subagent" || (header?.delegationDepth ?? 0) > 0;
}

function deny(reason) {
  return { reason: `沙箱门禁：${reason}未执行。`, info: { code: "SANDBOX_GATE_DENIED", name: "SANDBOX_GATE_DENIED" } };
}

/**
 * 子会话自己的只读记录会收紧上限；实际执行档位仍以 `sandboxPolicy` 为准。
 * 只在接入时读一次会话历史，之后仅跟踪已提交的权限事件。
 */
export class DelegatedPolicy {
  #states = new WeakMap();
  #active = true;

  constructor(ctx, getPolicy) {
    this.ctx = ctx;
    this.getPolicy = getPolicy;
  }

  #state(session) {
    let state = this.#states.get(session);
    if (state === undefined) {
      state = { ready: false, readOnly: false, approvalSeq: -1, approval: null, pending: false, init: undefined };
      this.#states.set(session, state);
    }
    return state;
  }

  #fold(session, state, event) {
    if (event.seq < session.inheritedEventCount) return;
    if (event.type === "sandbox/mode" && event.data.mode === READ_ONLY) state.readOnly = true;
    if (event.type === "approval/policy" && state.approvalSeq < event.seq) {
      state.approvalSeq = event.seq;
      state.approval = event.data.policy;
    }
  }

  async #initialize(session, state, signal) {
    // The live event listener may run while the observation is acquired; seq and
    // the monotone read-only bit let older observations merge without reverting it.
    const view = await this.ctx.sessionQuery.observeSession(session.id, { projectionMode: "none", signal });
    try {
      if (view.source !== "live" || view.header.id !== session.id) throw new Error("expected the live delegated session");
      const events = view.events;
      for (let i = session.inheritedEventCount; i < events.length; i++) this.#fold(session, state, events[i]);
    } finally {
      view[Symbol.dispose]();
    }
    if (!this.#active) return;
    signal?.throwIfAborted();
    if (this.ctx.sandboxPolicy.resolve({ session }).mode === READ_ONLY) state.readOnly = true;
    this.#pin(session, state);
    state.ready = true;
  }

  /** 在第一步前完成原生档位固定；热加载和冷恢复使用同一入口。 */
  async prepare(session, signal) {
    if (!this.#active || !isDelegated(session)) return;
    const state = this.#state(session);
    if (state.init === undefined) {
      state.init = this.#initialize(session, state, signal).catch(error => {
        state.init = undefined;
        throw error;
      });
    }
    await state.init;
    if (this.#active && state.ready) this.#pin(session, state);
  }

  #pin(session, state) {
    const mode = state.readOnly ? READ_ONLY : WORKSPACE_WRITE;
    const events = [];
    if (this.ctx.sandboxPolicy.overrideOf(session) !== mode) events.push(["sandbox/mode", { mode, source: "delegation" }]);
    if (state.approval !== NO_APPROVAL) events.push(["approval/policy", { policy: NO_APPROVAL, source: "delegation" }]);
    if (events.length > 0) session.append(events);
  }

  /** 档位操作发布的是已提交事件；不能在观察器里重入 append。 */
  onEvent(session, event) {
    if (!this.#active || !isDelegated(session) || (event.type !== "sandbox/mode" && event.type !== "approval/policy")) return;
    const state = this.#state(session);
    this.#fold(session, state, event);
    if (!state.ready || state.pending) return;
    state.pending = true;
    queueMicrotask(() => {
      state.pending = false;
      if (!this.#active || this.ctx.agents.get(session.id)?.session !== session) return;
      try {
        this.#pin(session, state);
      } catch (error) {
        this.report(error);
      }
    });
  }

  report(error) {
    this.ctx.logger.warn(`sandbox-gate: cannot reconcile delegated permission: ${error instanceof Error ? error.message : String(error)}`);
  }

  close() {
    this.#active = false;
  }

  #scope(exec, session) {
    const state = this.#states.get(session);
    if (!state?.ready || state.approval !== NO_APPROVAL) return { denial: deny("子会话权限尚未就绪，") };
    let native;
    try {
      native = this.ctx.sandboxPolicy.resolve({ session });
    } catch {
      return { denial: deny("无法确认子会话的原生沙箱，") };
    }
    if (native.mode !== READ_ONLY && (native.mode !== WORKSPACE_WRITE || state.readOnly)) {
      return { denial: deny("子会话权限超过委派上限，") };
    }
    if (exec.arguments?.sandbox_permissions !== undefined || UNCONFINED_WSL_TOOLS.has(exec.name)) {
      return { denial: deny("子会话不允许逐次提权或调用非原生 WSL 文件/终端工具，") };
    }
    return { native };
  }

  /** 在 DSH 处理任何人工审批前，阻止子工具调用申请权限。 */
  async preExecute(exec, next) {
    const session = exec.agent?.session;
    if (!isDelegated(session)) return next();
    const { denial } = this.#scope(exec, session);
    if (denial !== undefined) return { kind: "deny", ...denial };
    const decision = await next();
    if (decision.kind === "ask") {
      return { kind: "deny", ...deny("子会话无法转人工审批，请交回主会话处理；") };
    }
    return decision;
  }

  /** 委派禁访与外部写审核：父会话可转人工，子会话只拒绝并交回父会话。 */
  guard(exec) {
    const session = exec.agent?.session;
    if (!isDelegated(session)) return;
    const { denial, native } = this.#scope(exec, session);
    if (denial !== undefined) return denial;
    const { workspaceRoot } = native;
    const policy = this.getPolicy();
    if (policy.invalid) return deny("门禁配置损坏，");
    const hit = classifyCall(exec, {
      cwd: workspaceRoot,
      denyRegions: policy.denyRegions,
      readOnlyRegions: policy.readOnlyRegions, zones: policy.zones,
    });
    if (hit.deny.length > 0) return deny(`路径 "${hit.deny[0]}" 在禁访区域，禁读写，`);
    if (writeRules(hit, policy).some(rule => rule.policy !== 'allow')) {
      return deny("该写入不在委派权限内，请交回主会话处理；");
    }
  }
}

/** 宿主生命周期收紧真实档位，工具守卫对未完成修复的状态不放行。 */
export function registerDelegatedPolicy(ctx, policy) {
  const offCreated = ctx.on("agent/created", async ({ agent, signal }) => { await policy.prepare(agent.session, signal); });
  const offStep = ctx.on("agent/pre-step", async ({ agent, signal }, next) => {
    await policy.prepare(agent.session, signal);
    return next();
  }, { prepend: true });
  const offEvent = ctx.on("session/event", (session, event) => policy.onEvent(session, event));
  const offGuard = ctx.tools.guard(exec => policy.guard(exec));
  for (const agent of ctx.agents.list()) void policy.prepare(agent.session).catch(error => policy.report(error));
  return () => {
    policy.close();
    offCreated();
    offStep();
    offEvent();
    offGuard();
  };
}
