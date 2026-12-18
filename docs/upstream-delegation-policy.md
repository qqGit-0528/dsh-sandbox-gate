# 上游需求：委派不得放宽有效策略（child ⊆ parent）

面向 `@deepseek-ai/dsh` 的功能请求 / 缺陷报告草稿，验证版本 `0.2.3-alpha.2`。
本地插件 0.3.1-alpha.2 在宿主启动子会话时收紧原生档位；这份草稿记录仍需上游处理的问题，未对外发送。

## 摘要

委派给子会话时，子会话的有效权限策略可以**比父会话更宽**。DSH 把 approval 无条件钉成
`never`（子会话没有人类可问，问不到就拒），同时只继承 sandbox 模式、不继承自定义档位名。
于是任何把策略挂在「档位名」或「approval=ask」上的策略层，对子会话会静默失效——子会话的
文件触及范围与父会话相同，却不再受同一套策略约束。

`never` 在 DSH 的语义里是**收紧**（fail-closed），但只在「approval 等于人类提示」这个前提下
成立。当 approval 同时被第三方策略层用作自己的触发条件时，这个假设就不成立了。

## 复现

在隔离环境中使用一个自定义 permission preset（`sandbox: danger-full-access` +
`approval: ask`），并用 `tools/pre-execute` 记录此档位下对**无敏感内容的模拟目录**作出的拒绝决策。
对比父会话和使用原始委派逻辑的子会话的档位投影与决策记录即可；不测试真实凭据或禁访目录。

两个会话的权限投影：

| | `permissions.preset` | sandbox | approval |
|---|---|---|---|
| 父 | `sandbox-open`（自定义档位） | danger-full-access | `ask` |
| 子 | `danger-full-access`（推导出的最宽松档位） | danger-full-access | `never` |

## 根因（`0.2.3-alpha.2` 源码位置）

`packages/subagent/src/child-agent.ts`：

- `captureDelegatedPolicyOverrides()`：`approvalPolicy` 恒为 `'never'`；`permissionPreset`
  只在父档位是 `auto` / `danger-full-access` 时才捕获，其余自定义档位名被丢弃。
- `appendDelegatedPolicyOverrides()`：把捕获结果以 `source: 'delegation'` 写进子会话日志。
- 子会话创建时 `permission-presets` 的 `pinInitialPermission()` 只补缺失的 knob，随后
  `derive()` 按「sandbox + approval」这对参数重新匹配档位表，于是子会话落到参数相同、
  通常也是最宽松的那一档。

净效果：子会话的 sandbox **等宽**继承、approval 变 `never`、档位身份丢失。对纯 DSH 部署
这只是把「问不到人」变成「直接拒绝」；但对在 `tools/pre-execute` 上实现策略的插件，触发
条件被解除，策略整层消失。

## 期望

其中任一条即可：

1. **单调性不变量**：子会话的有效策略不得宽于父会话（至少 sandbox 不得变宽；approval 从
   `ask` 变 `never` 时应视为收紧，而不是让策略层失去触发条件）。
2. **保留档位身份**：委派时把父会话的档位名一并写入子会话（如
   `permission/preset` 带 `source: 'delegation'`），让策略层能读到父会话的意图，而不是
   只看到推导后的结果。
3. **委派时的策略钩子**：允许一个 preset 声明「委派语义」（例如除 `ask` / `never` 之外的
   `inherit-as-policy`），或提供 delegation-time policy seam，供策略层在捕获阶段介入。

## 本地处置

`dsh-sandbox-gate` 0.3.1-alpha.2 在宿主启动/恢复子会话时写入原生档位上限
`workspace-write`（保留 `read-only`）与 `never`，并对后续工具调用校验有效档位、禁止提升、
守住禁访规则。上游若提供委派权限上限，应由沙箱策略解析和审批服务直接执行它，而不是由插件
观察已提交事件再纠正。

## 中文摘要

委派会让子会话的有效权限比父会话更宽：自定义档位名丢失、approval 被钉成 `never`，
导致挂在档位名/审批上的第三方策略层对子会话静默失效。建议上游保证「子会话策略 ⊆ 父会话」，
或保留父档位身份/提供委派期策略钩子。
