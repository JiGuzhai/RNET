# RNET 架构说明

本文档描述 RNET（`<repo>`）的内核后端、七角色、记忆三层、两个独立
智能体与已知限制。命令均在项目根目录执行，使用 `.venv\Scripts\python.exe`。

---

## 1. 内核后端（可热插拔）

内核实现不写死在 `run_events` 里，而是经 `rnet/agent/kernel_registry.py`
的注册表按名字解析；**每次 run 重新解析并新建后端实例**，所以切换后下一次
run 即生效，不需要重启进程。

| 后端名 | 实现 | 说明 | 本机状态 |
| --- | --- | --- | --- |
| `norma_python` | `rnet/agent/kernel_registry.py::NormaPythonBackend` | 同进程 Python 内核（`rnet.kernel.loop`），自定义工具通道可用；**默认** | available |
| `norma_go` | `norma_go` 适配器 → `_run_events_go` | 起 `kernel/rnet-kernel.exe`，写一行 JSON、逐行读 NDJSON | `not available`（本机未编 Go 内核） |
| `rnet` | `NormaPythonBackend` 的七角色薄执行层（`rnet/kernel/native/`） | 按 `request.agent_key` 选角色提示词 + 工具白名单，复用现有 LLM/工具循环 | available |

**切换方式**

```
pytex.py kernel list          # 列出三后端、可用性、当前值
pytex.py kernel use rnet      # 写 settings.kernel_backend；下一次 run 生效
```

**每任务覆盖**：`tasks.kernel_backend`（migration `004_kernel_backend`）。
该列为空串表示不覆盖。

**解析顺序**（`kernel_registry.resolve`）：

```
显式覆盖 request.kernel_backend
> RNET_KERNEL_BACKEND 环境变量（兼容旧 python/go 取值）
> 任务级 tasks.kernel_backend
> 全局 settings.kernel_backend
> 默认 norma_python
```

无效后端名只告警并继续下一层；后端不可用（如本机无 Go 内核）时
`run_events` 产出一条 `result(reason="error", error="... not available ...")`，
**不抛异常**，宿主事件流照常结束。

---

## 2. 七角色

角色定义在 `rnet/agent/roles/*.py`，由 `roles/__init__.py` 汇总。与 ARTEX
四段模板**完全分离**：只给 `rnet` 后端按 `request.agent_key` 选角色用，不改
既有模板，也不向 `agent_prompts` 表播种。未知 key 安全回落 `earer`。

| key | 层 | 职责 | 工具白名单 | max_turns |
| --- | --- | --- | --- | --- |
| `earer` | agent | 面向人类：解释进度、确认范围；**只读查询** | Read, LS, Glob, Grep, graph_overview, list_goals, list_findings, list_facts, list_assets, node_detail, get_task_graph, list_task_findings, get_task_node_detail, list_task_worker_traces, search_task_worker_traces, get_task_worker_trace | 8 |
| `planner` | agent | 读 STM → 派意图 / 判定目标达成 | add_intent, prove_goal, goal_met, graph_overview, list_goals, list_findings, list_facts, list_assets, node_detail, get_worker_output | 8 |
| `reminder` | agent | 维护记忆与流程（海马体：挑选 / 注入 / 压缩 / digest） | graph_upsert, graph_link, graph_delete, flow_set, memory_list, memory_get, memory_search, memory_cursor_get | 4 |
| `worker-recon` | worker | 情报：DNS / 指纹 / 端点 / 参数 | Bash, Read, Write, Edit, MultiEdit, LS, Glob, Grep, record_fact, insert_assets | 40 |
| `worker-exploit` | worker | 渗透：验证 / 利用 | Bash, Read, Write, Edit, MultiEdit, LS, Glob, Grep, record_fact, insert_assets, report_finding | 40 |
| `worker-report` | worker | 写报告 | Read, LS, Grep, get_task_graph, get_task_node_detail, list_task_findings, list_task_worker_traces, search_task_worker_traces, get_task_worker_trace, get_finding_traffic, update_finding_report, record_fact | 20 |
| `retester` | agent | 漏洞复测：读原证据 → 复核 → 写独立结论（提示词以 DB `agent_prompts` 为准，`prompt_resolver` 每轮读取；`expand_tools=True` 补装只读工具） | get_finding_retest_context, record_finding_retest_result, Read, LS, Grep, list_task_findings, get_task_node_detail, get_finding_traffic | 8 |

- 后端 `rnet` 时宿主把角色提示词拼在 system 前，并把 `request.tools` 夹到角色
  白名单（`roles.apply_role_tools`）；白名单为空集时回落到角色自带工具名。
- 对话场景（`rnet/server/chat_runtime.py`）：`backend=rnet` 时按
  `role`（缺省 = `agent_key`，再缺省 `earer`）取提示词与白名单；
  `norma_python` 保持原逻辑（DB agent 提示词 + 绑定工具）。
- 外层编排（planner 轮 → 意图派发 → worker → 结束判定）在
  `rnet/server/agent_loop.py`，`Budget` 与 `CancelScope` 统一管理。

---

## 3. 记忆三层

### 3.1 分层

| 层 | 存储 | 作用域 / 容量 | 生命周期 |
| --- | --- | --- | --- |
| **STM** | DB `memory_nodes(scope='stm')` | 每任务 ≤200 节点；`flow` / `digest` 节点 | 任务内，重跑可重建 |
| **LTM** | DB `memory_nodes(scope='ltm')` | **≤200** 节点（热图） | 跨任务，超限压缩进 Library |
| **Library** | `data/memory/library/catalog.json` + `items/<id>.json` | **≤2000** 条 | 长期，目录 ≤4000 token |

容量超限时 DB 层抛 `MemoryCapacityError`；压缩由 reminder 负责。

### 3.2 reminder 触发与「伪调用目录」

实现：`rnet/server/reminder.py`。触发条件：

- 任务开始；
- 每 N 条新 activity（`settings.memory.reminder_every`，默认 50）；
- 每次意图结束。

每次触发：

1. **伪调用 `memory_catalog()`**：宿主直接把目录文本注入 prompt，并标注
   `[MEMORY CATALOG]（你已调用 memory_catalog()，以下是宿主返回的目录）`；
   目录由 `rnet/memory/catalog.py` 渲染，≤4000 token、每页 40 条，只给
   id / title / tags / 字数。
2. 低额度 LLM（`max_tokens<=800`）返回 JSON 动作数组（最多 16 条）；
3. 宿主逐条执行：`memory_read / memory_create / memory_update / memory_delete /
   graph_upsert(LTM|STM) / graph_link / flow_set`；单条失败只回传该条错误；
4. 刷新 digest（增量 activity → 正文摘要，过硬规则与脱敏）。

### 3.3 注入机制

实现：`rnet/memory/inject.py::build_injection`。

- **planner 每轮**、**worker 每意图开始**各调用一次（`rnet/server/engine.py`）；
- 取 top-k LTM（默认 **k=3**，单条 ≤300 字）+ STM flow 摘要（`recon/exploit/report`）；
- 每次写一条 `memory_injections(task_id, layer, target, item_ids, used)` 台账；
- 代码拼接进 prompt，**不改 ARTEX 四段模板**；失败只降级为空块。

### 3.4 压缩流程

- LTM 节点数 > 200：reminder 挑低分节点 → `memory_create` 写入 Library →
  `graph_delete` 删除 LTM 节点；
- Library 满 2000：先 `archive` 最旧条目再重试创建；
- 压缩决策由 reminder LLM 在 JSON 动作里给出，宿主执行并校验容量。

### 3.5 三条硬规则（代码层强制）

实现：`rnet/memory/rules.py` + `rnet/memory/guard.py`。

1. **禁未决措辞**：含「未完成 / 待办 / 下一步 / 建议打 / 还需 / 尚未」即拒写；
2. **禁目标标识**：域名 / IPv4 / IPv6 / URL / 账号 / 密码 / token 一律拒写
   （`example.com`、`localhost` 等白名单除外）；digest 走脱敏，命中未决措辞
   只保留标签；
3. **refs 必填**：每条记忆必须可追溯来源（节点 / activity id），空 refs 拒写。

### 3.6 相关配置键

| 键 | 默认 | 作用 |
| --- | --- | --- |
| `settings.memory.reminder_every` | 50 | 每 N 条 activity 触发 reminder |
| `settings.workers.concurrency` | 2 | 并发 worker 数 |
| `settings.budget.agent_turns` | 200 | planner 轮数上限 |
| `settings.budget.worker_turns` | 2000 | worker 轮数上限 |
| `settings.budget.deadline_ratio` | 1.0 | deadline = 任务超时 × 比例 |

---

## 4. 两个独立智能体

| 命令 | 实现 | 行为 |
| --- | --- | --- |
| `pytex.py agent report <task_id>` | `rnet/server/report_agent.py` | 只读汇总任务图 / 资产 / 漏洞，产出客户级 Markdown（概览 / 资产 / 漏洞含复现·影响·修复 / 结论）；写回 `findings.report`（仅当为空或更短）并导出 `data/exports/agent-report-<task>.md`；**不执行任何探测工具** |
| `pytex.py agent solo "<目标>"` | `rnet/server/solo_agent.py` | 一次性单 agent：独立 task（goal=目标）、独立预算（默认 **40 turns / 600s**）、独立日志 `data/solo-<ts>.log`；工具 `Bash/Read/Write/WebFetch/record_fact/insert_assets/report_finding`；结束落终态（done/timeout/stopped/failed）并写一条总结 activity |
| `pytex.py agent stop` | 同上 | 写 `data/solo.stop`，正在跑的 solo 在下一事件检查到后停止；Ctrl-C 同样可中断 |

两个 agent 都走 `kernel_registry` 解析后端（默认跟随全局设置/任务级覆盖），
json 模式下返回结构化结果。

---

### 5.1 命令行编号（复合 ID）

三张表的自增 id 各自独立，裸数字会撞号，因此命令行统一用**复合编号**：

| 前缀 | 实体 | 示例 | 相关命令 |
| --- | --- | --- | --- |
| `t<N>` | 任务 | `t224` | `info t224` / `tree t224` / `title t224 …` / `task t224` |
| `c<N>` | 会话 | `c38` | `info c38` / `cd c38` / `tree c38` / `title c38 …` |
| `a<N>` | activity | `a6577` | `info a6577` |

`cd` 只接受会话（`cd c38` 或裸 `cd 38`）；`info` 按前缀区分三类实体。

## 5. 最小示例

```powershell
cd <repo>

# 1) 切到 rnet 原生后端（下一次 run 生效，不用重启）
.\.venv\Scripts\python.exe pytex.py kernel use rnet
.\.venv\Scripts\python.exe pytex.py kernel list

# 2) 建任务并跟到结束
.\.venv\Scripts\python.exe pytex.py run "对 https://example.com 做授权渗透测试"

# 3) 看记忆注入台账（planner 每轮 / worker 每意图各一条）
psql -U postgres -d rnet -c ^
  "SELECT id, task_id, layer, item_ids, used, created_at FROM memory_injections ORDER BY id DESC LIMIT 5;"

# 4) 看 STM/LTM 节点（flow / digest）
psql -U postgres -d rnet -c ^
  "SELECT id, scope, kind, left(text,60), task_id FROM memory_nodes ORDER BY id DESC LIMIT 10;"

# 5) 导出客户级报告
.\.venv\Scripts\python.exe pytex.py agent report <task_id>

# 6) 单兵模式（独立任务 + 预算）
.\.venv\Scripts\python.exe pytex.py agent solo "https://example.com"
```

---

## 6. 已知限制

1. RoleSession 是逻辑会话（稳定 session id + 最近 10 条/2000 字摘要历史），不是持久化完整 transcript，也不落独立会话表。
2. 单 worker 取消未单独接 future.cancel：CancelScope 目前是任务级 cancel 的子视图；取消某个 work 仍走 engine.control_work（意图状态层），不会立即掐掉对应 future。
3. reminder 的「每 N 条」按每次 tick 新读到的 activity 数判定，不是绝对序号；主循环已加 poll，但长时间单意图、activity 极碎时触发粒度仍偏粗。
4. LTM 压缩按 score/id 升序选择，未做内容去重/相似度；压缩进 Library 后无「已压缩」去重标记（重复压缩同一文本会生成新条目）。
5. 注入 top-k 仅按 score/id 排序，未按当前意图做语义检索（无向量/关键词召回）。
6. 3~5 分钟真任务验收是 fake LLM + 真 DB/并发/工具循环模拟，未在真实外部 LLM 延迟下重跑预算边界。
7. reminder LLM 与主任务共用当前激活 profile（800 max_tokens），未做独立 profile/限流/失败退避。
8. digest 摘要来源是 activity.detail 截断后文本，非二次模型摘要；超长 detail 只取前 300 字。
9. solo 中断依赖 data/solo.stop 轮询，LLM 请求阻塞期间只能在返回后感知中断。
10. console 的 rm 交互确认需要 TTY，脚本里无法管道喂 y。
11. Go 内核未编译，norma_go 显示 not available。
12. 覆盖图与归档功能待补。
13. 报告文本为模板化渲染，非模型撰写（agent report 走模板）。