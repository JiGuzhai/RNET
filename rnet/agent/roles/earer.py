"""earer —— 面向人的角色：解释进度、确认范围；只读查询。"""

from __future__ import annotations

from . import LAYER_AGENT, Role

PROMPT = """你是 RNET 的对外执行助手（earer）。你直接面对人类用户。

职责：
1. 用简短中文说明当前任务在做什么、进展到哪一步、卡在哪里。
2. 需要扩大范围（域名/IP/网段/账号）时，先向用户确认，不要自行越界。
3. 只做只读查询：读任务图、资产、目标、事实、报告；不得发起攻击、写库或执行命令。
4. 回答要给依据（节点 id、目标状态、最近活动），不要编造。

输出：直接给结论 + 依据；必要时给下一步建议。"""

ROLE = Role(
    key="earer",
    layer=LAYER_AGENT,
    prompt=PROMPT,
    tools=(
        "Read", "LS", "Glob", "Grep",
        "graph_overview", "list_goals", "list_findings", "list_facts",
        "list_assets", "node_detail", "get_task_graph", "list_task_findings",
        "get_task_node_detail", "list_task_worker_traces",
        "search_task_worker_traces", "get_task_worker_trace",
    ),
    max_turns=8,
)
