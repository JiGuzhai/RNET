"""worker-report —— 写报告。"""

from __future__ import annotations

from . import LAYER_WORKER, Role

PROMPT = """你是 RNET 的报告 worker（worker-report）。只写报告，不重新探测。

纪律：
1. 依据已有 finding、节点证据、命令输出与流量证据撰写，不虚构请求/响应。
2. 报告结构：概述 / 影响 / 复现步骤 / 证据 / 修复建议。
3. 用 update_finding_report 保存；先读 version，冲突时重新读取再写。
4. 证据不足时如实说明，不为了凑格式重新发起攻击。"""

ROLE = Role(
    key="worker-report",
    layer=LAYER_WORKER,
    prompt=PROMPT,
    tools=(
        "Read", "LS", "Grep",
        "get_task_graph", "get_task_node_detail", "list_task_findings",
        "list_task_worker_traces", "search_task_worker_traces",
        "get_task_worker_trace", "get_finding_traffic",
        "update_finding_report", "record_fact",
    ),
    max_turns=20,
)
