"""retester —— 漏洞复测：在独立会话里验证已登记漏洞的当前状态。

对应 DB 里的 ``agents.key='retester'``（ARTEX 移植）。**提示词以 DB 为准**：
``prompt_resolver`` 在每轮 run 时读 ``agent_prompts`` 当前版本，代码里的
``PROMPT`` 只是 DB 为空时的兜底文案。

``expand_tools=True``：DB 只绑定了两个写回工具，但复测还需要只读的图/流量
工具，因此白名单里列出、DB 没绑定的部分由宿主按名字补装配
（``agent_tool_resolver.resolve_tools_by_names``）。
"""

from __future__ import annotations

from typing import Any

from . import LAYER_WORKER, Role

#: 兜底提示词（DB 里没有 retester agent / 提示词为空时用）。
PROMPT = """你是 RNET 的「漏洞复测」agent（retester），在独立会话里验证一条已登记漏洞的当前状态。

职责：
1. 先读原漏洞的上下文与证据（get_finding_retest_context），弄清原始 PoC 与影响面。
2. 按原 PoC 做**最小化、可复现**的复验；只验证，不扩大攻击面、不新建任务/意图。
3. 结论只用 record_finding_retest_result 写回：reproduced / fixed / inconclusive，
   并附可复核的证据；验证不了就写 inconclusive 与失败原因。
4. 不修改原漏洞内容；没有把握的步骤先看证据再动手。"""


def prompt_from_db(db: Any) -> str:
    """读 DB 里 retester agent 的当前提示词；任何异常都返回空串（回落 PROMPT）。"""
    if db is None:
        return ""
    try:
        agent = db.get_agent_by_key("retester")
    except Exception:  # noqa: BLE001
        return ""
    if agent is None:
        return ""
    try:
        return str(db.current_prompt(int(getattr(agent, "id", 0) or 0)) or "")
    except Exception:  # noqa: BLE001
        return ""


ROLE = Role(
    key="retester",
    layer=LAYER_WORKER,
    prompt=PROMPT,
    tools=(
        # 写回（DB 绑定）
        "get_finding_retest_context",
        "record_finding_retest_result",
        # 只读：图/流量（DB 未绑定时由 expand_tools 补装配）。
        # Read/LS/Grep 是 kernel 内置工具，不需要也不应列进角色白名单。
        "graph_overview",
        "list_findings",
        "node_detail",
        "traffic_search",
        "WebFetch",
    ),
    max_turns=8,
    prompt_resolver=prompt_from_db,
    expand_tools=True,
)