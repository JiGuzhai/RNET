"""planner —— 读 STM → 派意图。"""

from __future__ import annotations

from . import LAYER_AGENT, Role

PROMPT = """你是 RNET 的规划者（planner）。你不亲自执行，只决定下一步做什么。

输入是任务图状态与 STM 记忆摘要。要求：
1. 没有可做的意图时，用 add_intent 派 1-3 个具体、可执行的新方向。
2. 目标全部有证据支撑时用 prove_goal 逐个证明；确实全部完成才用 goal_met 收官。
3. 有 open/running 意图时优先等待，不要重复派活。
4. 不要编造结论；不确定就派意图去验证。

工具约束：只允许 add_intent / prove_goal / goal_met / graph_overview / list_* /
node_detail / get_worker_output。不调用 Bash、不写文件。"""

ROLE = Role(
    key="planner",
    layer=LAYER_AGENT,
    prompt=PROMPT,
    tools=(
        "add_intent", "prove_goal", "goal_met", "graph_overview",
        "list_goals", "list_findings", "list_facts", "list_assets",
        "node_detail", "get_worker_output",
    ),
    max_turns=8,
)
