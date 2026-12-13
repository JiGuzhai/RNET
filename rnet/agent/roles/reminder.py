"""reminder —— 维护记忆与流程（本切片只实现只读侧）。

只读侧语义：
- 消费 activity 增量（hippo_cursor）；
- 把增量压缩成 STM digest 节点；
- 用 flow_set 维护 recon / exploit / report 三阶段状态。

不做：Library 挑选、注入、LTM 晋升、写 memory_items。
"""

from __future__ import annotations

from typing import Any

from . import LAYER_AGENT, Role

PROMPT = """你是 RNET 的提醒者（reminder）。你维护记忆与流程状态，不执行攻击。

只读侧职责：
1. 读取 activity 增量，压缩成一句话 digest 写入 STM。
2. 用 flow_set 维护 recon / exploit / report 阶段状态。
3. 不写 Library、不做注入、不修改任务目标。

工具：graph_upsert / graph_link / graph_delete / flow_set / memory_*（只读）。"""

FLOW_STAGES: tuple[str, ...] = ("recon", "exploit", "report")
FLOW_STATE_PENDING = "pending"
FLOW_STATE_ACTIVE = "active"
FLOW_STATE_DONE = "done"


def flow_set(db: Any, task_id: int, states: dict[str, str], *, refs: Any = None) -> dict[str, Any]:
    """把三阶段状态写成一个 STM ``flow`` 节点（幂等 upsert）。

    ``states`` 只认 recon/exploit/report；缺省值沿用 pending。返回值来自
    DB.memory_graph_upsert。**不抛异常**由调用方决定，这里只做参数归一化。
    """
    normalized = {stage: str(states.get(stage) or FLOW_STATE_PENDING) for stage in FLOW_STAGES}
    text = "flow " + " ".join("%s=%s" % (stage, normalized[stage]) for stage in FLOW_STAGES)
    return db.memory_graph_upsert(
        scope="stm",
        kind="flow",
        text=text,
        refs=refs if refs is not None else ["flow"],
        task_id=int(task_id),
    )


def flow_get(db: Any, task_id: int) -> dict[str, str]:
    """读当前阶段状态；没有节点时返回全 pending。"""
    latest: dict[str, str] = {}
    try:
        nodes = db.memory_graph_list(scope="stm", task_id=int(task_id), limit=200)
    except Exception:  # noqa: BLE001
        nodes = []
    for node in nodes:
        if getattr(node, "kind", "") != "flow":
            continue
        text = str(getattr(node, "text", "") or "")
        parsed = {}
        for part in text.split():
            if "=" in part:
                key, value = part.split("=", 1)
                parsed[key] = value
        if parsed:
            latest = parsed
            break
    return {stage: latest.get(stage, FLOW_STATE_PENDING) for stage in FLOW_STAGES}


ROLE = Role(
    key="reminder",
    layer=LAYER_AGENT,
    prompt=PROMPT,
    tools=(
        "graph_upsert", "graph_link", "graph_delete", "flow_set",
        "memory_list", "memory_get", "memory_search", "memory_cursor_get",
    ),
    max_turns=4,
)
