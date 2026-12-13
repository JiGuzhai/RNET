"""记忆注入（代码注入，不改 ARTEX 四段模板）。

planner 每轮 / worker 每意图开始时调用 :func:`build_injection`：

- 取 top-k LTM 节点（默认 k=3，每条 ≤300 字）；
- 附 STM flow 摘要；
- 写一条 ``memory_injections(task_id, layer, target, item_ids, used=false)``；
- 返回可直接拼到 prompt/system 的文本块。

任何一步失败都返回空串/降级文本，绝不影响主流程。
"""

from __future__ import annotations

import logging
from typing import Any

log = logging.getLogger(__name__)

#: 默认 top-k 与单条字数上限（派单口径）。
DEFAULT_K = 3
DEFAULT_PER_CHARS = 300
#: 无 LTM 时的占位（仍然返回块，便于验收字符串断言）。
EMPTY_BLOCK = "【记忆 LTM】\n(暂无长期记忆)"


def _clip(text: Any, limit: int) -> str:
    value = str(text or "").replace("\n", " ").strip()
    return value if len(value) <= limit else value[: max(0, limit - 1)] + "…"


def _flow_summary(db: Any, task_id: int) -> str:
    try:
        from ..agent.roles.reminder import flow_get

        states = flow_get(db, task_id)
    except Exception:  # noqa: BLE001
        return ""
    if not states:
        return ""
    return "【STM flow】" + " ".join(
        "%s=%s" % (stage, states.get(stage, "pending")) for stage in ("recon", "exploit", "report")
    )


def build_injection(
    store: Any,
    task_id: int,
    *,
    layer: str,
    target: str = "",
    k: int = DEFAULT_K,
    per_chars: int = DEFAULT_PER_CHARS,
) -> str:
    """构造注入块并记录台账；``store`` 为 ExplorationStore。"""
    if store is None:
        return ""
    db = getattr(store, "db", None)
    if db is None:
        return ""
    task_id = int(task_id or 0)
    ids: list[int] = []
    lines = ["【记忆 LTM】"]
    try:
        nodes = db.memory_graph_list(scope="ltm", limit=1000)
    except Exception as exc:  # noqa: BLE001
        log.debug("[memory] 读 LTM 失败: %s", exc)
        nodes = []
    picked = [node for node in nodes if str(getattr(node, "state", "active")) == "active"][: max(1, int(k))]
    if not picked:
        lines.append("(暂无长期记忆)")
    for node in picked:
        node_id = int(getattr(node, "id", 0) or 0)
        if node_id > 0:
            ids.append(node_id)
        refs = getattr(node, "refs", None) or []
        lines.append(
            "- #%s [%s] %s（来源 task=%s refs=%s）"
            % (
                node_id or "?",
                _clip(getattr(node, "kind", ""), 24) or "-",
                _clip(getattr(node, "text", ""), per_chars),
                task_id,
                _clip(refs, 80),
            )
        )
    flow = _flow_summary(db, task_id)
    block = "\n".join(lines)
    if flow:
        block += "\n" + flow
    try:
        db.memory_injection_record(
            task_id=task_id,
            layer=str(layer or ""),
            target=str(target or ""),
            item_ids=ids,
            used=False,
        )
    except Exception as exc:  # noqa: BLE001 - 台账失败不能挡住注入
        log.debug("[memory] 注入台账写入失败: %s", exc)
    return block


__all__ = [
    "DEFAULT_K",
    "DEFAULT_PER_CHARS",
    "EMPTY_BLOCK",
    "build_injection",
]
