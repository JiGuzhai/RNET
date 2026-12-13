"""图概览的紧凑化:节点/漏洞/意图的蒸馏视图(对应 ``agent/tools.go`` 的概览渲染层)。

完整图有几千个节点,概览只留 id + summary + state + 关键信号,大字段(detail /
evidence)留给 ``node_detail(id)`` 按需取。

``compact_intents`` 两个关键设计:① ``asset_ids`` 三级回落
``asset_ids → target_ids → target_id`` —— 字段改过名,老数据还带旧键,不回落的后果是
老任务的资产锚点全部消失、去重失效;② ``parents`` / ``yields`` 只在非空时写入(空数组
也占 token)。

``inherited_map`` 给跨任务节点打 ``source_task_id`` + ``inherited=true``:只读,且 id
属于**源任务**命名空间。"""

from __future__ import annotations

from typing import Any, Iterable

from ._util import node_payload

#: 跨任务概览的总文本预算(字符数)。
RELATED_OVERVIEW_TOTAL_TEXT_RUNES = 48_000

#: 单个源任务的最大文本量。
RELATED_OVERVIEW_MAX_TEXT_PER_SOURCE = 8_000

#: 每个源任务最多带几个目标。
RELATED_OVERVIEW_MAX_GOALS_PER_SOURCE = 8

#: 每个源任务最多带几条提示。
RELATED_OVERVIEW_MAX_HINTS_PER_SOURCE = 6

#: 每个源任务最多带几条事实。
RELATED_OVERVIEW_MAX_FACTS_PER_SOURCE = 12

#: 每个源任务最多带几条漏洞。
RELATED_OVERVIEW_MAX_FINDINGS_PER_TASK = 6

#: 每个源任务最多带几条意图。
RELATED_OVERVIEW_MAX_INTENTS_PER_TASK = 8

#: 每个源任务最多带几条范围行。
RELATED_OVERVIEW_MAX_SCOPE_PER_SOURCE = 12

#: 每个源任务最多带几条摘要。
RELATED_OVERVIEW_MAX_DIGESTS_PER_SOURCE = 6

#: 已结束的意图状态。
TERMINAL_INTENT_STATES: frozenset[str] = frozenset(
    {"done", "blocked", "exhausted", "stopped"}
)


def inherited_intent_summary_state(state: str) -> bool:
    """这个意图状态是否"已结束"。对应 ``inheritedIntentSummaryState``。

    跨任务概览里,只有已结束的意图才适合作为 ``from_intent`` 标注 ——
    还在跑的意图产出会变。
    """
    return (state or "") in TERMINAL_INTENT_STATES


def inherited_map(payload: dict[str, Any], source_task_id: int) -> dict[str, Any]:
    """标记一条跨任务继承的记录。对应 ``inheritedMap``。

    **注意是原地修改**(与 Go 一致):调用方拿到的是同一个 dict。
    """
    payload["source_task_id"] = source_task_id
    payload["inherited"] = True
    return payload


def compact_node(node: Any) -> dict[str, Any]:
    """把一个探索节点蒸馏成 id + state + summary。对应 ``compactNode``。

    **丢掉** detail / evidence 这些大字段 —— 按需用 ``node_detail(id)`` 取。
    """
    payload = node_payload(node)
    result: dict[str, Any] = {
        "id": int(getattr(node, "id", 0) or 0),
        "state": str(getattr(node, "state", "") or ""),
        "summary": payload.get("summary"),
    }
    if bool(getattr(node, "inherited", False)):
        inherited_map(result, int(getattr(node, "source_task_id", 0) or 0))
    return result


def compact_finding(node: Any) -> dict[str, Any]:
    """``compact_node`` + 漏洞专属的 vulnclass / severity。对应 ``compactFinding``。"""
    payload = node_payload(node)
    result: dict[str, Any] = {
        "id": int(getattr(node, "id", 0) or 0),
        "state": str(getattr(node, "state", "") or ""),
        "summary": payload.get("summary"),
    }
    if bool(getattr(node, "inherited", False)):
        inherited_map(result, int(getattr(node, "source_task_id", 0) or 0))

    vulnclass = payload.get("vulnclass")
    if vulnclass not in (None, ""):
        result["vulnclass"] = vulnclass
    severity = payload.get("severity")
    if severity not in (None, ""):
        result["severity"] = severity
    return result


def compact_intents(
    nodes: Iterable[Any],
    parents_of: dict[int, list[int]],
    yields_of: dict[int, list[int]],
) -> list[dict[str, Any]]:
    """把一批意图蒸馏成概览条目。对应 ``compactIntents``。

    每条的形状::

        {"id": 12, "summary": "...", "state": "open",
         "asset_ids": [...],                    # 非空时
         "parents": [...], "yields": [...]}     # 非空时

    跨任务继承的额外带 ``source_task_id`` + ``inherited``。
    """
    out: list[dict[str, Any]] = []
    for node in nodes:
        payload = node_payload(node)
        node_id = int(getattr(node, "id", 0) or 0)
        entry: dict[str, Any] = {
            "id": node_id,
            "summary": payload.get("summary"),
            "state": str(getattr(node, "state", "") or ""),
        }

        if bool(getattr(node, "inherited", False)):
            entry["source_task_id"] = int(getattr(node, "source_task_id", 0) or 0)
            entry["inherited"] = True

        # 三级回落:新键 → 旧复数键 → 旧单数键
        asset_ids = payload.get("asset_ids")
        if asset_ids is not None:
            entry["asset_ids"] = asset_ids
        else:
            target_ids = payload.get("target_ids")
            if target_ids is not None:
                entry["asset_ids"] = target_ids
            else:
                target_id = payload.get("target_id")
                if target_id is not None and target_id != "":
                    entry["asset_ids"] = [target_id]

        parents = parents_of.get(node_id)
        if parents:
            entry["parents"] = parents   # 上游:本意图派生自哪些节点

        yields = yields_of.get(node_id)
        if yields:
            entry["yields"] = yields     # 下游:本意图产生了哪些事实/发现

        out.append(entry)
    return out


__all__ = [
    "RELATED_OVERVIEW_MAX_DIGESTS_PER_SOURCE",
    "RELATED_OVERVIEW_MAX_FACTS_PER_SOURCE",
    "RELATED_OVERVIEW_MAX_FINDINGS_PER_TASK",
    "RELATED_OVERVIEW_MAX_GOALS_PER_SOURCE",
    "RELATED_OVERVIEW_MAX_HINTS_PER_SOURCE",
    "RELATED_OVERVIEW_MAX_INTENTS_PER_TASK",
    "RELATED_OVERVIEW_MAX_SCOPE_PER_SOURCE",
    "RELATED_OVERVIEW_MAX_TEXT_PER_SOURCE",
    "RELATED_OVERVIEW_TOTAL_TEXT_RUNES",
    "TERMINAL_INTENT_STATES",
    "compact_finding",
    "compact_intents",
    "compact_node",
    "inherited_intent_summary_state",
    "inherited_map",
]