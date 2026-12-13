"""冷摘要的展开:成员紧凑视图 + 摘要定位 + 展开输出(对应 ``agent/tools_digest.go``)。

冷区是压缩产物:一片子图折叠成一条摘要,概览只显示 ``body``。规划者要成员级细节时用
``expand_digest(id)`` 展开成成员紧凑列表(id/summary/state/confidence),再
``node_detail(member_id)`` 看完整节点 —— 三级结构。

``resolve_digest`` 只查两层:本任务(``kind == digest``)与直接源任务(只读,一层不递归)。
跨任务成员要带 ``inherited`` + ``source_task_id``(成员 id 属于源任务命名空间,不带标记
会让规划者拿它查本任务、得到不相干节点)。

查不到时的文案是"**不是 digest 节点(本任务或直接关联任务里都没找到)**" —— id 可能存在
只是不是摘要,这个区分告诉模型该换工具。"""

from __future__ import annotations

from typing import Any

from ._util import node_payload
from .overview import compact_node

#: 摘要的状态:活跃。
DIGEST_STATE_ACTIVE = "active"

#: 摘要的状态:已被取代。
DIGEST_STATE_SUPERSEDED = "superseded"

#: 找不到摘要时的错误文案模板。
DIGEST_NOT_FOUND_ERROR = "#{node_id} 不是 digest 节点（本任务或直接关联任务里都没找到）"


def digest_member_entry(store: Any, member_id: int) -> dict[str, Any]:
    """构造一个成员的紧凑视图。对应 ``digestMemberEntry``。

    与 ``recent_facts`` / ``recent_done_intents`` **同形状** —— 这样模型
    不需要学两套格式。

    ``store`` 是摘要**所属**的 store(当前任务,或只读的源任务)。
    节点不存在时返回 ``{"id": ..., "missing": true}`` ——
    **不是抛异常**,因为冷区里的节点可能已被真删除。
    """
    try:
        node = store.get_node(int(member_id))
    except Exception:  # noqa: BLE001
        node = None
    if node is None:
        return {"id": int(member_id), "missing": True}

    entry = compact_node(node)
    entry["state"] = str(getattr(node, "state", "") or "")

    confidence = node_payload(node).get("confidence")
    if isinstance(confidence, str) and confidence:
        entry["confidence"] = confidence
    return entry


def resolve_digest(
    current_store: Any,
    node_id: int,
    source_stores: list[Any] | None = None,
) -> tuple[Any, Any, int]:
    """定位一个摘要节点。对应 ``resolveDigest``。

    查找顺序:

    1. 本任务(``current_store``)
    2. 直接源任务(``source_stores``,只读)

    返回 ``(node, store, source_task_id)``。
    找不到时返回 ``(None, None, 0)``;``source_task_id == 0`` 表示在本任务里。

    **只查一层** —— 源任务的源任务不查。
    """
    try:
        node = current_store.get_node(int(node_id))
    except Exception:  # noqa: BLE001
        node = None
    if node is not None and _is_digest(node):
        return node, current_store, 0

    for source in source_stores or []:
        store = getattr(source, "store", source)
        task = getattr(source, "task", None)
        try:
            candidate = store.get_node(int(node_id))
        except Exception:  # noqa: BLE001
            candidate = None
        if candidate is not None and _is_digest(candidate):
            task_id = int(getattr(task, "task_id", 0) or 0)
            return candidate, store, task_id

    return None, None, 0


def expand_digest_payload(
    node: Any,
    store: Any,
    node_id: int,
    source_task_id: int = 0,
    members: list[int] | None = None,
) -> dict[str, Any]:
    """组装 ``expand_digest`` 工具的返回。对应 ``expandDigest`` 的纯逻辑部分。

    返回::

        {"id": 10, "state": "active", "body": "摘要正文",
         "members": [{id, summary, state, confidence?, inherited?, source_task_id?}, ...]}

    跨任务的成员会带 ``inherited`` + ``source_task_id``。
    """
    body = node_payload(node).get("body")
    member_ids = members if members is not None else _digest_members(store, node_id)

    entries: list[dict[str, Any]] = []
    for member_id in member_ids:
        entry = digest_member_entry(store, member_id)
        if source_task_id > 0:
            entry["inherited"] = True
            entry["source_task_id"] = source_task_id
        entries.append(entry)

    return {
        "id": int(node_id),
        "state": str(getattr(node, "state", "") or ""),
        "body": body if isinstance(body, str) else "",
        "members": entries,
    }


def digest_not_found(node_id: int) -> dict[str, Any]:
    """构造"找不到摘要"的错误返回。对应 ``expandDigest`` 的错误分支。"""
    return {"error": DIGEST_NOT_FOUND_ERROR.format(node_id=int(node_id))}


def _is_digest(node: Any) -> bool:
    return str(getattr(node, "kind", "") or "") == "digest"


def _digest_members(store: Any, digest_id: int) -> list[int]:
    try:
        result = store.digest_members(int(digest_id))
    except Exception:  # noqa: BLE001
        return []
    return [int(item) for item in result or []]


__all__ = [
    "DIGEST_NOT_FOUND_ERROR",
    "DIGEST_STATE_ACTIVE",
    "DIGEST_STATE_SUPERSEDED",
    "digest_member_entry",
    "digest_not_found",
    "expand_digest_payload",
    "resolve_digest",
]