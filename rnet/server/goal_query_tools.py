"""``list_goals``：读本任务的目标与它们的完成度。

对应 Go ``agent/tools.go`` 里的 ``list_goals``。规划者用它在每轮开头确认
"还有哪些目标没被证明"，避免重复拆解已完成的目标。
"""

from __future__ import annotations

import json
from typing import Any

from rnet.kernel.tools.custom import CustomTool

LIST_GOALS_TOOL_NAME = "list_goals"

LIST_GOALS_DESCRIPTION = (
    "列出本任务的目标（goal 节点）及其状态、由它证明出的意图数。"
    "规划下一轮前先看这个：已完成的目标不要再拆，open 的目标才需要新意图。"
)

LIST_GOALS_SCHEMA: dict[str, Any] = {
    "type": "object",
    "properties": {
        "state": {
            "type": "string",
            "description": "只看某个状态：open/proven/failed；留空=全部",
        },
        "limit": {"type": ["integer", "string"], "description": "最多返回多少条（默认 30）"},
    },
    "required": [],
}


def _as_int(value: Any, default: int = 0) -> int:
    try:
        return int(value)
    except (TypeError, ValueError):
        return default


def _store_of(server: Any, task_id: int) -> tuple[Any, Any]:
    db = getattr(server, "db", None)
    if db is None and hasattr(server, "pg"):
        try:
            db = server.pg()
        except Exception:  # noqa: BLE001
            db = None
    if db is None:
        return None, None
    try:
        task = db.get_task(int(task_id))
    except Exception:  # noqa: BLE001
        return db, None
    if task is None:
        return db, None
    try:
        return db, db.exploration(_as_int(getattr(task, "exploration_id", 0)))
    except Exception:  # noqa: BLE001
        return db, None


def list_goals(store: Any, payload: dict[str, Any]) -> dict[str, Any]:
    state_filter = str((payload or {}).get("state") or "").strip().lower()
    try:
        limit = int((payload or {}).get("limit") or 30)
    except (TypeError, ValueError):
        limit = 30

    try:
        goals = store.list_by_kind("goal", 500) or []
        edges = store.edges(2000) or []
    except Exception as exc:  # noqa: BLE001
        return {"error": "读取目标失败: " + str(exc)[:160]}

    proves: dict[int, list[int]] = {}
    for edge in edges:
        if str(getattr(edge, "rel", "")) == "proves":
            proves.setdefault(int(getattr(edge, "from_id", 0)), []).append(
                int(getattr(edge, "to_id", 0))
            )

    out = []
    for goal in goals:
        state = str(getattr(goal, "state", "") or "")
        if state_filter and state != state_filter:
            continue
        payload_data = getattr(goal, "payload", None) or {}
        text = ""
        if isinstance(payload_data, dict):
            text = str(payload_data.get("text") or payload_data.get("summary") or "")
        goal_id = int(getattr(goal, "id", 0) or 0)
        out.append(
            {
                "id": goal_id,
                "state": state,
                "text": text[:300],
                "proves": len(proves.get(goal_id, [])),
                "created_at": str(getattr(goal, "created_at", "") or ""),
            }
        )
        if len(out) >= limit:
            break
    return {"count": len(out), "goals": out}


def list_goals_tool(server: Any, task_id: int) -> CustomTool | None:
    _db, store = _store_of(server, task_id)
    if store is None:
        return None

    def run(payload: dict[str, Any], _workdir: str = "") -> str:
        return json.dumps(list_goals(store, payload or {}), ensure_ascii=False)

    return CustomTool(
        name=LIST_GOALS_TOOL_NAME,
        description=LIST_GOALS_DESCRIPTION,
        input_schema=dict(LIST_GOALS_SCHEMA),
        fn=run,
    )


__all__ = ["LIST_GOALS_SCHEMA", "LIST_GOALS_TOOL_NAME", "list_goals", "list_goals_tool"]