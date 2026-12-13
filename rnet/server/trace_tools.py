"""Worker 执行流工具：``get_worker_trace`` / ``list_worker_traces`` / ``search_all_worker_traces``。

对应 Go ``agent/tools.go`` 的同名工具。用途是让规划者/主 agent **回看某个 worker
到底干了什么**：它调了哪些命令、看到什么输出、因为什么失败。这是避免重复劳动、
以及判断"这条意图该不该放弃"的唯一依据。
"""

from __future__ import annotations

import json
from typing import Any

from rnet.kernel.tools.custom import CustomTool

GET_WORKER_TRACE_TOOL_NAME = "get_worker_trace"
LIST_WORKER_TRACES_TOOL_NAME = "list_worker_traces"
SEARCH_ALL_WORKER_TRACES_TOOL_NAME = "search_all_worker_traces"

GET_WORKER_TRACE_DESCRIPTION = (
    "读取某个意图/节点的完整执行流水（每条记录含 worker、工具名、是否报错、摘要）。"
    "用于复盘某个 worker 到底执行了什么、在哪一步失败。"
)

GET_WORKER_TRACE_SCHEMA: dict[str, Any] = {
    "type": "object",
    "properties": {
        "node_id": {"type": ["integer", "string"], "description": "意图或事实节点的 id"},
        "limit": {"type": ["integer", "string"], "description": "最多返回多少条（默认 60）"},
        "only_errors": {"type": "boolean", "description": "只看报错的记录"},
        "tool": {"type": "string", "description": "只保留某个工具名（如 Bash）"},
    },
    "required": ["node_id"],
}

LIST_WORKER_TRACES_DESCRIPTION = (
    "列出本任务所有意图的执行流条目数与最后一条摘要，用于判断哪些意图跑过、跑多深。"
)

LIST_WORKER_TRACES_SCHEMA: dict[str, Any] = {
    "type": "object",
    "properties": {
        "limit": {"type": ["integer", "string"], "description": "最多返回多少个意图（默认 20）"},
        "state": {"type": "string", "description": "只看某个状态的意图（open/running/done/failed）"},
    },
    "required": [],
}

SEARCH_ALL_WORKER_TRACES_DESCRIPTION = (
    "在所有 worker 的执行流里全文搜索（命令、输出摘要、工具名）。"
    "用于找'谁在哪里见过这个报错/这个字符串'，避免重复试探。"
)

SEARCH_ALL_WORKER_TRACES_SCHEMA: dict[str, Any] = {
    "type": "object",
    "properties": {
        "q": {"type": "string", "description": "搜索关键词（大小写不敏感）"},
        "limit": {"type": ["integer", "string"], "description": "最多返回多少条（默认 40）"},
    },
    "required": ["q"],
}


# ---------------------------------------------------------------------------
def _as_int(value: Any, default: int = 0) -> int:
    if value is None or value == "":
        return default
    try:
        return int(value)
    except (TypeError, ValueError):
        try:
            return int(str(value).strip().lstrip("#"))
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
        task = db.get_task(int(task_id or 0))
    except Exception:  # noqa: BLE001
        return db, None
    if task is None:
        # task_id=0 是“无任务上下文”的装配探针（chat/工具健康检查会用到）。
        # list_worker_traces 等读工具可以挂在空 exploration 上；真正调用只会返回空结果。
        if int(task_id or 0) == 0:
            try:
                return db, db.exploration(0)
            except Exception:  # noqa: BLE001
                return db, None
        return db, None
    try:
        return db, db.exploration(_as_int(getattr(task, "exploration_id", 0)))
    except Exception:  # noqa: BLE001
        return db, None


def _row(row: Any) -> dict[str, Any]:
    return {
        "id": int(getattr(row, "id", 0) or 0),
        "node_id": getattr(row, "node_id", None),
        "worker": str(getattr(row, "worker", "") or ""),
        "kind": str(getattr(row, "kind", "") or ""),
        "tool": str(getattr(row, "tool", "") or ""),
        "is_error": bool(getattr(row, "is_error", False)),
        "summary": str(getattr(row, "summary", "") or "")[:500],
        "at": str(getattr(row, "created_at", "") or ""),
        "source_task_id": int(getattr(row, "source_task_id", 0) or 0),
        "inherited": bool(getattr(row, "inherited", False)),
    }


def get_worker_trace(store: Any, payload: dict[str, Any]) -> dict[str, Any]:
    node_id = _as_int((payload or {}).get("node_id"))
    if node_id <= 0:
        return {"error": "node_id 必须是正整数"}
    limit = _as_int((payload or {}).get("limit"), 60) or 60
    only_errors = bool((payload or {}).get("only_errors"))
    tool = str((payload or {}).get("tool") or "").strip().lower()

    try:
        rows = store.activity_trace(node_id, max(limit * 4, limit)) or []
    except Exception as exc:  # noqa: BLE001
        return {"error": "读取执行流失败: " + str(exc)[:160]}

    items = []
    for row in rows:
        if only_errors and not bool(getattr(row, "is_error", False)):
            continue
        if tool and tool not in str(getattr(row, "tool", "") or "").lower():
            continue
        items.append(_row(row))
        if len(items) >= limit:
            break
    return {"node_id": node_id, "count": len(items), "trace": items}


def list_worker_traces(store: Any, payload: dict[str, Any]) -> dict[str, Any]:
    limit = _as_int((payload or {}).get("limit"), 20) or 20
    state_filter = str((payload or {}).get("state") or "").strip().lower()
    try:
        intents = store.list_by_kind("intent", 200) or []
    except Exception as exc:  # noqa: BLE001
        return {"error": "读取意图失败: " + str(exc)[:160]}

    out = []
    for intent in intents:
        state = str(getattr(intent, "state", "") or "")
        if state_filter and state != state_filter:
            continue
        intent_id = int(getattr(intent, "id", 0) or 0)
        try:
            rows = store.activity_trace(intent_id, 200) or []
        except Exception:  # noqa: BLE001
            rows = []
        errors = sum(1 for row in rows if bool(getattr(row, "is_error", False)))
        payload_data = getattr(intent, "payload", None) or {}
        text = ""
        if isinstance(payload_data, dict):
            text = str(payload_data.get("summary") or payload_data.get("text") or "")
        out.append(
            {
                "id": intent_id,
                "state": state,
                "text": text[:200],
                "steps": len(rows),
                "errors": errors,
                "last": (str(getattr(rows[-1], "summary", "") or "")[:200] if rows else ""),
            }
        )
        if len(out) >= limit:
            break
    return {"count": len(out), "intents": out}


def search_all_worker_traces(store: Any, payload: dict[str, Any]) -> dict[str, Any]:
    query = str((payload or {}).get("q") or "").strip()
    if not query:
        return {"error": "q 不能为空"}
    limit = _as_int((payload or {}).get("limit"), 40) or 40
    try:
        rows = store.activity_trace_search(None, query, limit) or []
    except Exception as exc:  # noqa: BLE001
        return {"error": "搜索执行流失败: " + str(exc)[:160]}
    items = [_row(row) for row in rows[:limit]]
    return {"q": query, "count": len(items), "trace": items}


# ---------------------------------------------------------------------------
def get_worker_trace_tool(server: Any, task_id: int) -> CustomTool | None:
    _db, store = _store_of(server, task_id)
    if store is None:
        return None

    def run(payload: dict[str, Any], _workdir: str = "") -> str:
        return json.dumps(get_worker_trace(store, payload or {}), ensure_ascii=False)

    return CustomTool(
        name=GET_WORKER_TRACE_TOOL_NAME,
        description=GET_WORKER_TRACE_DESCRIPTION,
        input_schema=dict(GET_WORKER_TRACE_SCHEMA),
        fn=run,
    )


def list_worker_traces_tool(server: Any, task_id: int) -> CustomTool | None:
    _db, store = _store_of(server, task_id)
    if store is None:
        return None

    def run(payload: dict[str, Any], _workdir: str = "") -> str:
        return json.dumps(list_worker_traces(store, payload or {}), ensure_ascii=False)

    return CustomTool(
        name=LIST_WORKER_TRACES_TOOL_NAME,
        description=LIST_WORKER_TRACES_DESCRIPTION,
        input_schema=dict(LIST_WORKER_TRACES_SCHEMA),
        fn=run,
    )


def search_all_worker_traces_tool(server: Any, task_id: int) -> CustomTool | None:
    _db, store = _store_of(server, task_id)
    if store is None:
        return None

    def run(payload: dict[str, Any], _workdir: str = "") -> str:
        return json.dumps(search_all_worker_traces(store, payload or {}), ensure_ascii=False)

    return CustomTool(
        name=SEARCH_ALL_WORKER_TRACES_TOOL_NAME,
        description=SEARCH_ALL_WORKER_TRACES_DESCRIPTION,
        input_schema=dict(SEARCH_ALL_WORKER_TRACES_SCHEMA),
        fn=run,
    )


def trace_tools(server: Any, task_id: int) -> list[CustomTool]:
    out: list[CustomTool] = []
    for factory in (get_worker_trace_tool, list_worker_traces_tool, search_all_worker_traces_tool):
        tool = factory(server, task_id)
        if tool is not None:
            out.append(tool)
    return out


__all__ = [
    "GET_WORKER_TRACE_SCHEMA",
    "GET_WORKER_TRACE_TOOL_NAME",
    "LIST_WORKER_TRACES_SCHEMA",
    "LIST_WORKER_TRACES_TOOL_NAME",
    "SEARCH_ALL_WORKER_TRACES_SCHEMA",
    "SEARCH_ALL_WORKER_TRACES_TOOL_NAME",
    "get_worker_trace",
    "get_worker_trace_tool",
    "list_worker_traces",
    "list_worker_traces_tool",
    "search_all_worker_traces",
    "search_all_worker_traces_tool",
    "trace_tools",
]