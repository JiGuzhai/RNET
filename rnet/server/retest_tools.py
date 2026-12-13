"""漏洞复测工具：``get_finding_retest_context`` / ``record_finding_retest_result``。

对应 Go ``server/finding_retests.go``。retester agent 被派去复核一条已登记的漏洞，
它先读上下文（原漏洞 + 证据 + 历史复测 + 会话），实际打一遍，然后写结论。

verdict 取值（与 DB 层 / Go 一致）::

    reproduced   复现成功，漏洞仍在
    fixed        已修复
    inconclusive 无法判定（目标不可达/环境变化/被拦截）
"""

from __future__ import annotations

import json
from typing import Any

from rnet.kernel.tools.custom import CustomTool

GET_CONTEXT_TOOL_NAME = "get_finding_retest_context"
RECORD_RESULT_TOOL_NAME = "record_finding_retest_result"

#: 与 DB 层（db/finding_retests.py）一致：reproduced / fixed / inconclusive
VERDICTS = ("reproduced", "fixed", "inconclusive")

GET_CONTEXT_DESCRIPTION = (
    "读取当前复测会话关联的漏洞证据快照、复测状态、补充说明与当前任务约束。"
    "无参数，只能读取本会话。"
)

GET_CONTEXT_SCHEMA: dict[str, Any] = {
    "type": "object",
    "properties": {
        "finding_id": {
            "type": ["integer", "string"],
            "description": "兼容参数：没有会话上下文时，用它找该漏洞的复测记录",
        },
        "conversation_id": {
            "type": ["integer", "string"],
            "description": "兼容参数：一般不填，由运行时注入",
        },
    },
    "required": [],
}

RECORD_RESULT_DESCRIPTION = (
    "写入本次复测结论。verdict 必须是 confirmed/fixed/unclear/blocked 之一；"
    "summary 一句话说结论；evidence 一行关键证据（命令 + 关键输出）。"
    "写完后这次复测即结束。"
)

RECORD_RESULT_SCHEMA: dict[str, Any] = {
    "type": "object",
    "properties": {
        "verdict": {
            "type": "string",
            "enum": list(VERDICTS),
            "description": "reproduced=仍可复现 / fixed=已修复 / inconclusive=无法判定",
        },
        "summary": {"type": "string", "description": "一句话结论"},
        "evidence": {"type": "string", "description": "一行关键证据"},
        "conversation_id": {
            "type": ["integer", "string"],
            "description": "复测会话 id（一般不用填，由运行时提供）",
        },
    },
    "required": ["verdict", "summary", "evidence"],
}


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


def _db_of(server: Any) -> Any:
    db = getattr(server, "db", None)
    if db is None and hasattr(server, "pg"):
        try:
            db = server.pg()
        except Exception:  # noqa: BLE001
            db = None
    return db


# ---------------------------------------------------------------------------
def _iso_time(value: Any) -> str:
    """时间 → RFC3339（对齐 Go 的 time.Time JSON）。"""
    from datetime import datetime, timezone

    if not isinstance(value, datetime):
        return "" if value is None else str(value)
    if value.tzinfo is None:
        value = value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _snapshot_object(snapshot: Any) -> Any:
    """``FindingRetest.snapshot`` 是 JSON 文本；解成对象（Go 是 RawMessage）。"""
    if not snapshot:
        return None
    if isinstance(snapshot, (dict, list)):
        return snapshot
    try:
        return json.loads(str(snapshot))
    except (TypeError, ValueError):
        return None


def _retest_payload(retest: Any) -> dict[str, Any]:
    """``FindingRetest`` → 与 Go 结构体同名字段（含 snapshot）。"""
    conversation_id = getattr(retest, "conversation_id", None)
    data: dict[str, Any] = {
        "id": int(getattr(retest, "id", 0) or 0),
        "finding_id": int(getattr(retest, "finding_id", 0) or 0),
        "conversation_id": None if conversation_id is None else int(conversation_id),
        "status": str(getattr(retest, "status", "") or ""),
        "verdict": str(getattr(retest, "verdict", "") or ""),
        "notes": str(getattr(retest, "notes", "") or ""),
        "summary": str(getattr(retest, "summary", "") or ""),
        "evidence": str(getattr(retest, "evidence", "") or ""),
        "error": str(getattr(retest, "error", "") or ""),
        "created_at": _iso_time(getattr(retest, "created_at", None)),
        "started_at": _iso_time(getattr(retest, "started_at", None)),
        "finished_at": _iso_time(getattr(retest, "finished_at", None)),
    }
    snapshot = _snapshot_object(getattr(retest, "snapshot", ""))
    if snapshot is not None:
        data["snapshot"] = snapshot
    return data


def _current_constraints(db: Any, finding: Any) -> list[dict[str, Any]]:
    """该漏洞所属任务的约束（Go ``task.Store.ListConstraints()``）。"""
    task_id = getattr(finding, "task_id", None) if finding is not None else None
    if not task_id:
        return []
    try:
        task = db.get_task(int(task_id))
        exploration_id = int(getattr(task, "exploration_id", 0) or 0)
        store = db.exploration(exploration_id)
        rows = store.list_constraints() or []
    except Exception:  # noqa: BLE001 - 读约束失败不该让整次复测读不到上下文
        return []
    return [
        {
            "id": int(getattr(row, "id", 0) or 0),
            "kind": str(getattr(row, "kind", "") or ""),
            "text": str(getattr(row, "text", "") or ""),
            "origin": str(getattr(row, "origin", "") or ""),
            "created_at": _iso_time(getattr(row, "created_at", None)),
        }
        for row in rows
    ]


def _resolve_retest(
    db: Any, payload: dict[str, Any], conversation_id: int = 0
) -> Any:
    """按会话（首选）或 ``finding_id``（兼容）定位本次复测记录。"""
    conv = _as_int((payload or {}).get("conversation_id")) or int(conversation_id or 0)
    if conv > 0:
        try:
            retest = db.finding_retest_for_conversation(conv)
        except Exception:  # noqa: BLE001
            retest = None
        if retest is not None:
            return retest
        # 会话上下文存在时不回退到 finding_id：Go 明确禁止用参数把结果指到
        # 别的漏洞/会话上。
        return None

    finding_id = _as_int((payload or {}).get("finding_id"))
    if finding_id <= 0:
        return None
    try:
        items = db.list_finding_retests(finding_id) or []
    except Exception:  # noqa: BLE001
        items = []
    active = [item for item in items if str(getattr(item, "status", "")) in ("pending", "running")]
    if active:
        return active[0]
    return items[0] if items else None


def get_finding_retest_context(
    db: Any, payload: dict[str, Any] | None = None, *, conversation_id: int = 0
) -> dict[str, Any]:
    """读取本会话关联的复测上下文。对应 Go ``findingRetestTools`` 的第一个工具。

    Go 语义：**无参数**，从运行时会话上下文取 retest，返回
    ``{"retest": ..., "current_constraints": [...]}``（retest 含 snapshot）。
    Python 额外保留可选 ``finding_id``：没有会话上下文时（例如 CLI/测试）用它
    找该漏洞的复测记录。
    """
    payload = payload or {}
    conv = _as_int(payload.get("conversation_id")) or int(conversation_id or 0)
    retest = _resolve_retest(db, payload, conversation_id)
    if retest is None:
        if conv > 0:
            return {"error": "当前会话未关联复测记录，请从漏洞详情发起复测"}
        finding_id = _as_int(payload.get("finding_id"))
        if finding_id > 0:
            return {"error": "漏洞 #%d 没有复测记录" % finding_id}
        return {"error": "缺少会话上下文：请在复测会话中调用，或传入 finding_id"}

    finding_id = int(getattr(retest, "finding_id", 0) or 0)
    finding = None
    getter = getattr(db, "get_finding", None)
    if callable(getter) and finding_id > 0:
        try:
            finding = getter(finding_id)
        except Exception:  # noqa: BLE001
            finding = None
    return {
        "retest": _retest_payload(retest),
        "current_constraints": _current_constraints(db, finding),
    }


def record_finding_retest_result(db: Any, payload: dict[str, Any], *, conversation_id: int = 0) -> dict[str, Any]:
    verdict = str((payload or {}).get("verdict") or "").strip().lower()
    if verdict not in VERDICTS:
        return {"error": "verdict 必须是 " + "/".join(VERDICTS)}
    summary = str((payload or {}).get("summary") or "").strip()
    if not summary:
        return {"error": "summary 不能为空"}
    evidence = str((payload or {}).get("evidence") or "").strip()
    conv = _as_int((payload or {}).get("conversation_id")) or int(conversation_id or 0)
    if conv <= 0:
        return {"error": "缺少 conversation_id，无法写入复测结果"}
    try:
        db.record_finding_retest_result(conv, verdict, summary, evidence)
    except Exception as exc:  # noqa: BLE001
        return {"error": "写入失败: " + str(exc)[:200]}
    return {"ok": True, "conversation_id": conv, "verdict": verdict}


# ---------------------------------------------------------------------------
def get_finding_retest_context_tool(
    server: Any, conversation_id: int = 0
) -> CustomTool | None:
    db = _db_of(server)
    if db is None:
        return None
    # 工厂在运行时注入 conversation_id 的窗口内构造，必须把值捕获下来。
    conv = int(conversation_id or 0) or _as_int(getattr(server, "conversation_id", 0))

    def run(payload: dict[str, Any], _workdir: str = "") -> str:
        return json.dumps(
            get_finding_retest_context(db, payload or {}, conversation_id=conv),
            ensure_ascii=False,
        )

    return CustomTool(
        name=GET_CONTEXT_TOOL_NAME,
        description=GET_CONTEXT_DESCRIPTION,
        input_schema=dict(GET_CONTEXT_SCHEMA),
        fn=run,
    )


def record_finding_retest_result_tool(server: Any, conversation_id: int = 0) -> CustomTool | None:
    db = _db_of(server)
    if db is None:
        return None
    conv = int(conversation_id or 0)

    def run(payload: dict[str, Any], _workdir: str = "") -> str:
        return json.dumps(
            record_finding_retest_result(db, payload or {}, conversation_id=conv),
            ensure_ascii=False,
        )

    return CustomTool(
        name=RECORD_RESULT_TOOL_NAME,
        description=RECORD_RESULT_DESCRIPTION,
        input_schema=dict(RECORD_RESULT_SCHEMA),
        fn=run,
    )


def retest_tools(server: Any, conversation_id: int = 0) -> list[CustomTool]:
    out: list[CustomTool] = []
    for factory in (
        lambda: get_finding_retest_context_tool(server, conversation_id),
        lambda: record_finding_retest_result_tool(server, conversation_id),
    ):
        tool = factory()
        if tool is not None:
            out.append(tool)
    return out


__all__ = [
    "GET_CONTEXT_SCHEMA",
    "GET_CONTEXT_TOOL_NAME",
    "RECORD_RESULT_SCHEMA",
    "RECORD_RESULT_TOOL_NAME",
    "VERDICTS",
    "get_finding_retest_context",
    "get_finding_retest_context_tool",
    "record_finding_retest_result",
    "record_finding_retest_result_tool",
    "retest_tools",
]