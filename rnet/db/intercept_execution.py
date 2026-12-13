"""从原始活动行定位一次被拦截的工具调用(供 UI 跳转)。

这是**导航目标**,从原始 activity 行读出,不是模型上下文,**绝不**回退到按命令
文本匹配。
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from .db import DB, DbError
from .exploration import Activity


class InterceptTaskDeleted(DbError):
    """任务已被删除或归档。"""


class InterceptSessionDeleted(DbError):
    """对应会话或执行记录已被删除或不存在。"""


class InterceptExecutionUnavailable(DbError):
    """未找到可唯一关联的原始工具调用。"""


@dataclass(slots=True)
class InterceptExecution:
    """一次工具调用的导航目标。"""

    conversation_id: int | None = None
    task_id: str | None = None
    session: str = ""
    seq: int = 0
    items: list[Activity] = field(default_factory=list)


def same_optional_int64(a: int | None, b: int | None) -> bool:
    """两个可空 int64 是否相等(都 None 也算相等)。"""
    if a is None and b is None:
        return True
    if a is not None and b is not None:
        return a == b
    return False


def same_main_segment(a: int | None, b: int | None) -> bool:
    """两个可空 main_seg 是否相等(None 视为 0)。"""
    return (0 if a is None else a) == (0 if b is None else b)


_CONV_QUERY = (
    "SELECT id, NULL::bigint, COALESCE(worker,''), kind, COALESCE(tool,''), tool_use_id, "
    "is_error, COALESCE(summary,''), created_at, NULL::integer "
    "FROM conversation_activities WHERE conversation_id=%s"
)

_TASK_QUERY = (
    "SELECT id, node_id, COALESCE(worker,''), kind, COALESCE(tool,''), tool_use_id, "
    "is_error, COALESCE(summary,''), created_at, main_seg FROM activity "
    "WHERE exploration_id=(SELECT exploration_id FROM tasks WHERE id=%s AND archived_at IS NULL AND deleted_at IS NULL)"
)


def _activity_from_execution_row(row: tuple[Any, ...]) -> Activity:
    return Activity(
        id=int(row[0]),
        node_id=None if row[1] is None else int(row[1]),
        worker=str(row[2] or ""),
        kind=str(row[3] or ""),
        tool=str(row[4] or ""),
        tool_use_id=str(row[5] or ""),
        is_error=bool(row[6]),
        summary=str(row[7] or ""),
        created_at=row[8],
        main_seg=None if row[9] is None else int(row[9]),
    )


def _get_intercept_execution(self: DB, pending_id: int) -> InterceptExecution:
    """定位一次被拦截的工具调用。

    三条匹配就足够判定重复 ID(不必加载整份 transcript),所以 LIMIT 3。
    """
    approval_detail = self.get_intercept_detail(pending_id)
    if approval_detail is None:
        raise InterceptExecutionUnavailable("未找到可唯一关联的原始工具调用")
    approval = approval_detail.approval
    audit = approval_detail.audit
    if audit is None or audit.correlation != "exact" or not audit.tool_use_id:
        raise InterceptExecutionUnavailable(
            "未找到可唯一关联的原始工具调用；记录可能已删除，或旧审批没有保存关联 ID"
        )

    if approval.pending.conversation_id is not None:
        scope: Any = approval.pending.conversation_id
        query = _CONV_QUERY
    elif approval.pending.task_id is not None:
        try:
            task_id = int(approval.pending.task_id)
        except (TypeError, ValueError) as exc:
            raise InterceptExecutionUnavailable("未找到可唯一关联的原始工具调用") from exc
        if task_id <= 0:
            raise InterceptExecutionUnavailable("未找到可唯一关联的原始工具调用")
        exists = self.fetch_one(
            "SELECT EXISTS(SELECT 1 FROM tasks WHERE id=%s AND archived_at IS NULL AND deleted_at IS NULL)",
            (task_id,),
        )
        if not exists or not exists[0]:
            raise InterceptTaskDeleted("任务已被删除或归档")
        scope = task_id
        query = _TASK_QUERY
    else:
        raise InterceptExecutionUnavailable("未找到可唯一关联的原始工具调用")

    rows = self.fetch_all(
        query
        + " AND tool_use_id=%s AND kind IN ('tool_use','tool_result') ORDER BY id LIMIT 3",
        (scope, audit.tool_use_id),
    )
    out = InterceptExecution(
        conversation_id=approval.pending.conversation_id,
        task_id=approval.pending.task_id,
        items=[_activity_from_execution_row(row) for row in rows],
    )
    if not out.items:
        raise InterceptSessionDeleted("对应会话或执行记录已被删除或不存在")
    if len(out.items) > 2:
        raise InterceptExecutionUnavailable("未找到可唯一关联的原始工具调用")

    call = out.items[0]
    if call.kind != "tool_use" or call.tool != approval.pending.tool_name:
        raise InterceptExecutionUnavailable("未找到可唯一关联的原始工具调用")
    if len(out.items) == 2:
        result = out.items[1]
        if (
            result.kind != "tool_result"
            or result.worker != call.worker
            or (result.tool and result.tool != call.tool)
            or not same_optional_int64(call.node_id, result.node_id)
            or not same_main_segment(call.main_seg, result.main_seg)
        ):
            raise InterceptExecutionUnavailable("未找到可唯一关联的原始工具调用")

    out.seq = call.id
    if approval.pending.conversation_id is None:
        if call.worker == "mainagent":
            seg = 0 if call.main_seg is None else call.main_seg
            out.session = f"main:{seg}"
        elif call.worker == "planner":
            out.session = "plan"
        elif call.node_id is not None:
            out.session = f"intent:{call.node_id}"
        else:
            raise InterceptExecutionUnavailable("未找到可唯一关联的原始工具调用")
    return out


DB.get_intercept_execution = _get_intercept_execution  # type: ignore[attr-defined]