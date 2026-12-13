"""工具调用拦截规则与待审队列。

``InterceptAudit`` 定义在 ``intercept_detail.go``(尚未翻译);这里先用任意可
JSON 序列化的对象占位,该文件翻译后改为导入具体类型即可。
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any

from .db import DB, DbError


@dataclass(slots=True)
class InterceptRule:
    """一条拦截规则。"""

    id: int = 0
    name: str = ""
    enabled: bool = False
    priority: int = 0
    match_target: str = ""
    match_type: str = ""
    pattern: str = ""
    action: str = ""
    message: str = ""
    timeout_enabled: bool = False
    timeout_seconds: int = 0
    timeout_action: str = ""
    created_at: datetime | None = None
    updated_at: datetime | None = None


@dataclass(slots=True)
class InterceptPending:
    """一条待审记录。"""

    id: int = 0
    rule_id: int | None = None
    conversation_id: int | None = None
    task_id: str | None = None
    agent_name: str = ""
    tool_name: str = ""
    tool_input: Any = field(default_factory=dict)   # JSON
    status: str = ""
    decision_source: str = ""
    reason: str = ""    # 规则 message 或模型判定理由(前缀 [模型])
    decided_at: datetime | None = None
    created_at: datetime | None = None


#: 规则列(14 列)。
INTERCEPT_RULE_COLS = (
    "id, name, enabled, priority, match_target, match_type, pattern, action, message, "
    "timeout_enabled, timeout_seconds, timeout_action, created_at, updated_at"
)

#: 待审列(12 列)。
INTERCEPT_PENDING_COLS = (
    "id, rule_id, conversation_id, task_id, agent_name, tool_name, tool_input, "
    "status, reason, decided_at, created_at, decision_source"
)


def scan_intercept_rule(row: tuple[Any, ...] | None) -> tuple[InterceptRule, bool]:
    """扫描一行规则。"""
    if row is None:
        return InterceptRule(), False
    return (
        InterceptRule(
            id=int(row[0]),
            name=str(row[1] or ""),
            enabled=bool(row[2]),
            priority=int(row[3] or 0),
            match_target=str(row[4] or ""),
            match_type=str(row[5] or ""),
            pattern=str(row[6] or ""),
            action=str(row[7] or ""),
            message=str(row[8] or ""),
            timeout_enabled=bool(row[9]),
            timeout_seconds=int(row[10] or 0),
            timeout_action=str(row[11] or ""),
            created_at=row[12],
            updated_at=row[13],
        ),
        True,
    )


def scan_intercept_pending(row: tuple[Any, ...] | None) -> tuple[InterceptPending, bool]:
    """扫描一行待审。"""
    if row is None:
        return InterceptPending(), False
    raw_input = row[6]
    if isinstance(raw_input, (bytes, bytearray)):
        raw_input = raw_input.decode("utf-8", "replace")
    try:
        tool_input = json.loads(raw_input) if isinstance(raw_input, str) and raw_input else (raw_input or {})
    except ValueError:
        tool_input = {}
    return (
        InterceptPending(
            id=int(row[0]),
            rule_id=None if row[1] is None else int(row[1]),
            conversation_id=None if row[2] is None else int(row[2]),
            task_id=None if row[3] is None else str(row[3]),
            agent_name=str(row[4] or ""),
            tool_name=str(row[5] or ""),
            tool_input=tool_input,
            status=str(row[7] or ""),
            reason=str(row[8] or ""),
            decided_at=row[9],
            created_at=row[10],
            decision_source=str(row[11] or ""),
        ),
        True,
    )


def _list_intercept_rules(self: DB) -> list[InterceptRule]:
    """全部规则(priority DESC, id)。"""
    rows = self.fetch_all(
        "SELECT " + INTERCEPT_RULE_COLS + " FROM intercept_rules ORDER BY priority DESC, id"
    )
    return [scan_intercept_rule(row)[0] for row in rows]


def _create_intercept_rule(
    self: DB,
    name: str,
    match_target: str,
    match_type: str,
    pattern: str,
    action: str,
    message: str,
    priority: int = 0,
    enabled: bool = False,
    timeout_enabled: bool = False,
    timeout_seconds: int = 0,
    timeout_action: str = "",
) -> InterceptRule:
    """新增规则。"""
    row = self.fetch_one(
        """
INSERT INTO intercept_rules(name, enabled, priority, match_target, match_type, pattern, action, message, timeout_enabled, timeout_seconds, timeout_action)
VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
RETURNING """
        + INTERCEPT_RULE_COLS,
        (
            name,
            enabled,
            priority,
            match_target,
            match_type,
            pattern,
            action,
            message,
            timeout_enabled,
            timeout_seconds,
            timeout_action,
        ),
    )
    rule, ok = scan_intercept_rule(row)
    if not ok:
        raise DbError("create intercept rule: RETURNING 没有返回行")
    return rule


def _update_intercept_rule(
    self: DB,
    rule_id: int,
    name: str,
    match_target: str,
    match_type: str,
    pattern: str,
    action: str,
    message: str,
    priority: int = 0,
    enabled: bool = False,
    timeout_enabled: bool = False,
    timeout_seconds: int = 0,
    timeout_action: str = "",
) -> InterceptRule:
    """替换规则的全部可编辑字段。"""
    row = self.fetch_one(
        """
UPDATE intercept_rules
   SET name=%s, enabled=%s, priority=%s, match_target=%s,
       match_type=%s, pattern=%s, action=%s, message=%s,
       timeout_enabled=%s, timeout_seconds=%s, timeout_action=%s
WHERE id=%s
RETURNING """
        + INTERCEPT_RULE_COLS,
        (
            name,
            enabled,
            priority,
            match_target,
            match_type,
            pattern,
            action,
            message,
            timeout_enabled,
            timeout_seconds,
            timeout_action,
            rule_id,
        ),
    )
    rule, ok = scan_intercept_rule(row)
    if not ok:
        raise DbError(f"intercept rule {rule_id} not found")
    return rule


def _delete_intercept_rule(self: DB, rule_id: int) -> None:
    """删除规则。"""
    self.exec("DELETE FROM intercept_rules WHERE id=%s", (rule_id,))


def _toggle_intercept_rule(self: DB, rule_id: int, enabled: bool) -> None:
    """切换启用状态。"""
    self.exec("UPDATE intercept_rules SET enabled=%s WHERE id=%s", (enabled, rule_id))


def intercept_source(rule_id: int, reason: str) -> str:
    """推断决策来源。"""
    if rule_id != 0:
        return "rule"
    if (reason or "").startswith("[模型]"):
        return "model"
    return "unknown"


def first_audit(audits: list[Any] | None) -> str | None:
    """把第一个审计对象序列化成 JSON。"""
    if not audits or audits[0] is None:
        return None
    try:
        return json.dumps(audits[0], ensure_ascii=False, separators=(",", ":"), default=str)
    except (TypeError, ValueError):
        return None


def _tool_input_json(payload: Any) -> str:
    if payload is None or payload == b"" or payload == "":
        return "{}"
    if isinstance(payload, (bytes, bytearray)):
        payload = payload.decode("utf-8", "replace")
    if isinstance(payload, str):
        return payload or "{}"
    return json.dumps(payload, ensure_ascii=False, separators=(",", ":"))


def _create_intercept_pending(
    self: DB,
    rule_id: int,
    conv_id: int,
    task_id: str,
    agent_name: str,
    tool_name: str,
    tool_input: Any,
    reason: str,
    audits: list[Any] | None = None,
) -> int:
    """插入一条待审记录(status 默认 'pending')。

    ``conv_id == 0`` → conversation_id 存 NULL(后台任务);
    ``task_id == ""`` → task_id 存 NULL;``rule_id == 0`` → NULL(LLM 兜底裁判)。
    """
    row = self.fetch_one(
        """
INSERT INTO intercept_pending(rule_id, conversation_id, task_id, agent_name, tool_name, tool_input, reason, decision_source, audit)
VALUES (%s, %s, %s, %s, %s, %s::jsonb, %s, %s, %s::jsonb) RETURNING id""",
        (
            rule_id if rule_id != 0 else None,
            conv_id if conv_id != 0 else None,
            task_id if task_id != "" else None,
            agent_name,
            tool_name,
            _tool_input_json(tool_input),
            reason,
            intercept_source(rule_id, reason),
            first_audit(audits),
        ),
    )
    if row is None:
        raise DbError("create intercept pending: RETURNING 没有返回 id")
    return int(row[0])


def _decide_intercept_pending(self: DB, pending_id: int, status: str) -> None:
    """更新待审状态(allowed/denied/timeout)。"""
    self.exec(
        "UPDATE intercept_pending SET status=%s, decided_at=NOW() WHERE id=%s",
        (status, pending_id),
    )


def _create_decided_intercept(
    self: DB,
    rule_id: int,
    conv_id: int,
    task_id: str,
    agent_name: str,
    tool_name: str,
    tool_input: Any,
    status: str,
    reason: str,
    audits: list[Any] | None = None,
) -> int:
    """直接插入一条**已是终态**的记录(允许/拒绝的规则命中留痕)。

    这些规则不阻塞、无需人工操作,所以和 ``create_intercept_pending``(从 pending
    开始)不同,这里直接记录结果。
    """
    row = self.fetch_one(
        """
INSERT INTO intercept_pending(rule_id, conversation_id, task_id, agent_name, tool_name, tool_input, status, reason, decided_at, decision_source, audit)
VALUES (%s, %s, %s, %s, %s, %s::jsonb, %s, %s, NOW(), %s, %s::jsonb) RETURNING id""",
        (
            rule_id if rule_id != 0 else None,
            conv_id if conv_id != 0 else None,
            task_id if task_id != "" else None,
            agent_name,
            tool_name,
            _tool_input_json(tool_input),
            status,
            reason,
            intercept_source(rule_id, reason),
            first_audit(audits),
        ),
    )
    if row is None:
        raise DbError("create decided intercept: RETURNING 没有返回 id")
    return int(row[0])


def _list_pending_intercepts(self: DB) -> list[InterceptPending]:
    """全部未解决的审批请求(最新在前)。"""
    rows = self.fetch_all(
        "SELECT " + INTERCEPT_PENDING_COLS
        + " FROM intercept_pending WHERE status='pending' ORDER BY created_at DESC"
    )
    return [scan_intercept_pending(row)[0] for row in rows]


def _get_intercept_pending(self: DB, pending_id: int) -> InterceptPending | None:
    """按 id 取一条待审;不存在返回 None。"""
    pending, found = scan_intercept_pending(
        self.fetch_one(
            "SELECT " + INTERCEPT_PENDING_COLS + " FROM intercept_pending WHERE id=%s",
            (pending_id,),
        )
    )
    return pending if found else None


#: 旧行缺 decision_source 时按展示来源回填。
APPROVAL_DECISION_SOURCE = """COALESCE(NULLIF(ip.decision_source,''), CASE
 WHEN ip.rule_id IS NOT NULL THEN 'rule'
 WHEN ip.reason LIKE '[模型]%%' THEN 'model' ELSE 'unknown' END)"""

APPROVAL_ROW_COLUMNS = (
    "ip.id, ip.rule_id, ip.conversation_id, ip.task_id, ip.agent_name,\n"
    "       ip.tool_name, ip.tool_input, ip.status, ip.reason, ip.decided_at, ip.created_at, "
    + APPROVAL_DECISION_SOURCE
    + """,
       COALESCE(c.title,'') AS conv_title,
       COALESCE(c.agent_key,'') AS conv_agent_key,
       COALESCE(ir.name,'') AS rule_name"""
)

APPROVAL_ROW_JOINS = """
FROM intercept_pending ip
LEFT JOIN conversations c ON c.id = ip.conversation_id
LEFT JOIN intercept_rules ir ON ir.id = ip.rule_id"""

APPROVAL_ROW_SELECT = "SELECT " + APPROVAL_ROW_COLUMNS + APPROVAL_ROW_JOINS
APPROVAL_ROW_SELECT_WITH_AUDIT = "SELECT " + APPROVAL_ROW_COLUMNS + ", ip.audit" + APPROVAL_ROW_JOINS


@dataclass(slots=True)
class InterceptApprovalRow:
    """待审记录 + 会话/规则信息。"""

    pending: InterceptPending = field(default_factory=InterceptPending)
    conv_title: str = ""
    conv_agent_key: str = ""
    rule_name: str = ""

    def to_dict(self) -> dict[str, Any]:
        p = self.pending
        out: dict[str, Any] = {
            "id": p.id,
            "rule_id": p.rule_id,
            "conversation_id": p.conversation_id,
            "task_id": p.task_id,
            "agent_name": p.agent_name,
            "tool_name": p.tool_name,
            "tool_input": p.tool_input,
            "status": p.status,
            "reason": p.reason,
            "decision_source": p.decision_source,
            "conv_title": self.conv_title,
            "conv_agent_key": self.conv_agent_key,
            "rule_name": self.rule_name,
        }
        if p.decided_at is not None:
            out["decided_at"] = p.decided_at.isoformat()
        if p.created_at is not None:
            out["created_at"] = p.created_at.isoformat()
        return out


def scan_intercept_approval_row(row: tuple[Any, ...] | None) -> tuple[InterceptApprovalRow, bool]:
    """扫描一行审批行(15 列)。"""
    pending, found = scan_intercept_pending(row[:12] if row is not None else None)
    if not found:
        return InterceptApprovalRow(), False
    return (
        InterceptApprovalRow(
            pending=pending,
            conv_title=str(row[12] or ""),
            conv_agent_key=str(row[13] or ""),
            rule_name=str(row[14] or ""),
        ),
        True,
    )


def _list_all_intercepts(self: DB, limit: int) -> list[InterceptApprovalRow]:
    """最近 limit 条审批行(含会话/规则)。"""
    rows = self.fetch_all(
        APPROVAL_ROW_SELECT + " ORDER BY ip.created_at DESC LIMIT %s", (limit,)
    )
    return [scan_intercept_approval_row(row)[0] for row in rows]


@dataclass(slots=True)
class InterceptApprovalFilter:
    """审批列表过滤(状态 / 决策来源)。"""

    status: str = ""
    decision_source: str = ""


def _list_intercepts_page(
    self: DB, task_id: str, page: int = 0, size: int = 0, filter_obj: InterceptApprovalFilter | None = None
) -> tuple[list[InterceptApprovalRow], int]:
    """分页审批列表(1 基页码)。"""
    filters = filter_obj or InterceptApprovalFilter()
    current = page if page >= 1 else 1
    page_size = 20 if size <= 0 else min(size, 100)
    offset = (current - 1) * page_size

    conditions: list[str] = []
    args: list[Any] = []

    def add(column: str, value: str) -> None:
        if value:
            args.append(value)
            conditions.append(column + "=%s")

    add("ip.task_id", task_id)
    add("ip.status", filters.status)
    add(APPROVAL_DECISION_SOURCE, filters.decision_source)
    where = (" WHERE " + " AND ".join(conditions)) if conditions else ""

    count_row = self.fetch_one(
        "SELECT COUNT(*) FROM intercept_pending ip" + where, tuple(args)
    )
    total = int(count_row[0] or 0) if count_row else 0

    rows = self.fetch_all(
        APPROVAL_ROW_SELECT + where
        + " ORDER BY ip.created_at DESC, ip.id DESC LIMIT %s OFFSET %s",
        tuple([*args, page_size, offset]),
    )
    return [scan_intercept_approval_row(row)[0] for row in rows], total


def _list_task_intercepts(self: DB, task_id: str) -> list[InterceptApprovalRow]:
    """某任务的全部审批行(最新在前)。"""
    rows = self.fetch_all(
        APPROVAL_ROW_SELECT + " WHERE ip.task_id=%s ORDER BY ip.created_at DESC", (task_id,)
    )
    return [scan_intercept_approval_row(row)[0] for row in rows]


DB.list_intercept_rules = _list_intercept_rules  # type: ignore[attr-defined]
DB.create_intercept_rule = _create_intercept_rule  # type: ignore[attr-defined]
DB.update_intercept_rule = _update_intercept_rule  # type: ignore[attr-defined]
DB.delete_intercept_rule = _delete_intercept_rule  # type: ignore[attr-defined]
DB.toggle_intercept_rule = _toggle_intercept_rule  # type: ignore[attr-defined]
DB.create_intercept_pending = _create_intercept_pending  # type: ignore[attr-defined]
DB.decide_intercept_pending = _decide_intercept_pending  # type: ignore[attr-defined]
DB.create_decided_intercept = _create_decided_intercept  # type: ignore[attr-defined]
DB.list_pending_intercepts = _list_pending_intercepts  # type: ignore[attr-defined]
DB.get_intercept_pending = _get_intercept_pending  # type: ignore[attr-defined]
DB.list_all_intercepts = _list_all_intercepts  # type: ignore[attr-defined]
DB.list_intercepts_page = _list_intercepts_page  # type: ignore[attr-defined]
DB.list_all_intercepts_page = lambda self, page, size, filter_obj: _list_intercepts_page(self, "", page, size, filter_obj)  # type: ignore[attr-defined]
DB.list_task_intercepts = _list_task_intercepts  # type: ignore[attr-defined]
DB.list_task_intercepts_page = lambda self, task_id, page, size, filter_obj: _list_intercepts_page(self, task_id, page, size, filter_obj)  # type: ignore[attr-defined]