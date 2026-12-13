"""拦截审批的详情、审计快照与结算。

``InterceptAudit`` 在**复核时**捕获,**刻意不进入轮询/列表响应**;旧行没有审计,
而不是重建一份假数据。
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any

from .db import DB, DbError
from .intercept import (
    APPROVAL_ROW_SELECT_WITH_AUDIT,
    InterceptApprovalRow,
    scan_intercept_approval_row,
)


@dataclass(slots=True)
class InterceptContextEntry:
    """一条有界的、记录下来的会话事件(**不是**模型推理)。"""

    kind: str = ""
    tool: str = ""
    tool_use_id: str = ""
    text: str = ""
    is_error: bool = False
    truncated: bool = False


@dataclass(slots=True)
class InterceptAudit:
    """复核时捕获的审计快照。"""

    run_id: str = ""
    tool_use_id: str = ""
    correlation: str = ""     # exact | ambiguous | unavailable
    input_digest: str = ""
    user_message: str = ""
    user_truncated: bool = False
    context: list[InterceptContextEntry] = field(default_factory=list)
    context_truncated: bool = False
    captured_at: datetime | None = None
    model_fallback: bool = False
    model_input: Any = None
    model_input_digest: str = ""
    initial_action: str = ""
    initial_reason: str = ""
    effective_action: str = ""
    decision_reason: str = ""
    rule_name: str = ""
    config_digest: str = ""
    profile_id: int = 0
    execution_status: str = ""
    output: str = ""
    output_truncated: bool = False
    execution_ended_at: datetime | None = None

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "correlation": self.correlation,
            "input_digest": self.input_digest,
            "user_message": self.user_message,
            "context": [
                {
                    "kind": entry.kind,
                    "text": entry.text,
                    **({"tool": entry.tool} if entry.tool else {}),
                    **({"tool_use_id": entry.tool_use_id} if entry.tool_use_id else {}),
                    **({"is_error": entry.is_error} if entry.is_error else {}),
                    **({"truncated": entry.truncated} if entry.truncated else {}),
                }
                for entry in self.context
            ],
            "initial_action": self.initial_action,
            "initial_reason": self.initial_reason,
            "execution_status": self.execution_status,
        }
        optional = (
            ("run_id", self.run_id),
            ("tool_use_id", self.tool_use_id),
            ("user_truncated", self.user_truncated),
            ("context_truncated", self.context_truncated),
            ("model_fallback", self.model_fallback),
            ("model_input", self.model_input),
            ("model_input_digest", self.model_input_digest),
            ("effective_action", self.effective_action),
            ("decision_reason", self.decision_reason),
            ("rule_name", self.rule_name),
            ("config_digest", self.config_digest),
            ("profile_id", self.profile_id),
            ("output", self.output),
            ("output_truncated", self.output_truncated),
        )
        for key, value in optional:
            if value not in (None, "", 0, False):
                out[key] = value
        if self.captured_at is not None:
            out["captured_at"] = self.captured_at.isoformat()
        if self.execution_ended_at is not None:
            out["execution_ended_at"] = self.execution_ended_at.isoformat()
        return out


@dataclass(slots=True)
class InterceptDetail:
    """审批行 + 审计。"""

    approval: InterceptApprovalRow = field(default_factory=InterceptApprovalRow)
    audit: InterceptAudit | None = None

    def to_dict(self) -> dict[str, Any]:
        out = self.approval.to_dict()
        out["audit"] = self.audit.to_dict() if self.audit is not None else None
        return out


def _audit_from_dict(data: dict[str, Any]) -> InterceptAudit:
    entries = data.get("context") or []
    return InterceptAudit(
        run_id=str(data.get("run_id") or ""),
        tool_use_id=str(data.get("tool_use_id") or ""),
        correlation=str(data.get("correlation") or ""),
        input_digest=str(data.get("input_digest") or ""),
        user_message=str(data.get("user_message") or ""),
        user_truncated=bool(data.get("user_truncated")),
        context=[
            InterceptContextEntry(
                kind=str(item.get("kind") or ""),
                tool=str(item.get("tool") or ""),
                tool_use_id=str(item.get("tool_use_id") or ""),
                text=str(item.get("text") or ""),
                is_error=bool(item.get("is_error")),
                truncated=bool(item.get("truncated")),
            )
            for item in entries
            if isinstance(item, dict)
        ],
        context_truncated=bool(data.get("context_truncated")),
        captured_at=data.get("captured_at"),
        model_fallback=bool(data.get("model_fallback")),
        model_input=data.get("model_input"),
        model_input_digest=str(data.get("model_input_digest") or ""),
        initial_action=str(data.get("initial_action") or ""),
        initial_reason=str(data.get("initial_reason") or ""),
        effective_action=str(data.get("effective_action") or ""),
        decision_reason=str(data.get("decision_reason") or ""),
        rule_name=str(data.get("rule_name") or ""),
        config_digest=str(data.get("config_digest") or ""),
        profile_id=int(data.get("profile_id") or 0),
        execution_status=str(data.get("execution_status") or ""),
        output=str(data.get("output") or ""),
        output_truncated=bool(data.get("output_truncated")),
        execution_ended_at=data.get("execution_ended_at"),
    )


def _get_intercept_detail(self: DB, pending_id: int) -> InterceptDetail | None:
    """取审批详情(含审计)。"""
    row = self.fetch_one(APPROVAL_ROW_SELECT_WITH_AUDIT + " WHERE ip.id=%s", (pending_id,))
    if row is None:
        return None
    approval, ok = scan_intercept_approval_row(row[:15])
    if not ok:
        return None
    raw = row[15]
    audit: InterceptAudit | None = None
    if raw:
        if isinstance(raw, (bytes, bytearray)):
            raw = raw.decode("utf-8", "replace")
        try:
            data = json.loads(raw) if isinstance(raw, str) else raw
        except ValueError as exc:
            raise DbError("invalid intercept audit json") from exc
        if data:
            audit = _audit_from_dict(data)
    return InterceptDetail(approval=approval, audit=audit)


def _resolve_intercept(
    self: DB, pending_id: int, status: str, action: str, reason: str
) -> bool:
    """原子地结算一条待审请求。

    超时**不能**覆盖人工决定;重复决定**不能**改写历史。
    """
    execution = "awaiting_result" if action == "allow" else "not_executed"
    patch = json.dumps(
        {
            "effective_action": action,
            "decision_reason": reason,
            "execution_status": execution,
        },
        ensure_ascii=False,
        separators=(",", ":"),
    )
    affected = self.exec(
        """UPDATE intercept_pending SET status=%s, decided_at=NOW(),
		audit=CASE WHEN audit IS NULL THEN NULL ELSE audit || %s::jsonb ||
        CASE WHEN %s='allow' AND audit->>'correlation' IS DISTINCT FROM 'exact'
        THEN '{"execution_status":"unknown"}'::jsonb ELSE '{}'::jsonb END END
        WHERE id=%s AND status='pending'""",
        (status, patch, action, pending_id),
    )
    return affected == 1


def _complete_intercept(
    self: DB,
    pending_id: int,
    run_id: str,
    tool_use_id: str,
    status: str,
    output: str,
    truncated: bool,
) -> None:
    """只在**已被允许**的精确记录回填执行结果。

    被拦截的 tool_result **绝不能**被呈现成"执行失败"。
    """
    patch = json.dumps(
        {
            "execution_status": status,
            "output": output,
            "output_truncated": truncated,
            "execution_ended_at": datetime.now(timezone.utc).isoformat(),
        },
        ensure_ascii=False,
        separators=(",", ":"),
    )
    self.exec(
        """UPDATE intercept_pending SET audit=audit || %s::jsonb
		WHERE id=%s AND audit->>'run_id'=%s AND audit->>'tool_use_id'=%s
		AND audit->>'effective_action'='allow' AND audit->>'execution_status'='awaiting_result'""",
        (patch, pending_id, run_id, tool_use_id),
    )


DB.get_intercept_detail = _get_intercept_detail  # type: ignore[attr-defined]
DB.resolve_intercept = _resolve_intercept  # type: ignore[attr-defined]
DB.complete_intercept = _complete_intercept  # type: ignore[attr-defined]