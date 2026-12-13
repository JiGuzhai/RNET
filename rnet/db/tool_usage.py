"""工具调用台账。

只存归属维度(tool / agent / task / exploration / intent / session),
**刻意不存工具参数与返回结果**。运行时调用方把计量当 best-effort,
统计失败绝不打断工具本身。
"""

from __future__ import annotations

from dataclasses import dataclass

from .db import DB
from .skill_usage import _null_if_zero


@dataclass(slots=True)
class ToolUsage:
    """一次工具目录调用。"""

    tool_key: str = ""
    agent_key: str = ""
    task_id: int = 0
    exploration_id: int = 0
    intent_id: int = 0
    session_id: str = ""


def _insert_tool_usage(self: DB, usage: ToolUsage) -> None:
    """追加一条台账行。"""
    self.exec(
        """
INSERT INTO tool_usage(tool_key, agent_key, task_id, exploration_id, intent_id, session_id)
VALUES (%s, NULLIF(%s,''), %s, %s, %s, NULLIF(%s,''))""",
        (
            usage.tool_key,
            usage.agent_key,
            _null_if_zero(usage.task_id),
            _null_if_zero(usage.exploration_id),
            _null_if_zero(usage.intent_id),
            usage.session_id,
        ),
    )


def _tool_usage_counts(self: DB) -> dict[str, int]:
    """按工具 key 统计调用次数(含冷归档)。

    没被调用过的工具不在结果里;API 调用方会把它并进工具目录。
    """
    rows = self.fetch_all(
        """
SELECT tool_key, COUNT(*)
FROM tool_usage
GROUP BY tool_key"""
    )
    out: dict[str, int] = {str(row[0] or ""): int(row[1] or 0) for row in rows}
    aggregate = getattr(self, "archived_task_aggregates", None)
    archived = aggregate() if callable(aggregate) else []
    for item in archived:
        for key, calls in (getattr(item, "tools", None) or {}).items():
            out[key] = out.get(key, 0) + int(calls)
    return out


DB.insert_tool_usage = _insert_tool_usage  # type: ignore[attr-defined]
DB.tool_usage_counts = _tool_usage_counts  # type: ignore[attr-defined]