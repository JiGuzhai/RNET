"""后端日志持久化(server_logs 表)。

两个查询都按 id DESC 取最近 N 条,再**反转成最旧在前**——前端按时间顺序追加。
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from typing import Any

from .db import DB, DbError


@dataclass(slots=True)
class DBLog:
    """一条后端日志。"""

    id: int = 0
    created_at: datetime | None = None
    level: str = ""
    tag: str = ""
    text: str = ""


def _insert_log(self: DB, level: str, tag: str, text: str) -> int:
    """追加一行日志,返回自增 id。"""
    row = self.fetch_one(
        "INSERT INTO server_logs(level,tag,text) VALUES(%s,%s,%s) RETURNING id",
        (level, tag, text),
    )
    if row is None:
        raise DbError("insert log: RETURNING 没有返回 id")
    return int(row[0])


def _scan_log(row: tuple[Any, ...]) -> DBLog:
    return DBLog(
        id=int(row[0]),
        created_at=row[1],
        level=str(row[2] or ""),
        tag=str(row[3] or ""),
        text=str(row[4] or ""),
    )


def _recent_logs(self: DB, limit: int) -> list[DBLog]:
    """最近 limit 行,最旧在前。"""
    rows = self.fetch_all(
        """SELECT id, created_at, level, tag, text
		   FROM server_logs
		  ORDER BY id DESC
		  LIMIT %s""",
        (limit,),
    )
    return [_scan_log(row) for row in reversed(rows)]


def _list_logs_before(self: DB, before_id: int, limit: int) -> list[DBLog]:
    """id < before_id 的至多 limit 行,最旧在前。"""
    rows = self.fetch_all(
        """SELECT id, created_at, level, tag, text
		   FROM server_logs
		  WHERE id < %s
		  ORDER BY id DESC
		  LIMIT %s""",
        (before_id, limit),
    )
    return [_scan_log(row) for row in reversed(rows)]


DB.insert_log = _insert_log  # type: ignore[attr-defined]
DB.recent_logs = _recent_logs  # type: ignore[attr-defined]
DB.list_logs_before = _list_logs_before  # type: ignore[attr-defined]