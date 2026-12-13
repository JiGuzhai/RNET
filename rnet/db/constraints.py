"""任务操作约束(allow / deny)。

Go 把方法挂在 ``ExplorationStore`` 上;
Python 用 ``ConstraintsMixin``,由 ``exploration.ExplorationStore`` 继承 ——
文件边界与 Go 一致,方法名一一对应。
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from typing import Any

from .db import DbError


@dataclass(slots=True)
class Constraint:
    """一条操作约束。kind ∈ allow|deny,正文自由文本。"""

    id: int
    kind: str
    text: str
    origin: str = ""
    created_at: datetime | None = None

    def to_dict(self) -> dict[str, Any]:
        """按 Go 的 json tag 序列化(omitempty:origin 为空则省略)。"""
        out: dict[str, Any] = {"id": self.id, "kind": self.kind, "text": self.text}
        if self.origin:
            out["origin"] = self.origin
        if self.created_at is not None:
            out["created_at"] = self.created_at.isoformat()
        return out


class ConstraintsMixin:
    """需要宿主提供 ``db``(DB)与 ``exp_id``(int)。"""

    db: Any
    exp_id: int

    def list_constraints(self) -> list[Constraint]:
        """本探索的约束:allow 在前、deny 在后,组内按 id 升序。"""
        rows = self.db.fetch_all(
            """
SELECT id, kind, text, COALESCE(origin,''), created_at
FROM task_constraints WHERE exploration_id=%s
ORDER BY (kind='deny'), id""",
            (self.exp_id,),
        )
        return [
            Constraint(
                id=int(r[0]), kind=str(r[1]), text=str(r[2]), origin=str(r[3]), created_at=r[4]
            )
            for r in rows
        ]

    def add_constraint(self, kind: str, text: str, origin: str = "") -> int:
        """新增一条约束,返回 id。"""
        if kind not in ("allow", "deny"):
            raise DbError("kind 必须是 allow 或 deny")
        if not origin:
            origin = "system"
        row = self.db.fetch_one(
            """
INSERT INTO task_constraints(exploration_id, kind, text, origin)
VALUES (%s, %s, %s, %s) RETURNING id""",
            (self.exp_id, kind, text, origin),
        )
        if row is None:
            raise DbError("add constraint: RETURNING 没有返回 id")
        return int(row[0])

    def update_constraint(self, constraint_id: int, kind: str, text: str) -> None:
        """改写 kind + text(限定在本探索内)。"""
        if kind not in ("allow", "deny"):
            raise DbError("kind 必须是 allow 或 deny")
        affected = self.db.exec(
            """
UPDATE task_constraints SET kind=%s, text=%s, updated_at=now()
WHERE id=%s AND exploration_id=%s""",
            (kind, text, constraint_id, self.exp_id),
        )
        if affected == 0:
            raise DbError("约束不存在")

    def delete_constraint(self, constraint_id: int) -> None:
        """删除一条约束。"""
        affected = self.db.exec(
            "DELETE FROM task_constraints WHERE id=%s AND exploration_id=%s",
            (constraint_id, self.exp_id),
        )
        if affected == 0:
            raise DbError("约束不存在")