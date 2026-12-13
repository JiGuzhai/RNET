"""任务分类(全局可复用的分组标签)。
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from typing import Any

from .db import DB, DbError

#: 分类名最长字符数。注意是 **rune** 不是字节。
MAX_TASK_CATEGORY_NAME_RUNES = 80

#: 单次批量移动最多多少个任务。
MAX_TASK_CATEGORY_BATCH_SIZE = 100


class TaskCategoryInvalid(DbError):
    """分类参数非法。"""


class TaskCategoryNameConflict(DbError):
    """分类名已存在。"""


class TaskCategoryNotFound(DbError):
    """分类不存在。"""


class TaskCategoryTaskNotFound(DbError):
    """任务不存在。"""


@dataclass(slots=True)
class TaskCategory:
    """全局可复用的任务分组标签。"""

    id: int = 0
    name: str = ""
    nkey: str = ""          # 不序列化
    task_count: int = 0
    created_at: datetime | None = None
    updated_at: datetime | None = None

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "id": self.id,
            "name": self.name,
            "task_count": self.task_count,
        }
        if self.created_at is not None:
            out["created_at"] = self.created_at.isoformat()
        if self.updated_at is not None:
            out["updated_at"] = self.updated_at.isoformat()
        return out


#: 分类列(6 列,含存活任务计数)。
TASK_CATEGORY_COLS = """category.id, category.name, category.nkey,
       count(task.id) FILTER (WHERE task.deleted_at IS NULL),
       category.created_at, category.updated_at"""


def scan_task_category(row: tuple[Any, ...] | None) -> tuple[TaskCategory, bool]:
    """扫描一行分类。返回 (对象, 是否存在)。"""
    if row is None:
        return TaskCategory(), False
    return (
        TaskCategory(
            id=int(row[0]),
            name=str(row[1] or ""),
            nkey=str(row[2] or ""),
            task_count=int(row[3] or 0),
            created_at=row[4],
            updated_at=row[5],
        ),
        True,
    )


def normalize_task_category_name(name: str) -> tuple[str, str]:
    """归一化分类名,返回 (显示名, nkey)。

    ``strings.Fields`` + ``Join(" ")`` 等价于把任意空白折叠成单个空格。
    """
    normalized = " ".join((name or "").split())
    if not normalized:
        raise TaskCategoryInvalid("invalid task category: name is required")
    if len(normalized) > MAX_TASK_CATEGORY_NAME_RUNES:
        raise TaskCategoryInvalid(
            f"invalid task category: name exceeds {MAX_TASK_CATEGORY_NAME_RUNES} characters"
        )
    return normalized, normalized.lower()


def task_category_unique_violation(exc: BaseException) -> bool:
    """是否唯一约束冲突(PG SQLSTATE 23505)。"""
    if type(exc).__name__ in ("UniqueViolation", "UniqueViolationError"):
        return True
    return getattr(exc, "sqlstate", None) == "23505" or getattr(exc, "pgcode", None) == "23505"


def _create_task_category(self: DB, name: str) -> TaskCategory:
    """新建分类;重名返回冲突。"""
    display, nkey = normalize_task_category_name(name)
    row = self.fetch_one(
        """
WITH inserted AS (
    INSERT INTO task_categories(name, nkey)
    VALUES (%s,%s)
    ON CONFLICT (nkey) DO NOTHING
    RETURNING *
)
SELECT inserted.id, inserted.name, inserted.nkey, 0, inserted.created_at, inserted.updated_at
FROM inserted""",
        (display, nkey),
    )
    category, ok = scan_task_category(row)
    if not ok:
        raise TaskCategoryNameConflict("task category name already exists")
    return category


def _list_task_categories(self: DB) -> list[TaskCategory]:
    """列出全部分类(按名称)。"""
    rows = self.fetch_all(
        "SELECT " + TASK_CATEGORY_COLS
        + """
FROM task_categories category
LEFT JOIN tasks task ON task.category_id=category.id
GROUP BY category.id
ORDER BY category.name, category.id"""
    )
    return [scan_task_category(row)[0] for row in rows]


def _get_task_category(self: DB, category_id: int) -> TaskCategory | None:
    """按 id 取分类;不存在返回 None。"""
    row = self.fetch_one(
        "SELECT " + TASK_CATEGORY_COLS
        + """
FROM task_categories category
LEFT JOIN tasks task ON task.category_id=category.id
WHERE category.id=%s
GROUP BY category.id""",
        (category_id,),
    )
    category, ok = scan_task_category(row)
    return category if ok else None


def _rename_task_category(self: DB, category_id: int, name: str) -> TaskCategory:
    """重命名分类;不存在/重名分别报错。"""
    display, nkey = normalize_task_category_name(name)
    try:
        row = self.fetch_one(
            """
WITH updated AS (
    UPDATE task_categories SET name=%s, nkey=%s WHERE id=%s RETURNING *
)
SELECT updated.id, updated.name, updated.nkey,
       (SELECT count(*) FROM tasks WHERE category_id=updated.id AND deleted_at IS NULL),
       updated.created_at, updated.updated_at
FROM updated""",
            (display, nkey, category_id),
        )
    except Exception as exc:  # noqa: BLE001
        if task_category_unique_violation(exc):
            raise TaskCategoryNameConflict("task category name already exists") from exc
        raise
    category, ok = scan_task_category(row)
    if not ok:
        raise TaskCategoryNotFound("task category not found")
    return category


def _delete_task_category(self: DB, category_id: int) -> bool:
    """删除分类;受影响任务经 ON DELETE SET NULL 回到未分类。"""
    return self.exec("DELETE FROM task_categories WHERE id=%s", (category_id,)) > 0


def _set_task_category(self: DB, task_id: int, category_id: int | None) -> TaskCategory | None:
    """把一个存活任务改到指定分类;None = 未分类。"""
    if category_id is None:
        affected = self.exec(
            "UPDATE tasks SET category_id=NULL WHERE id=%s AND deleted_at IS NULL", (task_id,)
        )
        if affected == 0:
            raise TaskCategoryTaskNotFound("task not found")
        return None
    if category_id <= 0:
        raise TaskCategoryInvalid("invalid task category: category id must be positive")
    row = self.fetch_one(
        """
WITH selected AS (
    SELECT * FROM task_categories WHERE id=%s
), updated AS (
    UPDATE tasks SET category_id=%s
    WHERE id=%s AND deleted_at IS NULL AND EXISTS (SELECT 1 FROM selected)
    RETURNING id
)
SELECT selected.id, selected.name, selected.nkey,
       (SELECT count(*) FROM tasks WHERE category_id=selected.id AND deleted_at IS NULL),
       selected.created_at, selected.updated_at
FROM selected, updated""",
        (category_id, category_id, task_id),
    )
    category, ok = scan_task_category(row)
    if not ok:
        exists = self.fetch_one(
            "SELECT EXISTS(SELECT 1 FROM tasks WHERE id=%s AND deleted_at IS NULL)", (task_id,)
        )
        if not (exists and exists[0]):
            raise TaskCategoryTaskNotFound("task not found")
        raise TaskCategoryNotFound("task category not found")
    return category


def _set_tasks_category(
    self: DB, task_ids: list[int], category_id: int | None
) -> tuple[list[int], TaskCategory | None]:
    """事务内把多个任务移进一个分类。

    返回真正被更新的 id(被删的任务不在其中),以及刷新后的分类行
    (其 ``task_count`` 已反映本次移动)。
    """
    if not task_ids:
        raise TaskCategoryInvalid("invalid task category: task ids are required")
    if len(task_ids) > MAX_TASK_CATEGORY_BATCH_SIZE:
        raise TaskCategoryInvalid(
            f"invalid task category: at most {MAX_TASK_CATEGORY_BATCH_SIZE} tasks per request"
        )
    for task_id in task_ids:
        if task_id <= 0:
            raise TaskCategoryInvalid("invalid task category: task id must be positive")
    if category_id is not None and category_id <= 0:
        raise TaskCategoryInvalid("invalid task category: category id must be positive")

    with self.transaction() as conn:
        # 在事务内检查分类,防止并发删除把下面的 UPDATE 变成外键冲突
        if category_id is not None:
            row = conn.execute(
                "SELECT EXISTS(SELECT 1 FROM task_categories WHERE id=%s)", (category_id,)
            ).fetchone()
            if row is None or not row[0]:
                raise TaskCategoryNotFound("task category not found")

        updated = [
            int(r[0])
            for r in conn.execute(
                """
UPDATE tasks SET category_id=%s
WHERE id=ANY(%s::bigint[]) AND deleted_at IS NULL
RETURNING id""",
                (category_id, task_ids),
            ).fetchall()
        ]

        category: TaskCategory | None = None
        if category_id is not None:
            row = conn.execute(
                "SELECT " + TASK_CATEGORY_COLS
                + """
FROM task_categories category
LEFT JOIN tasks task ON task.category_id=category.id
WHERE category.id=%s
GROUP BY category.id""",
                (category_id,),
            ).fetchone()
            category = scan_task_category(row)[0]
        return updated, category


DB.create_task_category = _create_task_category  # type: ignore[attr-defined]
DB.list_task_categories = _list_task_categories  # type: ignore[attr-defined]
DB.get_task_category = _get_task_category  # type: ignore[attr-defined]
DB.rename_task_category = _rename_task_category  # type: ignore[attr-defined]
DB.delete_task_category = _delete_task_category  # type: ignore[attr-defined]
DB.set_task_category = _set_task_category  # type: ignore[attr-defined]
DB.set_tasks_category = _set_tasks_category  # type: ignore[attr-defined]