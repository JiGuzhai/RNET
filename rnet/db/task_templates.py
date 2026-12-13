"""任务模板(可复用的任务预设)。
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any

from .db import DB, DbError
from .task_intercept import TaskInterceptRuleInput

#: 名称最多 120 字符。
MAX_TASK_TEMPLATE_NAME_RUNES = 120
#: 描述/目标最多 16000 字符。
MAX_TASK_TEMPLATE_TEXT_RUNES = 16000


class TaskTemplateInvalid(DbError):
    """模板参数非法。"""


class TaskTemplateNameConflict(DbError):
    """模板名已存在。"""


class TaskTemplateNotFound(DbError):
    """模板不存在。"""


@dataclass(slots=True)
class TaskTemplate:
    """一条可复用任务预设。"""

    id: int = 0
    name: str = ""
    nkey: str = ""    # 不序列化;大小写不敏感的唯一身份
    description: str = ""
    goal: str = ""
    category_id: int | None = None
    intercept_rules: list[TaskInterceptRuleInput] = field(default_factory=list)
    created_at: datetime | None = None
    updated_at: datetime | None = None

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "id": self.id,
            "name": self.name,
            "description": self.description,
            "goal": self.goal,
            "category_id": self.category_id,
            "intercept_rules": [
                {
                    "enabled": rule.enabled,
                    "action": rule.action,
                    "kind": rule.kind,
                    "pattern": rule.pattern,
                    "note": rule.note,
                }
                for rule in self.intercept_rules
            ],
        }
        if self.created_at is not None:
            out["created_at"] = self.created_at.isoformat()
        if self.updated_at is not None:
            out["updated_at"] = self.updated_at.isoformat()
        return out


@dataclass(slots=True)
class TaskTemplateInput:
    """归一化后的创建/更新载荷。"""

    name: str = ""
    description: str = ""
    goal: str = ""
    category_id: int | None = None
    intercept_rules: list[TaskInterceptRuleInput] = field(default_factory=list)


@dataclass(slots=True)
class TaskTemplatePatch:
    """只改被标记为"已设置"的字段。

    name/description/goal 用非 None 指针;category_id/intercept_rules 用显式
    Set 标志(所以 ``category_id=None + set_category_id=True`` 表示"清空")。
    """

    name: str | None = None
    description: str | None = None
    goal: str | None = None
    category_id: int | None = None
    set_category_id: bool = False
    intercept_rules: list[TaskInterceptRuleInput] | None = None
    set_intercept_rules: bool = False


#: 模板列(9 列)。
TASK_TEMPLATE_COLS = "id, name, nkey, description, goal, category_id, intercept_rules, created_at, updated_at"


def _rules_from_json(raw: Any) -> list[TaskInterceptRuleInput]:
    if isinstance(raw, (bytes, bytearray)):
        raw = raw.decode("utf-8", "replace")
    if not raw:
        return []
    try:
        data = json.loads(raw) if isinstance(raw, str) else raw
    except ValueError as exc:
        raise DbError("invalid task template intercept rules json") from exc
    if not isinstance(data, list):
        return []
    return [
        TaskInterceptRuleInput(
            enabled=bool(item.get("enabled")),
            action=str(item.get("action") or ""),
            kind=str(item.get("kind") or ""),
            pattern=str(item.get("pattern") or ""),
            note=str(item.get("note") or ""),
        )
        for item in data
        if isinstance(item, dict)
    ]


def scan_task_template(row: tuple[Any, ...] | None) -> tuple[TaskTemplate, bool]:
    """扫描一行模板。返回 (对象, 是否存在)。"""
    if row is None:
        return TaskTemplate(), False
    return (
        TaskTemplate(
            id=int(row[0]),
            name=str(row[1] or ""),
            nkey=str(row[2] or ""),
            description=str(row[3] or ""),
            goal=str(row[4] or ""),
            category_id=None if row[5] is None else int(row[5]),
            intercept_rules=_rules_from_json(row[6]),
            created_at=row[7],
            updated_at=row[8],
        ),
        True,
    )


def marshal_template_rules(rules: list[TaskInterceptRuleInput] | None) -> str:
    """把规则快照序列化成 JSON(永远是数组,不是 null)。"""
    payload = [
        {
            "enabled": rule.enabled,
            "action": rule.action,
            "kind": rule.kind,
            "pattern": rule.pattern,
            "note": rule.note,
        }
        for rule in (rules or [])
    ]
    return json.dumps(payload, ensure_ascii=False, separators=(",", ":"))


def task_template_name(name: str) -> str:
    """折叠显示空白,保留用户大小写。"""
    return " ".join((name or "").split())


def task_template_nkey(name: str) -> str:
    """大小写不敏感的唯一身份。"""
    return task_template_name(name).lower()


def normalize_task_template_input(in_: TaskTemplateInput) -> tuple[TaskTemplateInput, str]:
    """归一化并校验创建/更新载荷。"""
    in_.name = task_template_name(in_.name)
    in_.description = (in_.description or "").strip()
    in_.goal = (in_.goal or "").strip()
    if not in_.name:
        raise TaskTemplateInvalid("invalid task template: name is required")
    if len(in_.name) > MAX_TASK_TEMPLATE_NAME_RUNES:
        raise TaskTemplateInvalid(
            f"invalid task template: name exceeds {MAX_TASK_TEMPLATE_NAME_RUNES} characters"
        )
    if not in_.description:
        raise TaskTemplateInvalid("invalid task template: description is required")
    if len(in_.description) > MAX_TASK_TEMPLATE_TEXT_RUNES:
        raise TaskTemplateInvalid(
            f"invalid task template: description exceeds {MAX_TASK_TEMPLATE_TEXT_RUNES} characters"
        )
    if not in_.goal:
        raise TaskTemplateInvalid("invalid task template: goal is required")
    if len(in_.goal) > MAX_TASK_TEMPLATE_TEXT_RUNES:
        raise TaskTemplateInvalid(
            f"invalid task template: goal exceeds {MAX_TASK_TEMPLATE_TEXT_RUNES} characters"
        )
    return in_, task_template_nkey(in_.name)


def normalize_task_template_patch(
    patch: TaskTemplatePatch,
) -> tuple[TaskTemplatePatch, str | None]:
    """归一化 patch;返回 (patch, 新的 nkey 或 None)。"""
    if (
        patch.name is None
        and patch.description is None
        and patch.goal is None
        and not patch.set_category_id
        and not patch.set_intercept_rules
    ):
        raise TaskTemplateInvalid("invalid task template: no fields supplied")

    nkey: str | None = None
    if patch.name is not None:
        name = task_template_name(patch.name)
        if not name:
            raise TaskTemplateInvalid("invalid task template: name is required")
        if len(name) > MAX_TASK_TEMPLATE_NAME_RUNES:
            raise TaskTemplateInvalid(
                f"invalid task template: name exceeds {MAX_TASK_TEMPLATE_NAME_RUNES} characters"
            )
        patch.name = name
        nkey = task_template_nkey(name)
    if patch.description is not None:
        description = (patch.description or "").strip()
        if not description:
            raise TaskTemplateInvalid("invalid task template: description is required")
        if len(description) > MAX_TASK_TEMPLATE_TEXT_RUNES:
            raise TaskTemplateInvalid(
                f"invalid task template: description exceeds {MAX_TASK_TEMPLATE_TEXT_RUNES} characters"
            )
        patch.description = description
    if patch.goal is not None:
        goal = (patch.goal or "").strip()
        if not goal:
            raise TaskTemplateInvalid("invalid task template: goal is required")
        if len(goal) > MAX_TASK_TEMPLATE_TEXT_RUNES:
            raise TaskTemplateInvalid(
                f"invalid task template: goal exceeds {MAX_TASK_TEMPLATE_TEXT_RUNES} characters"
            )
        patch.goal = goal
    return patch, nkey


def task_template_unique_violation(exc: BaseException) -> bool:
    """是否唯一约束冲突(SQLSTATE 23505)。"""
    if type(exc).__name__ in ("UniqueViolation", "UniqueViolationError"):
        return True
    return getattr(exc, "sqlstate", None) == "23505" or getattr(exc, "pgcode", None) == "23505"


def _create_task_template(self: DB, in_: TaskTemplateInput) -> TaskTemplate:
    """插入一条全局可复用预设。"""
    in_, nkey = normalize_task_template_input(in_)
    rules_json = marshal_template_rules(in_.intercept_rules)
    row = self.fetch_one(
        """
INSERT INTO task_templates(name, nkey, description, goal, category_id, intercept_rules)
VALUES (%s,%s,%s,%s,%s,%s::jsonb)
ON CONFLICT (nkey) DO NOTHING
RETURNING """
        + TASK_TEMPLATE_COLS,
        (in_.name, nkey, in_.description, in_.goal, in_.category_id, rules_json),
    )
    template, ok = scan_task_template(row)
    if not ok:
        raise TaskTemplateNameConflict("task template name already exists")
    return template


def _list_task_templates(self: DB) -> list[TaskTemplate]:
    """最近维护的在前。"""
    rows = self.fetch_all(
        "SELECT " + TASK_TEMPLATE_COLS
        + " FROM task_templates ORDER BY updated_at DESC, id DESC"
    )
    return [scan_task_template(row)[0] for row in rows]


def _get_task_template(self: DB, template_id: int) -> TaskTemplate | None:
    """按 id 取;不存在返回 None。"""
    row = self.fetch_one(
        "SELECT " + TASK_TEMPLATE_COLS + " FROM task_templates WHERE id=%s", (template_id,)
    )
    template, ok = scan_task_template(row)
    return template if ok else None


def _update_task_template(
    self: DB, template_id: int, in_: TaskTemplateInput
) -> TaskTemplate:
    """替换一个预设的可编辑字段(走 patch)。"""
    in_, _nkey = normalize_task_template_input(in_)
    return _patch_task_template(
        self,
        template_id,
        TaskTemplatePatch(name=in_.name, description=in_.description, goal=in_.goal),
    )


def _patch_task_template(self: DB, template_id: int, patch: TaskTemplatePatch) -> TaskTemplate:
    """原子地只改给定字段。

    合并放在一条 UPDATE 里,防止并发的互不重叠 PATCH 互相丢改动。
    """
    patch, nkey = normalize_task_template_patch(patch)
    rules_json = marshal_template_rules(patch.intercept_rules)
    try:
        row = self.fetch_one(
            """UPDATE task_templates
SET name=CASE WHEN %s THEN %s::text ELSE name END,
    nkey=CASE WHEN %s THEN %s::text ELSE nkey END,
    description=CASE WHEN %s THEN %s::text ELSE description END,
    goal=CASE WHEN %s THEN %s::text ELSE goal END,
    category_id=CASE WHEN %s THEN %s::bigint ELSE category_id END,
    intercept_rules=CASE WHEN %s THEN %s::jsonb ELSE intercept_rules END
WHERE id=%s
RETURNING """
            + TASK_TEMPLATE_COLS,
            (
                patch.name is not None,
                patch.name,
                patch.name is not None,
                nkey,
                patch.description is not None,
                patch.description,
                patch.goal is not None,
                patch.goal,
                patch.set_category_id,
                patch.category_id,
                patch.set_intercept_rules,
                rules_json,
                template_id,
            ),
        )
    except Exception as exc:  # noqa: BLE001
        if task_template_unique_violation(exc):
            raise TaskTemplateNameConflict("task template name already exists") from exc
        raise
    template, ok = scan_task_template(row)
    if not ok:
        raise TaskTemplateNotFound("task template not found")
    return template


def _delete_task_template(self: DB, template_id: int) -> bool:
    """删除一个预设;返回是否存在。"""
    return self.exec("DELETE FROM task_templates WHERE id=%s", (template_id,)) > 0


DB.create_task_template = _create_task_template  # type: ignore[attr-defined]
DB.list_task_templates = _list_task_templates  # type: ignore[attr-defined]
DB.get_task_template = _get_task_template  # type: ignore[attr-defined]
DB.update_task_template = _update_task_template  # type: ignore[attr-defined]
DB.patch_task_template = _patch_task_template  # type: ignore[attr-defined]
DB.delete_task_template = _delete_task_template  # type: ignore[attr-defined]