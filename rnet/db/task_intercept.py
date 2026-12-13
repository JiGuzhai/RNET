"""任务级资产拦截规则(拦截 / 白名单)。

**Action**:``'block'``=拦截 ``'allow'``=允许(白名单);空/其它一律视为 block。
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from .asset_intercept import AssetInterceptRule


@dataclass(slots=True)
class TaskInterceptRuleInput:
    """任务创建时提交的一条任务级规则。"""

    enabled: bool = False
    action: str = ""
    kind: str = ""
    pattern: str = ""
    note: str = ""


#: 任务规则列(8 列,含 action)。
TASK_INTERCEPT_RULE_COLS = "id, enabled, action, kind, pattern, note, created_at, updated_at"


def scan_task_intercept_rule(row: tuple[Any, ...] | None) -> tuple[AssetInterceptRule, bool]:
    """扫描一行任务规则(复用 AssetInterceptRule 结构)。"""
    if row is None:
        return AssetInterceptRule(), False
    return (
        AssetInterceptRule(
            id=int(row[0]),
            enabled=bool(row[1]),
            action=str(row[2] or ""),
            kind=str(row[3] or ""),
            pattern=str(row[4] or ""),
            note=str(row[5] or ""),
            builtin=False,
            created_at=row[6],
            updated_at=row[7],
        ),
        True,
    )


def normalize_rule_action(action: str) -> str:
    """只有明确 ``allow`` 才是白名单,其余都是 block。"""
    return "allow" if action == "allow" else "block"


def _list_task_intercept_rules(self: Any, task_id: int) -> list[AssetInterceptRule]:
    """任务的全部规则(block 与 allow 都返回)。

    ``task_id <= 0`` 返回空。
    """
    if task_id <= 0:
        return []
    rows = self.db.fetch_all(
        "SELECT " + TASK_INTERCEPT_RULE_COLS
        + " FROM task_intercept_rules WHERE task_id=%s ORDER BY action, id",
        (task_id,),
    )
    return [scan_task_intercept_rule(row)[0] for row in rows]


def _task_intercept_rules_split(
    self: Any, task_id: int
) -> tuple[list[AssetInterceptRule], list[AssetInterceptRule]]:
    """把规则拆成 (block, allow) 两组,供执行闸使用。"""
    block: list[AssetInterceptRule] = []
    allow: list[AssetInterceptRule] = []
    for rule in _list_task_intercept_rules(self, task_id):
        if rule.action == "allow":
            allow.append(rule)
        else:
            block.append(rule)
    return block, allow


def _create_task_intercept_rule(
    self: Any, task_id: int, action: str, kind: str, pattern: str, note: str, enabled: bool
) -> AssetInterceptRule:
    """插入一条任务规则。"""
    row = self.db.fetch_one(
        """
INSERT INTO task_intercept_rules(task_id, enabled, action, kind, pattern, note)
VALUES (%s,%s,%s,%s,%s,%s)
RETURNING """
        + TASK_INTERCEPT_RULE_COLS,
        (task_id, enabled, normalize_rule_action(action), kind, pattern, note),
    )
    rule, ok = scan_task_intercept_rule(row)
    if not ok:
        raise ValueError("create task intercept rule: RETURNING 没有返回行")
    return rule


def _update_task_intercept_rule(
    self: Any,
    task_id: int,
    rule_id: int,
    action: str,
    kind: str,
    pattern: str,
    note: str,
    enabled: bool,
) -> AssetInterceptRule:
    """替换任务规则的可编辑字段(按 task_id 限定)。"""
    row = self.db.fetch_one(
        """
UPDATE task_intercept_rules
   SET enabled=%s, action=%s, kind=%s, pattern=%s, note=%s
WHERE id=%s AND task_id=%s
RETURNING """
        + TASK_INTERCEPT_RULE_COLS,
        (enabled, normalize_rule_action(action), kind, pattern, note, rule_id, task_id),
    )
    rule, ok = scan_task_intercept_rule(row)
    if not ok:
        raise ValueError(f"task intercept rule {rule_id} not found")
    return rule


def _delete_task_intercept_rule(self: Any, task_id: int, rule_id: int) -> bool:
    """删除任务规则;返回是否真的删掉。"""
    return self.db.exec(
        "DELETE FROM task_intercept_rules WHERE id=%s AND task_id=%s", (rule_id, task_id)
    ) > 0


def _toggle_task_intercept_rule(self: Any, task_id: int, rule_id: int, enabled: bool) -> None:
    """切换启用状态。"""
    self.db.exec(
        "UPDATE task_intercept_rules SET enabled=%s WHERE id=%s AND task_id=%s",
        (enabled, rule_id, task_id),
    )


def insert_task_intercept_rules(
    conn: Any, task_id: int, rules: list[TaskInterceptRuleInput]
) -> None:
    """在任务创建事务内插入任务级规则(与 insert_task_companies 对称)。"""
    for rule in rules:
        try:
            conn.execute(
                """
INSERT INTO task_intercept_rules(task_id, enabled, action, kind, pattern, note)
VALUES (%s,%s,%s,%s,%s,%s)""",
                (
                    task_id,
                    rule.enabled,
                    normalize_rule_action(rule.action),
                    rule.kind,
                    rule.pattern,
                    rule.note,
                ),
            )
        except Exception as exc:  # noqa: BLE001
            raise ValueError(f"insert task intercept rule {rule.pattern!r}: {exc}") from exc


def _bind(cls: Any) -> None:
    cls.list_task_intercept_rules = _list_task_intercept_rules
    cls.task_intercept_rules_split = _task_intercept_rules_split
    cls.create_task_intercept_rule = _create_task_intercept_rule
    cls.update_task_intercept_rule = _update_task_intercept_rule
    cls.delete_task_intercept_rule = _delete_task_intercept_rule
    cls.toggle_task_intercept_rule = _toggle_task_intercept_rule


from .assets import AssetStore  # noqa: E402

_bind(AssetStore)