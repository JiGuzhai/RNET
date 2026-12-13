"""全局资产拦截规则(黑名单)。

与 ``intercept_rules``(匹配工具名/输入)不同,这一层匹配**目标资产**:
精确/模糊的 domain·ip·url,或 CIDR 段。本层只**存规则**,匹配与执行在别处。
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from typing import Any

from .db import DB


@dataclass(slots=True)
class AssetInterceptRule:
    """一条资产拦截规则。"""

    id: int = 0
    enabled: bool = False
    kind: str = ""     # exact_domain|exact_ip|exact_url|fuzzy_domain|fuzzy_ip|fuzzy_url|cidr
    pattern: str = ""
    note: str = ""
    builtin: bool = False
    #: 仅任务级规则用:'block'=拦截 'allow'=允许(白名单)。
    #: 全局规则(asset_intercept_rules)不带此列,恒为空,视为拦截。
    action: str = ""
    created_at: datetime | None = None
    updated_at: datetime | None = None

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "id": self.id,
            "enabled": self.enabled,
            "kind": self.kind,
            "pattern": self.pattern,
            "note": self.note,
            "builtin": self.builtin,
        }
        if self.action:
            out["action"] = self.action
        if self.created_at is not None:
            out["created_at"] = self.created_at.isoformat()
        if self.updated_at is not None:
            out["updated_at"] = self.updated_at.isoformat()
        return out


#: 资产规则列(8 列,不含 action)。
ASSET_INTERCEPT_RULE_COLS = "id, enabled, kind, pattern, note, builtin, created_at, updated_at"


def scan_asset_intercept_rule(row: tuple[Any, ...] | None) -> tuple[AssetInterceptRule, bool]:
    """扫描一行资产规则。返回 (对象, 是否存在)。"""
    if row is None:
        return AssetInterceptRule(), False
    return (
        AssetInterceptRule(
            id=int(row[0]),
            enabled=bool(row[1]),
            kind=str(row[2] or ""),
            pattern=str(row[3] or ""),
            note=str(row[4] or ""),
            builtin=bool(row[5]),
            created_at=row[6],
            updated_at=row[7],
        ),
        True,
    )


def _list_asset_intercept_rules(self: DB) -> list[AssetInterceptRule]:
    """全部规则:内置在前,同级按 id 倒序。"""
    rows = self.fetch_all(
        "SELECT " + ASSET_INTERCEPT_RULE_COLS
        + " FROM asset_intercept_rules ORDER BY builtin DESC, id DESC"
    )
    return [scan_asset_intercept_rule(row)[0] for row in rows]


def _create_asset_intercept_rule(
    self: DB, kind: str, pattern: str, note: str, enabled: bool = False
) -> AssetInterceptRule:
    """新增用户规则(builtin 恒 false)。"""
    row = self.fetch_one(
        """
INSERT INTO asset_intercept_rules(enabled, kind, pattern, note, builtin)
VALUES (%s, %s, %s, %s, false)
RETURNING """
        + ASSET_INTERCEPT_RULE_COLS,
        (enabled, kind, pattern, note),
    )
    rule, ok = scan_asset_intercept_rule(row)
    if not ok:
        raise ValueError("create asset intercept rule: RETURNING 没有返回行")
    return rule


def _update_asset_intercept_rule(
    self: DB, rule_id: int, kind: str, pattern: str, note: str, enabled: bool
) -> AssetInterceptRule:
    """替换规则的可编辑字段。"""
    row = self.fetch_one(
        """
UPDATE asset_intercept_rules
   SET enabled=%s, kind=%s, pattern=%s, note=%s
WHERE id=%s
RETURNING """
        + ASSET_INTERCEPT_RULE_COLS,
        (enabled, kind, pattern, note, rule_id),
    )
    rule, ok = scan_asset_intercept_rule(row)
    if not ok:
        raise ValueError(f"asset intercept rule {rule_id} not found")
    return rule


def _delete_asset_intercept_rule(self: DB, rule_id: int) -> None:
    """删除规则(内置规则也允许删)。"""
    self.exec("DELETE FROM asset_intercept_rules WHERE id=%s", (rule_id,))


def _toggle_asset_intercept_rule(self: DB, rule_id: int, enabled: bool) -> None:
    """切换启用状态。"""
    self.exec(
        "UPDATE asset_intercept_rules SET enabled=%s WHERE id=%s", (enabled, rule_id)
    )


DB.list_asset_intercept_rules = _list_asset_intercept_rules  # type: ignore[attr-defined]
DB.create_asset_intercept_rule = _create_asset_intercept_rule  # type: ignore[attr-defined]
DB.update_asset_intercept_rule = _update_asset_intercept_rule  # type: ignore[attr-defined]
DB.delete_asset_intercept_rule = _delete_asset_intercept_rule  # type: ignore[attr-defined]
DB.toggle_asset_intercept_rule = _toggle_asset_intercept_rule  # type: ignore[attr-defined]