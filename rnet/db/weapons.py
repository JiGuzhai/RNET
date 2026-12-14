"""武器图：DB 真相源的节点、边与状态机。

manifest.json 只是导出物；本模块的读写都以 ``weapon_nodes`` / ``weapon_edges``
为准。状态机与迁移 SQL 保持一致，非法转换直接抛 :class:`WeaponStateError`，
不写库。
"""

from __future__ import annotations

import json
from typing import Any

from .db import DB, DbError


class WeaponStateError(DbError):
    """非法的武器状态转换。"""


WEAPON_STATES = ("missing", "installed", "verified", "broken", "disabled")
WEAPON_AUTHORITIES = ("normal", "mutating", "dangerous")
WEAPON_RELS = ("requires", "provides", "provided_by", "used_by_agent", "conflicts", "supersedes")

#: 允许的状态转换；任意状态都可进入 disabled，disabled 可按文件状态回 available。
ALLOWED_TRANSITIONS: dict[str, set[str]] = {
    "missing": {"installed", "disabled"},
    "installed": {"verified", "broken", "disabled"},
    "verified": {"broken", "disabled"},
    "broken": {"installed", "disabled"},
    "disabled": {"installed", "verified"},
}

WEAPON_COLS = (
    "name, kind, version, summary, usage, path, source, effects, authority, "
    "state, host_layer, enabled, task_ids, created_at, updated_at"
)


def _effects(value: Any) -> list[str]:
    if isinstance(value, list):
        return [str(item) for item in value]
    if isinstance(value, (bytes, bytearray)):
        value = bytes(value).decode("utf-8", "replace")
    if isinstance(value, str):
        try:
            parsed = json.loads(value)
        except ValueError:
            return []
        if isinstance(parsed, list):
            return [str(item) for item in parsed]
    return []


def _task_ids(value: Any) -> list[int]:
    if isinstance(value, list):
        return [int(item) for item in value if isinstance(item, (int, float))]
    return []


def _scan_weapon(row: tuple[Any, ...]) -> dict[str, Any]:
    return {
        "name": str(row[0] or ""),
        "kind": str(row[1] or ""),
        "version": str(row[2] or ""),
        "summary": str(row[3] or ""),
        "usage": str(row[4] or ""),
        "path": str(row[5] or ""),
        "source": str(row[6] or ""),
        "effects": _effects(row[7]),
        "authority": str(row[8] or "normal"),
        "state": str(row[9] or "missing"),
        "host_layer": bool(row[10]),
        "enabled": bool(row[11]),
        "task_ids": _task_ids(row[12]),
        "created_at": row[13],
        "updated_at": row[14],
    }


def _list_weapon_nodes(self: DB, *, include_capabilities: bool = False) -> list[dict[str, Any]]:
    sql = "SELECT " + WEAPON_COLS + " FROM weapon_nodes"
    if not include_capabilities:
        sql += " WHERE kind <> 'capability'"
    sql += " ORDER BY kind, name"
    return [_scan_weapon(row) for row in self.fetch_all(sql)]


def _get_weapon_node(self: DB, name: str) -> dict[str, Any] | None:
    row = self.fetch_one(
        "SELECT " + WEAPON_COLS + " FROM weapon_nodes WHERE name=%s", (str(name or ""),)
    )
    return _scan_weapon(row) if row else None


def _list_weapon_edges(self: DB) -> list[dict[str, Any]]:
    rows = self.fetch_all(
        """
SELECT e.id, f.name, t.name, e.rel, e.note, e.created_at
FROM weapon_edges e
JOIN weapon_nodes f ON f.id = e.from_id
JOIN weapon_nodes t ON t.id = e.to_id
ORDER BY f.name, e.rel, t.name
"""
    )
    return [
        {
            "id": int(row[0]),
            "from": str(row[1]),
            "to": str(row[2]),
            "rel": str(row[3]),
            "note": str(row[4] or ""),
            "created_at": row[5],
        }
        for row in rows
    ]


def _add_weapon_edge(self: DB, from_name: str, to_name: str, rel: str, note: str = "") -> None:
    if rel not in WEAPON_RELS:
        raise WeaponStateError("unknown weapon edge relation: %s" % rel)
    self.exec(
        """
INSERT INTO weapon_edges (from_id, to_id, rel, note)
SELECT f.id, t.id, %s, %s
FROM weapon_nodes f, weapon_nodes t
WHERE f.name=%s AND t.name=%s
ON CONFLICT (from_id, to_id, rel) DO UPDATE SET note=EXCLUDED.note
""",
        (rel, note, from_name, to_name),
    )


def _mark_weapon_missing(self: DB, name: str) -> None:
    """专用降级：文件不存在是客观状态，不走 installed->missing 状态机。

    只改 state，不碰 enabled；文件恢复后仍由 weap doctor 重新 verified。
    """
    changed = self.exec(
        "UPDATE weapon_nodes SET state='missing', updated_at=now() WHERE name=%s",
        (name,),
    )
    if not changed:
        raise WeaponStateError("unknown weapon: %s" % name)


def _set_weapon_state(
    self: DB,
    name: str,
    target: str,
    *,
    version: str | None = None,
    path: str | None = None,
    summary: str | None = None,
    usage: str | None = None,
    error: str | None = None,
) -> dict[str, Any]:
    """按状态机转换状态；非法转换抛一行错误，不写库。"""
    target = str(target or "")
    if target not in WEAPON_STATES:
        raise WeaponStateError("unknown weapon state: %s" % target)
    current = self.get_weapon_node(name)
    if current is None:
        raise WeaponStateError("unknown weapon: %s" % name)
    old = str(current.get("state") or "missing")
    if old == target:
        allowed = True
    else:
        allowed = target in ALLOWED_TRANSITIONS.get(old, set())
    if not allowed:
        raise WeaponStateError("illegal weapon transition: %s %s -> %s" % (name, old, target))
    fields = {
        "state": target,
        "enabled": target != "disabled",
    }
    if version is not None:
        fields["version"] = version
    if path is not None:
        fields["path"] = path
    if summary is not None:
        fields["summary"] = summary
    if usage is not None:
        fields["usage"] = usage
    assignments = ", ".join("%s=%%s" % key for key in fields)
    params = list(fields.values()) + [name]
    self.exec(
        "UPDATE weapon_nodes SET " + assignments + ", updated_at=now() WHERE name=%s",
        params,
    )
    updated = self.get_weapon_node(name)
    if updated is None:  # pragma: no cover - name 刚查过
        raise WeaponStateError("unknown weapon: %s" % name)
    if error is not None:
        # error 不建列（schema 由本任务固定）；留在日志/调用方。
        pass
    return updated


def _enable_weapon(self: DB, name: str, target: str = "installed") -> dict[str, Any]:
    current = self.get_weapon_node(name)
    if current is None:
        raise WeaponStateError("unknown weapon: %s" % name)
    if current.get("state") == "disabled":
        if target not in ("installed", "verified"):
            target = "installed"
        return self.set_weapon_state(name, target)
    self.exec("UPDATE weapon_nodes SET enabled=true, updated_at=now() WHERE name=%s", (name,))
    return self.get_weapon_node(name) or current


def _disable_weapon(self: DB, name: str) -> dict[str, Any]:
    current = self.get_weapon_node(name)
    if current is None:
        raise WeaponStateError("unknown weapon: %s" % name)
    if current.get("state") == "disabled":
        self.exec("UPDATE weapon_nodes SET enabled=false, updated_at=now() WHERE name=%s", (name,))
        return self.get_weapon_node(name) or current
    return self.set_weapon_state(name, "disabled")


def _set_weapon_enabled(self: DB, name: str, enabled: bool) -> dict[str, Any]:
    """用户开关：只写 ``enabled``，不改变安装状态（state）。

    与 ``enable_weapon`` / ``disable_weapon`` 的状态机不同：用户开关是独立维度，
    OFF 不应把 ``verified`` 打成 ``disabled``，否则重新 ON 后丢失安装/校验状态。
    仅当旧行仍处于 ``state='disabled'``（历史 ``weap disable`` 留下的状态）时，
    ON 顺带把 state 归一成 ``installed``，避免提示词继续显示 disabled。
    """
    current = self.get_weapon_node(name)
    if current is None:
        raise WeaponStateError("unknown weapon: %s" % name)
    if enabled:
        if str(current.get("state") or "") == "disabled":
            self.exec(
                "UPDATE weapon_nodes SET enabled=true, state='installed', "
                "updated_at=now() WHERE name=%s",
                (name,),
            )
        else:
            self.exec(
                "UPDATE weapon_nodes SET enabled=true, updated_at=now() WHERE name=%s",
                (name,),
            )
    else:
        self.exec(
            "UPDATE weapon_nodes SET enabled=false, updated_at=now() WHERE name=%s",
            (name,),
        )
    return self.get_weapon_node(name) or current


def _export_weapon_manifest(self: DB) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for item in self.list_weapons(include_capabilities=True):
        out.append(
            {
                "name": item["name"],
                "kind": item["kind"],
                "path": item["path"],
                "installed": item["state"] in ("installed", "verified"),
                "version": item["version"],
                "source": item["source"],
                "risk": "high" if item["authority"] == "dangerous" else "low",
                "host_layer": item["host_layer"],
                "description": item["summary"],
                "usage": item["usage"],
                "enabled": item["enabled"],
                "summary": item["summary"],
                "state": item["state"],
                "effects": item["effects"],
                "authority": item["authority"],
            }
        )
    return out


DB.list_weapons = _list_weapon_nodes  # type: ignore[attr-defined]
DB.get_weapon_node = _get_weapon_node  # type: ignore[attr-defined]
DB.list_weapon_edges = _list_weapon_edges  # type: ignore[attr-defined]
DB.add_weapon_edge = _add_weapon_edge  # type: ignore[attr-defined]
DB.set_weapon_state = _set_weapon_state  # type: ignore[attr-defined]
DB.mark_weapon_missing = _mark_weapon_missing  # type: ignore[attr-defined]
DB.enable_weapon = _enable_weapon  # type: ignore[attr-defined]
DB.disable_weapon = _disable_weapon  # type: ignore[attr-defined]
DB.set_weapon_enabled = _set_weapon_enabled  # type: ignore[attr-defined]
DB.export_weapon_manifest = _export_weapon_manifest  # type: ignore[attr-defined]


__all__ = [
    "ALLOWED_TRANSITIONS",
    "DB",
    "WEAPON_AUTHORITIES",
    "WEAPON_COLS",
    "WEAPON_RELS",
    "WEAPON_STATES",
    "WeaponStateError",
]