"""记忆系统 DB 底层：LTM/STM 节点、边、库条目镜像、注入台账、hippo 游标。

与 ``data/memory/library`` 文件库的分工：

- ``memory_nodes`` / ``memory_edges``：图里的 LTM/STM 记忆节点，带容量上限；
- ``memory_items``：文件库条目的 **DB 镜像**（正文真相源仍是 items/<id>.json）；
- ``memory_injections``：某任务某层注入了哪些节点（Task C 用）；
- ``hippo_cursor``：任务维度的活动游标（Task C 用）。

容量规则（超限**返回结构化错误，不自动淘汰**）：

- STM：每个任务 200 个节点；
- LTM：全局 200 个节点；
- 文件库：2000 条。

表结构在 ``migrations/004_memory.sql``；schema.sql 不动。
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from datetime import datetime
from typing import Any, Iterable, Sequence

from .db import DB

#: STM 节点上限：**每任务** 200。
STM_NODE_LIMIT = 200
#: LTM 节点上限：**全局** 200。
LTM_NODE_LIMIT = 200
#: 文件库条目上限：2000。
LIBRARY_ITEM_LIMIT = 2000

#: 容量错误码（结构化错误里的 ``error`` 字段）。
CAPACITY_EXCEEDED = "capacity_exceeded"


class MemoryCapacityError(Exception):
    """容量超限。调用方按 ``exc.code`` / ``exc.to_dict()`` 处理，不自动淘汰。"""

    code = CAPACITY_EXCEEDED

    def __init__(self, scope: str, limit: int, current: int, hint: str = "请先压缩进库") -> None:
        self.scope = str(scope)
        self.limit = int(limit)
        self.current = int(current)
        self.hint = str(hint)
        super().__init__(
            "%s 已达上限 %d（当前 %d），%s（不会自动淘汰）"
            % (self.scope, self.limit, self.current, self.hint)
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "error": self.code,
            "scope": self.scope,
            "limit": self.limit,
            "current": self.current,
            "hint": self.hint,
            "message": str(self),
        }

    #: 兼容更常见的命名。
    as_dict = to_dict


@dataclass(slots=True)
class MemoryNode:
    """一条记忆节点。"""

    id: int
    scope: str
    kind: str
    text: str
    refs: Any
    score: float
    state: str
    task_id: int | None
    created_at: datetime | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "scope": self.scope,
            "kind": self.kind,
            "text": self.text,
            "refs": self.refs,
            "score": self.score,
            "state": self.state,
            "task_id": self.task_id,
            "created_at": self.created_at.isoformat() if self.created_at else None,
        }


def _json_refs(refs: Any) -> str:
    """refs 统一序列化成 jsonb 文本。"""
    if refs is None:
        refs = []
    return json.dumps(refs, ensure_ascii=False)


def _scan_node(row: Sequence[Any]) -> MemoryNode:
    payload = row[4]
    if isinstance(payload, str):
        try:
            payload = json.loads(payload)
        except ValueError:
            payload = []
    return MemoryNode(
        id=int(row[0]),
        scope=str(row[1]),
        kind=str(row[2] or ""),
        text=str(row[3] or ""),
        refs=payload,
        score=float(row[5] or 0),
        state=str(row[6] or "active"),
        task_id=int(row[7]) if row[7] is not None else None,
        created_at=row[8],
    )


_NODE_COLS = "id, scope, kind, text, refs, score, state, task_id, created_at"


def _normalize_task_id(scope: str, task_id: Any) -> int | None:
    if scope == "ltm":
        return None
    value = int(task_id or 0)
    if value <= 0:
        raise ValueError("scope='stm' 必须给 task_id")
    return value


def _scope_limit(scope: str) -> int:
    return LTM_NODE_LIMIT if scope == "ltm" else STM_NODE_LIMIT


def _scope_label(scope: str, task_id: int | None) -> str:
    if scope == "ltm":
        return "LTM 节点"
    return "任务 #%s 的 STM 节点" % (task_id,)


def _count_nodes(conn: Any, scope: str, task_id: int | None) -> int:
    if scope == "ltm":
        row = conn.execute(
            "SELECT count(*) FROM memory_nodes WHERE scope='ltm'"
        ).fetchone()
    else:
        row = conn.execute(
            "SELECT count(*) FROM memory_nodes WHERE scope='stm' AND task_id=%s",
            (task_id,),
        ).fetchone()
    return int(row[0] or 0) if row else 0


def _memory_graph_upsert(
    self: DB,
    *,
    scope: str,
    kind: str,
    text: str,
    refs: Any = None,
    score: float = 0.0,
    state: str = "active",
    task_id: Any = None,
) -> dict[str, Any]:
    """写一条 LTM/STM 节点；同 (scope, task, kind, text) 已存在时更新。

    返回 ``{"id", "created", "scope", "task_id"}``；超容量抛
    :class:`MemoryCapacityError`，**不会**为了腾位置淘汰旧节点。
    """
    scope = str(scope or "").strip().lower()
    if scope not in ("ltm", "stm"):
        raise ValueError("scope 只能是 ltm 或 stm")
    kind = str(kind or "").strip()
    text = str(text or "").strip()
    if not text:
        raise ValueError("记忆节点 text 不能为空")
    normalized_task = _normalize_task_id(scope, task_id)
    refs_json = _json_refs(refs)

    with self.transaction() as conn:
        # 同作用域的容量判定串行化，避免并发同时越过上限。
        lock_key = "memory_cap:%s:%s" % (scope, normalized_task or 0)
        conn.execute("SELECT pg_advisory_xact_lock(hashtext(%s))", (lock_key,))
        if scope == "ltm":
            existing = conn.execute(
                "SELECT id FROM memory_nodes WHERE scope='ltm' AND kind=%s "
                "AND md5(text)=md5(%s) LIMIT 1",
                (kind, text),
            ).fetchone()
        else:
            existing = conn.execute(
                "SELECT id FROM memory_nodes WHERE scope='stm' AND task_id=%s "
                "AND kind=%s AND md5(text)=md5(%s) LIMIT 1",
                (normalized_task, kind, text),
            ).fetchone()
        if existing is not None:
            node_id = int(existing[0])
            conn.execute(
                "UPDATE memory_nodes SET refs=%s::jsonb, score=GREATEST(score, %s), "
                "state=%s WHERE id=%s",
                (refs_json, float(score or 0), str(state or "active"), node_id),
            )
            return {"id": node_id, "created": False, "scope": scope, "task_id": normalized_task}

        current = _count_nodes(conn, scope, normalized_task)
        limit = _scope_limit(scope)
        if current >= limit:
            raise MemoryCapacityError(
                _scope_label(scope, normalized_task), limit, current
            )
        row = conn.execute(
            "INSERT INTO memory_nodes(scope, kind, text, refs, score, state, task_id) "
            "VALUES (%s,%s,%s,%s::jsonb,%s,%s,%s) RETURNING id",
            (scope, kind, text, refs_json, float(score or 0), str(state or "active"), normalized_task),
        ).fetchone()
        if row is None:
            raise RuntimeError("memory graph upsert: RETURNING 没有返回 id")
        return {"id": int(row[0]), "created": True, "scope": scope, "task_id": normalized_task}


def _memory_graph_get(self: DB, node_id: int) -> MemoryNode | None:
    row = self.fetch_one(
        "SELECT " + _NODE_COLS + " FROM memory_nodes WHERE id=%s", (int(node_id),)
    )
    return None if row is None else _scan_node(row)


def _memory_graph_list(
    self: DB,
    *,
    scope: str = "",
    task_id: Any = None,
    limit: int = 100,
) -> list[MemoryNode]:
    sql = "SELECT " + _NODE_COLS + " FROM memory_nodes WHERE 1=1"
    args: list[Any] = []
    if scope:
        sql += " AND scope=%s"
        args.append(str(scope))
    if task_id not in (None, "", 0):
        sql += " AND task_id=%s"
        args.append(int(task_id))
    sql += " ORDER BY score DESC, id DESC LIMIT %s"
    args.append(max(1, int(limit)))
    rows = self.fetch_all(sql, tuple(args)) or []
    return [_scan_node(row) for row in rows]


def _memory_graph_delete(self: DB, node_id: int) -> bool:
    return self.exec("DELETE FROM memory_nodes WHERE id=%s", (int(node_id),)) > 0


def _memory_graph_add_edges(
    self: DB, src_id: int, dst_ids: Iterable[int], rel: str
) -> int:
    """从 src 连向若干 dst；重复边幂等。返回新插入的边数。"""
    src = int(src_id)
    relation = str(rel or "").strip()
    if src <= 0 or not relation:
        raise ValueError("src_id 和 rel 不能为空")
    created = 0
    with self.transaction() as conn:
        for dst in dst_ids or ():
            dst_id = int(dst)
            if dst_id <= 0:
                continue
            row = conn.execute(
                "INSERT INTO memory_edges(src_id, dst_id, rel) VALUES (%s,%s,%s) "
                "ON CONFLICT (src_id, dst_id, rel) DO NOTHING RETURNING id",
                (src, dst_id, relation),
            ).fetchone()
            if row is not None:
                created += 1
    return created


def _memory_graph_edges(self: DB, node_id: int) -> list[dict[str, Any]]:
    rows = self.fetch_all(
        "SELECT id, src_id, dst_id, rel, created_at FROM memory_edges "
        "WHERE src_id=%s OR dst_id=%s ORDER BY id",
        (int(node_id), int(node_id)),
    ) or []
    return [
        {
            "id": int(r[0]),
            "src_id": int(r[1]),
            "dst_id": int(r[2]),
            "rel": str(r[3]),
            "created_at": r[4].isoformat() if r[4] else None,
        }
        for r in rows
    ]


def _memory_graph_compress_candidates(
    self: DB, *, scope: str, task_id: Any = None, limit: int = 20
) -> list[MemoryNode]:
    """按 score 升序取可压缩节点（供 Task C 压缩进库，不在这里自动做）。"""
    nodes = _memory_graph_list(self, scope=scope, task_id=task_id, limit=max(1, int(limit)))
    return sorted(nodes, key=lambda n: (n.score, n.id))


# ---------------------------------------------------------------- 文件库镜像

def _memory_item_upsert(self: DB, item: dict[str, Any]) -> None:
    """把文件库条目镜像进 ``memory_items``（不存在插入，存在更新正文与状态）。"""
    item_id = str(item.get("id") or "").strip()
    if not item_id:
        raise ValueError("memory item id 不能为空")
    self.exec(
        """
INSERT INTO memory_items(id, title, kind, text, tags, refs, hits, adopted, archived, created_at)
VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,COALESCE(%s, now()))
ON CONFLICT (id) DO UPDATE SET
  title=EXCLUDED.title,
  kind=EXCLUDED.kind,
  text=EXCLUDED.text,
  tags=EXCLUDED.tags,
  refs=EXCLUDED.refs,
  archived=EXCLUDED.archived
""",
        (
            item_id,
            str(item.get("title") or ""),
            str(item.get("kind") or ""),
            str(item.get("text") or ""),
            [str(t) for t in (item.get("tags") or [])],
            _json_refs(item.get("refs")),
            int(item.get("hits") or 0),
            int(item.get("adopted") or 0),
            bool(item.get("archived", False)),
            item.get("created_at"),
        ),
    )


def _memory_item_archive(self: DB, item_id: str, archived: bool = True) -> bool:
    return self.exec(
        "UPDATE memory_items SET archived=%s WHERE id=%s",
        (bool(archived), str(item_id)),
    ) > 0


def _memory_item_delete(self: DB, item_id: str) -> bool:
    return self.exec("DELETE FROM memory_items WHERE id=%s", (str(item_id),)) > 0


def _memory_item_mark(
    self: DB, item_id: str, *, hits_delta: int = 0, adopted_delta: int = 0
) -> dict[str, int] | None:
    row = self.fetch_one(
        "UPDATE memory_items SET hits=hits+%s, adopted=adopted+%s WHERE id=%s "
        "RETURNING hits, adopted",
        (int(hits_delta), int(adopted_delta), str(item_id)),
    )
    return None if row is None else {"hits": int(row[0]), "adopted": int(row[1])}


def _memory_item_rows(
    self: DB, *, include_archived: bool = True, limit: int = 500
) -> list[dict[str, Any]]:
    sql = (
        "SELECT id, title, kind, text, tags, refs, hits, adopted, archived, created_at "
        "FROM memory_items"
    )
    if not include_archived:
        sql += " WHERE archived=false"
    sql += " ORDER BY created_at, id LIMIT %s"
    rows = self.fetch_all(sql, (max(1, int(limit)),)) or []
    out: list[dict[str, Any]] = []
    for r in rows:
        refs = r[5]
        if isinstance(refs, str):
            try:
                refs = json.loads(refs)
            except ValueError:
                refs = []
        out.append(
            {
                "id": str(r[0]),
                "title": str(r[1] or ""),
                "kind": str(r[2] or ""),
                "text": str(r[3] or ""),
                "tags": [str(t) for t in (r[4] or [])],
                "refs": refs,
                "hits": int(r[6] or 0),
                "adopted": int(r[7] or 0),
                "archived": bool(r[8]),
                "created_at": r[9].isoformat() if r[9] else None,
            }
        )
    return out


# ---------------------------------------------------------------- 注入台账 / 游标

def _memory_injection_record(
    self: DB,
    *,
    task_id: int,
    layer: str,
    target: str,
    item_ids: Iterable[int] = (),
    used: bool = False,
) -> int:
    ids = [int(i) for i in (item_ids or ()) if int(i) > 0]
    row = self.fetch_one(
        "INSERT INTO memory_injections(task_id, layer, target, item_ids, used) "
        "VALUES (%s,%s,%s,%s,%s) RETURNING id",
        (int(task_id), str(layer or ""), str(target or ""), ids, bool(used)),
    )
    if row is None:
        raise RuntimeError("memory injection: RETURNING 没有返回 id")
    return int(row[0])


def _memory_injection_mark_used(self: DB, injection_id: int) -> bool:
    return self.exec(
        "UPDATE memory_injections SET used=true WHERE id=%s", (int(injection_id),)
    ) > 0


def _memory_injections(self: DB, task_id: int, limit: int = 50) -> list[dict[str, Any]]:
    rows = self.fetch_all(
        "SELECT id, task_id, layer, target, item_ids, used, created_at "
        "FROM memory_injections WHERE task_id=%s ORDER BY id DESC LIMIT %s",
        (int(task_id), max(1, int(limit))),
    ) or []
    return [
        {
            "id": int(r[0]),
            "task_id": int(r[1]),
            "layer": str(r[2] or ""),
            "target": str(r[3] or ""),
            "item_ids": [int(i) for i in (r[4] or [])],
            "used": bool(r[5]),
            "created_at": r[6].isoformat() if r[6] else None,
        }
        for r in rows
    ]


def _memory_cursor_get(self: DB, task_id: int) -> int:
    row = self.fetch_one(
        "SELECT activity_id FROM hippo_cursor WHERE task_id=%s", (int(task_id),)
    )
    return int(row[0]) if row is not None else 0


def _memory_cursor_set(self: DB, task_id: int, activity_id: int) -> int:
    row = self.fetch_one(
        """
INSERT INTO hippo_cursor(task_id, activity_id, updated_at)
VALUES (%s,%s,now())
ON CONFLICT (task_id) DO UPDATE SET activity_id=EXCLUDED.activity_id, updated_at=now()
RETURNING activity_id
""",
        (int(task_id), int(activity_id)),
    )
    return int(row[0]) if row is not None else int(activity_id)


DB.memory_graph_upsert = _memory_graph_upsert  # type: ignore[attr-defined]
DB.memory_graph_get = _memory_graph_get  # type: ignore[attr-defined]
DB.memory_graph_list = _memory_graph_list  # type: ignore[attr-defined]
DB.memory_graph_delete = _memory_graph_delete  # type: ignore[attr-defined]
DB.memory_graph_add_edges = _memory_graph_add_edges  # type: ignore[attr-defined]
DB.memory_graph_edges = _memory_graph_edges  # type: ignore[attr-defined]
DB.memory_graph_compress_candidates = _memory_graph_compress_candidates  # type: ignore[attr-defined]
DB.memory_item_upsert = _memory_item_upsert  # type: ignore[attr-defined]
DB.memory_item_archive = _memory_item_archive  # type: ignore[attr-defined]
DB.memory_item_delete = _memory_item_delete  # type: ignore[attr-defined]
DB.memory_item_mark = _memory_item_mark  # type: ignore[attr-defined]
DB.memory_item_rows = _memory_item_rows  # type: ignore[attr-defined]
DB.memory_injection_record = _memory_injection_record  # type: ignore[attr-defined]
DB.memory_injection_mark_used = _memory_injection_mark_used  # type: ignore[attr-defined]
DB.memory_injections = _memory_injections  # type: ignore[attr-defined]
DB.memory_cursor_get = _memory_cursor_get  # type: ignore[attr-defined]
DB.memory_cursor_set = _memory_cursor_set  # type: ignore[attr-defined]


__all__ = [
    "CAPACITY_EXCEEDED",
    "LIBRARY_ITEM_LIMIT",
    "LTM_NODE_LIMIT",
    "MemoryCapacityError",
    "MemoryNode",
    "STM_NODE_LIMIT",
]