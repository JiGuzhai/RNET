"""只读查询：dashboard 与 watcher 的数据都从这里拿。

全部是纯读，不写库、不触发引擎。
"""

from __future__ import annotations

import os
import sqlite3
from datetime import datetime
from typing import Any


def fmt_time(value: Any) -> str:
    if isinstance(value, datetime):
        return value.strftime("%Y-%m-%d %H:%M")
    return "-"


# ---------------------------------------------------------------------------
# 任务
# ---------------------------------------------------------------------------
def tasks(db: Any, limit: int = 0) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    try:
        rows = db.list_tasks() or []
    except Exception:  # noqa: BLE001
        return []
    for row in rows[: (limit or len(rows))]:
        out.append(
            {
                "id": int(getattr(row, "id", 0) or 0),
                "status": str(getattr(row, "status", "") or "-"),
                "goal": str(getattr(row, "goal", "") or getattr(row, "description", "") or ""),
                "category": str(getattr(row, "category_name", "") or ""),
                "created": fmt_time(getattr(row, "created_at", None)),
                "exp_id": int(getattr(row, "exploration_id", 0) or 0),
            }
        )
    out.sort(key=lambda r: r["id"])
    return out


def task(db: Any, task_id: int) -> dict[str, Any] | None:
    for item in tasks(db):
        if item["id"] == int(task_id):
            return item
    return None


def nodes(db: Any, exp_id: int, kind: str, text_key: str, limit: int = 500) -> list[dict[str, Any]]:
    try:
        store = db.exploration(int(exp_id))
        rows = store.list_by_kind(kind, limit) or []
    except Exception:  # noqa: BLE001
        return []
    out = []
    for node in rows:
        payload = getattr(node, "payload", None) or {}
        text = ""
        if isinstance(payload, dict):
            text = str(payload.get(text_key, "") or payload.get("text", "") or "")
        out.append(
            {
                "id": int(getattr(node, "id", 0) or 0),
                "state": str(getattr(node, "state", "") or ""),
                "text": text,
                "finding_id": int(getattr(node, "finding_id", 0) or 0),
            }
        )
    return out


def activity(db: Any, exp_id: int, since_id: int = 0, limit: int = 200) -> tuple[list[dict[str, Any]], int]:
    try:
        store = db.exploration(int(exp_id))
        rows, cursor = store.activity_list(None, int(since_id), limit)
    except Exception:  # noqa: BLE001
        return [], int(since_id)
    out = []
    for row in rows or []:
        out.append(
            {
                "id": int(getattr(row, "id", 0) or 0),
                "worker": str(getattr(row, "worker", "") or ""),
                "kind": str(getattr(row, "kind", "") or ""),
                "tool": str(getattr(row, "tool", "") or ""),
                "is_error": bool(getattr(row, "is_error", False)),
                "summary": str(getattr(row, "summary", "") or ""),
                "time": fmt_time(getattr(row, "created_at", None)),
                "node_id": getattr(row, "node_id", None),
            }
        )
    return out, int(cursor)


# ---------------------------------------------------------------------------
# 漏洞
# ---------------------------------------------------------------------------
def findings(db: Any, task_id: str = "", limit: int = 0) -> list[dict[str, Any]]:
    try:
        from rnet.db.findings import FindingFilter

        rows, _total = db.list_findings_page(
            FindingFilter(task_id=str(task_id or "")), 1, limit or 500
        )
    except Exception:  # noqa: BLE001
        return []
    return [
        {
            "id": int(getattr(r, "id", 0) or 0),
            "severity": str(getattr(r, "severity", "") or ""),
            "vulnclass": str(getattr(r, "vulnclass", "") or ""),
            "summary": str(getattr(r, "summary", "") or ""),
            "status": str(getattr(r, "status", "") or ""),
            "task_id": getattr(r, "task_id", None),
            "traffic": int(getattr(r, "traffic_count", 0) or 0),
        }
        for r in rows
    ]


def severity_counts(db: Any) -> dict[str, int]:
    counts: dict[str, int] = {}
    for item in findings(db):
        key = item["severity"] or "?"
        counts[key] = counts.get(key, 0) + 1
    return counts


# ---------------------------------------------------------------------------
# 流量（直接读 SQLite 索引，不连 PG）
# ---------------------------------------------------------------------------
def _traffic_index(data_dir: str) -> str:
    return os.path.join(str(data_dir or ""), "traffic", "_index", "index.sqlite")


def traffic_summary(data_dir: str) -> dict[str, Any]:
    path = _traffic_index(data_dir)
    if not os.path.isfile(path):
        return {"total": 0, "hosts": 0, "bytes": 0, "last": "-"}
    try:
        conn = sqlite3.connect("file:" + path + "?mode=ro", uri=True)
        try:
            total = conn.execute("SELECT COUNT(*) FROM exchanges").fetchone()[0]
            hosts = conn.execute("SELECT COUNT(DISTINCT host) FROM exchanges").fetchone()[0]
            try:
                size = os.path.getsize(path)
            except OSError:
                size = 0
            row = conn.execute("SELECT MAX(ts) FROM exchanges").fetchone()
            last = fmt_time(datetime.fromtimestamp(int(row[0]))) if row and row[0] else "-"
            return {"total": int(total), "hosts": int(hosts), "bytes": size, "last": last}
        finally:
            conn.close()
    except Exception:  # noqa: BLE001
        return {"total": 0, "hosts": 0, "bytes": 0, "last": "-"}


def traffic_hosts(data_dir: str, limit: int = 20) -> list[dict[str, Any]]:
    path = _traffic_index(data_dir)
    if not os.path.isfile(path):
        return []
    try:
        conn = sqlite3.connect("file:" + path + "?mode=ro", uri=True)
        try:
            rows = conn.execute(
                "SELECT host, COUNT(*) c FROM exchanges GROUP BY host ORDER BY c DESC LIMIT ?",
                (int(limit),),
            ).fetchall()
            return [{"host": str(h), "count": int(c)} for h, c in rows]
        finally:
            conn.close()
    except Exception:  # noqa: BLE001
        return []


# ---------------------------------------------------------------------------
# 会话
# ---------------------------------------------------------------------------
def conversations(db: Any, limit: int = 50) -> list[dict[str, Any]]:
    try:
        rows = db.list_conversations() or []
    except Exception:  # noqa: BLE001
        return []
    return [
        {
            "id": int(getattr(c, "id", 0) or 0),
            "agent": str(getattr(c, "agent_key", "") or ""),
            "title": str(getattr(c, "title", "") or ""),
            "updated": fmt_time(getattr(c, "updated_at", None) or getattr(c, "created_at", None)),
        }
        for c in rows[:limit]
    ]


def messages(db: Any, conversation_id: int, limit: int = 200) -> list[dict[str, Any]]:
    """对话消息（摘要 + 完整 ``detail``）。

    ``conv_activity_list`` 只带摘要（大正文懒加载），所以每条按 id 再取一次
    ``conv_activity_detail``；读不到就留空串，不影响摘要展示。
    """
    try:
        rows, _cursor = db.conv_activity_list(int(conversation_id), 0, limit)
    except Exception:  # noqa: BLE001
        return []
    out: list[dict[str, Any]] = []
    for row in rows or []:
        activity_id = int(getattr(row, "id", 0) or 0)
        detail = ""
        if activity_id:
            try:
                detail = str(db.conv_activity_detail(int(conversation_id), activity_id) or "")
            except Exception:  # noqa: BLE001 - detail 读失败不该吞掉整条消息
                detail = ""
        out.append(
            {
                "id": activity_id,
                "role": str(getattr(row, "kind", "") or ""),
                "tool": str(getattr(row, "tool", "") or ""),
                "text": str(getattr(row, "summary", "") or ""),
                "time": fmt_time(getattr(row, "created_at", None)),
                "detail": detail,
            }
        )
    return out


# ---------------------------------------------------------------------------
# 总览
# ---------------------------------------------------------------------------
def overview(db: Any, data_dir: str) -> dict[str, Any]:
    task_list = tasks(db)
    by_status: dict[str, int] = {}
    for item in task_list:
        by_status[item["status"]] = by_status.get(item["status"], 0) + 1
    profs = []
    active = None
    try:
        profs = db.list_profiles() or []
        active = db.active_profile()
    except Exception:  # noqa: BLE001
        pass
    return {
        "tasks": task_list,
        "task_status": by_status,
        "findings": findings(db),
        "severity": severity_counts(db),
        "traffic": traffic_summary(data_dir),
        "conversations": conversations(db),
        "agents": _count(lambda: len(db.list_agents() or [])),
        "tools": _count(lambda: len(db.list_tools() or [])),
        "mcp": _count(lambda: len(db.list_mcp() or [])),
        "profiles": len(profs),
        "active_profile": (
            f"{active.name} / {active.model}" if active is not None else "-"
        ),
    }


def _count(fn: Any) -> int:
    try:
        return int(fn())
    except Exception:  # noqa: BLE001
        return 0

def agents(db: Any) -> list[dict[str, Any]]:
    try:
        rows = db.list_agents() or []
    except Exception:  # noqa: BLE001
        return []
    return [
        {
            "key": str(getattr(a, "key", "") or ""),
            "name": str(getattr(a, "name", "") or ""),
            "role": str(getattr(a, "role", "") or ""),
            "enabled": bool(getattr(a, "enabled", True)),
            "web_search": bool(getattr(a, "web_search", False)),
        }
        for a in rows
    ]


def graph(db: Any, task_id: int) -> dict[str, Any]:
    """取一个任务的整张探索图：节点 + 边。

    节点统一成 ``{id, kind, state, text, summary}``，边 ``{src, rel, dst}``。
    """
    item = task(db, task_id)
    if not item or not item["exp_id"]:
        return {"nodes": [], "edges": [], "task": item}
    try:
        store = db.exploration(int(item["exp_id"]))
        raw_nodes = store.nodes(2000) or []
        raw_edges = store.edges(5000) or []
    except Exception:  # noqa: BLE001
        return {"nodes": [], "edges": [], "task": item}
    nodes = []
    for node in raw_nodes:
        payload = getattr(node, "payload", None) or {}
        text = ""
        if isinstance(payload, dict):
            text = str(
                payload.get("summary")
                or payload.get("text")
                or payload.get("goal")
                or payload.get("title")
                or ""
            )
        nodes.append(
            {
                "id": int(getattr(node, "id", 0) or 0),
                "kind": str(getattr(node, "kind", "") or ""),
                "state": str(getattr(node, "state", "") or ""),
                "text": text,
                "payload": payload if isinstance(payload, dict) else {},
            }
        )
    edges = [
        {"src": int(getattr(e, "from_id", 0) or 0), "rel": str(getattr(e, "rel", "") or ""), "dst": int(getattr(e, "to_id", 0) or 0)}
        for e in raw_edges
    ]
    return {"nodes": nodes, "edges": edges, "task": item}


def assets(db: Any, task_id: int = 0, typ: str = "", limit: int = 100) -> dict[str, Any]:
    """资产覆盖：未测资产 + 任务范围。"""
    out: dict[str, Any] = {"untested": [], "scope": [], "total": 0}
    if db is None:
        return out
    try:
        store = db.assets()
    except Exception:  # noqa: BLE001
        return out
    if task_id:
        exp_id = 0
        try:
            item = task(db, task_id)
            exp_id = int((item or {}).get("exp_id", 0) or 0)
        except Exception:  # noqa: BLE001
            exp_id = 0
        try:
            rows, total = store.list_untested_assets(int(task_id), exp_id, typ, limit, 0)
            out["untested"] = [
                {
                    "id": int(getattr(r, "id", 0) or 0),
                    "type": str(getattr(r, "type", "") or ""),
                    "label": str(getattr(r, "label", "") or ""),
                }
                for r in rows
            ]
            out["total"] = int(total or 0)
        except Exception:  # noqa: BLE001
            pass
        try:
            out["scope"] = [
                {
                    "kind": str(getattr(s, "kind", "") or ""),
                    "value": str(getattr(s, "value", "") or ""),
                    "reason": str(getattr(s, "reason", "") or ""),
                }
                for s in (store.list_task_scope(int(task_id)) or [])
            ]
        except Exception:  # noqa: BLE001
            pass
    return out


def companies(db: Any, query: str = "") -> list[dict[str, Any]]:
    if db is None:
        return []
    try:
        rows = db.companies().list_companies() or []
    except Exception:  # noqa: BLE001
        return []
    out = []
    for row in rows:
        name = str(getattr(row, "name", "") or "")
        scope = []
        for item in getattr(row, "scope", None) or []:
            text = (
                str(getattr(item, "raw", "") or "")
                or str(getattr(item, "value", "") or "")
                or str(getattr(item, "domain", "") or "")
                or str(getattr(item, "net", "") or "")
            )
            if text:
                scope.append(text)
        if query and query.lower() not in name.lower() and not any(
            query.lower() in s.lower() for s in scope
        ):
            continue
        out.append(
            {
                "id": int(getattr(row, "id", 0) or 0),
                "name": name,
                "assets": int(getattr(row, "asset_count", 0) or 0),
                "scope": scope,
            }
        )
    return out


def traces(db: Any, task_id: int, node_id: int = 0, limit: int = 60) -> list[dict[str, Any]]:
    """执行流：某个节点，或整个任务的最近流水。"""
    item = task(db, task_id)
    if not item or not item["exp_id"]:
        return []
    try:
        store = db.exploration(int(item["exp_id"]))
        if node_id:
            rows = store.activity_trace(int(node_id), limit) or []
        else:
            rows = store.activity_trace_search(None, "", limit) or []
    except Exception:  # noqa: BLE001
        return []
    return [
        {
            "id": int(getattr(r, "id", 0) or 0),
            "node_id": getattr(r, "node_id", None),
            "worker": str(getattr(r, "worker", "") or ""),
            "tool": str(getattr(r, "tool", "") or ""),
            "is_error": bool(getattr(r, "is_error", False)),
            "summary": str(getattr(r, "summary", "") or ""),
        }
        for r in rows
    ]


# ===========================================================================
# 配置类（视图 + JSON 共用）
# ===========================================================================
def tools(db: Any, only_off: bool = False) -> list[dict[str, Any]]:
    """工具目录：key / 首行说明 / 开关。"""
    try:
        rows = db.list_tools() or []
    except Exception:  # noqa: BLE001
        return []
    out = [
        {
            "key": str(getattr(tool, "key", "") or ""),
            "name": str(getattr(tool, "description", "") or "").split("\n")[0][:60],
            "on": bool(getattr(tool, "enabled", True)),
        }
        for tool in rows
    ]
    if only_off:
        out = [row for row in out if not row["on"]]
    out.sort(key=lambda row: row["key"])
    return out


def prompts(db: Any) -> list[dict[str, Any]]:
    """每个 agent 的当前提示词长度与来源（db 优先，回落到内置）。"""
    seeds: dict = {}
    try:
        from rnet.agent.prompt_catalog import builtin_prompt_seeds

        seeds = dict(builtin_prompt_seeds())
    except Exception:  # noqa: BLE001
        seeds = {}
    out: list[dict[str, Any]] = []
    for agent in agents(db):
        try:
            item = db.get_agent_by_key(agent["key"])
            prompt = db.current_prompt(int(item.id)) if item else ""
        except Exception:  # noqa: BLE001
            prompt = ""
        source = "db"
        if not prompt:
            prompt = seeds.get(agent["key"], "")
            source = "builtin" if prompt else "-"
        out.append(
            {
                "key": agent["key"],
                "name": agent["name"],
                "chars": len(prompt or ""),
                "src": source,
            }
        )
    return out


def llm_profiles(db: Any) -> list[dict[str, Any]]:
    """LLM 配置列表（带激活标记；不含 api key）。"""
    active = None
    try:
        active = db.active_profile()
    except Exception:  # noqa: BLE001
        active = None
    active_id = int(getattr(active, "id", 0) or 0) if active else 0
    try:
        rows = db.list_profiles() or []
    except Exception:  # noqa: BLE001
        return []
    return [
        {
            "id": int(getattr(p, "id", 0) or 0),
            "active": int(getattr(p, "id", 0) or 0) == active_id,
            "name": str(getattr(p, "name", "") or ""),
            "format": str(getattr(p, "format", "") or ""),
            "model": str(getattr(p, "model", "") or ""),
            "base_url": str(getattr(p, "base_url", "") or ""),
            "api_key_hint": str(getattr(p, "api_key_hint", "") or ""),
        }
        for p in rows
    ]