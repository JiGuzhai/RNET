"""杂项命令：会话 / digest / retest 列表 / 通知 / triggers / 导出 / 归档。

对应 p4 的 ``core/cmds`` 扩展点：本模块只声明命令与处理函数，不改 ``console.py``。

分两类别：

- **新命令**（``digest`` / ``notify`` / ``triggers``）：console 的内置 switch 不
  认识，直接交给本模块；
- **子命令**（``conv rm`` / ``tasks --archived`` 等）：这些命令名与 console 内置
  视图重名。``handle`` 对内置已有的旧形式（``conv <id>`` / ``retest <id>`` /
  ``report <task>`` / ``tasks`` / ``task <id>``）会转回 ``session`` 的原有方法，
  因此无论 console 采用「模块优先」还是「内置优先」，旧命令语义都不变。

所有命令只读或做明确的一次性写操作；triggers 只读展示，不做调度（WONTFIX）。
"""

from __future__ import annotations

import json
import os
import time
from typing import Any, Iterable

from core.read import fmt_time
from core.table import Column, Table

#: 子命令抢先（p4 的 console 集成）：只有列出的子命令会先到本模块，
#: 旧形式 ``conv <id>`` / ``retest <id>`` / ``report <task>`` / ``tasks`` /
#: ``task <id>`` 仍走 console 内置视图。
SUBCOMMANDS: dict[str, tuple[str, ...]] = {
    "conv": ("rm", "rename"),
    "retest": ("list",),
    "report": ("export",),
    "tasks": ("--archived",),
    "task": ("archive", "restore"),
}

#: console 用于判断「这条命令是否由本模块处理」的注册表。
HELP: dict[str, str] = {
    "conv": "会话管理：conv rm <id>（二次确认）/ conv rename <id> <新标题>；conv <id> 查看",
    "digest": "冷区摘要：digest [task_id] 列表 / digest show <digest_id> 正文与成员",
    "retest": "复测：retest list [--finding F] [--status running|completed|failed|stopped]；retest <finding_id> 发起复测",
    "notify": "通知：notify（事件）/ notify channels（渠道，只读）/ notify deliveries [--event E]",
    "triggers": "triggers: read-only, scheduler disabled by design（列出 agent_triggers）",
    "report": "report [task_id] [--md] 任务报告（默认单文件 HTML，--md 输出 Markdown）；report export --format md-single|md-zip|csv|json [--finding ID] [--task ID] [--out DIR]",
    "tasks": "tasks [--archived]（--archived 列出归档任务）",
    "task": "task <id>；task archive <id>（二次确认）；task restore <id>",
}


# ===========================================================================
# 小工具
# ===========================================================================
def _db(session: Any) -> Any:
    return getattr(session, "db", None)


def _flag(rest: list[str], name: str, default: str = "") -> str:
    """取 ``--flag value`` 或 ``--flag=value``。"""
    prefix = name + "="
    for index, token in enumerate(rest):
        if token == name and index + 1 < len(rest):
            return rest[index + 1]
        if token.startswith(prefix):
            return token[len(prefix):]
    return default


def _has(rest: Iterable[str], name: str) -> bool:
    return any(token == name or token.startswith(name + "=") for token in rest)


def _as_int(raw: Any, default: int = 0) -> int:
    text = str(raw or "").strip().lstrip("#")
    try:
        return int(text)
    except (TypeError, ValueError):
        return default


def _dt(value: Any) -> str:
    try:
        return fmt_time(value)
    except Exception:  # noqa: BLE001
        return "-"


def _render(columns: list[tuple[str, str, int]], rows: list[dict[str, Any]]) -> str:
    """``(key, title, width)`` → 文本表格；空表也打印表头 + 0。"""
    table = Table(
        [Column(key, title, width=width) for key, title, width in columns]
    )
    table.extend(rows)
    body = table.render() if rows else Table(
        [Column(key, title, width=width) for key, title, width in columns]
    ).render()
    return body + "\n" + ("%d 条" % len(rows))


def _confirm(session: Any, question: str) -> bool:
    """二次确认：优先用 console 注入的 confirm_fn，纯行模式回退 input。"""
    fn = getattr(session, "confirm_fn", None)
    if callable(fn):
        try:
            return bool(fn(question, default=False))
        except TypeError:
            return bool(fn(question))
        except Exception:  # noqa: BLE001
            return False
    try:
        return input(question + " [y/N] ").strip().lower() in ("y", "yes")
    except (EOFError, KeyboardInterrupt):
        return False


def _task(session: Any, raw: Any = "") -> Any:
    db = _db(session)
    if db is None:
        return None
    task_id = _as_int(raw, 0) or int(getattr(session, "task_id", 0) or 0)
    if task_id <= 0:
        return None
    try:
        return db.get_task(task_id)
    except Exception:  # noqa: BLE001
        return None


def _store(session: Any, task: Any) -> Any:
    db = _db(session)
    if db is None or task is None:
        return None
    try:
        return db.exploration(int(getattr(task, "exploration_id", 0) or 0))
    except Exception:  # noqa: BLE001
        return None


def _digest_rows(task: Any, store: Any) -> list[dict[str, Any]]:
    from rnet.agent._util import node_payload
    from rnet.agent.compaction import digest_sig_gen

    rows: list[dict[str, Any]] = []
    try:
        nodes = store.list_by_kind("digest", 1000)
    except Exception:  # noqa: BLE001
        nodes = []
    for node in nodes:
        try:
            signature, generation = digest_sig_gen(node)
            payload = node_payload(node) or {}
            members = store.digest_members(int(getattr(node, "id", 0) or 0))
        except Exception:  # noqa: BLE001
            continue
        rows.append(
            {
                "id": int(getattr(node, "id", 0) or 0),
                "generation": int(generation),
                "signature": str(signature),
                "members": len(members or []),
                "body": str(payload.get("body") or ""),
                "created": _dt(getattr(node, "created_at", None)),
                "active": str(getattr(node, "state", "") or "") == "active",
            }
        )
    rows.sort(key=lambda row: row["id"])
    return rows


def _retest_rows(session: Any, finding: int, status: str) -> list[dict[str, Any]]:
    db = _db(session)
    if db is None:
        return []
    conds: list[str] = []
    args: list[Any] = []
    if finding > 0:
        conds.append("r.finding_id=%s")
        args.append(finding)
    if status:
        conds.append("r.status=%s")
        args.append(status)
    where = (" WHERE " + " AND ".join(conds)) if conds else ""
    rows = db.fetch_all(
        "SELECT r.id,r.finding_id,r.conversation_id,r.status,r.verdict,"
        "COALESCE(r.error,''),r.created_at,r.started_at,r.finished_at,"
        "COALESCE(f.name,''),COALESCE(f.vulnclass,'') "
        "FROM finding_retests r LEFT JOIN findings f ON f.id=r.finding_id"
        + where
        + " ORDER BY r.id DESC LIMIT 200",
        tuple(args),
    )
    return [
        {
            "id": int(r[0]),
            "finding_id": int(r[1]),
            "conversation_id": None if r[2] is None else int(r[2]),
            "status": str(r[3] or ""),
            "verdict": str(r[4] or ""),
            "error": str(r[5] or ""),
            "created": _dt(r[6]),
            "started": _dt(r[7]),
            "finished": _dt(r[8]),
            "finding_name": str(r[9] or ""),
            "vulnclass": str(r[10] or ""),
        }
        for r in rows or []
    ]


def _event_rows(session: Any) -> list[dict[str, Any]]:
    db = _db(session)
    if db is None:
        return []
    rows = db.fetch_all(
        "SELECT e.id,e.kind,e.finding_id,e.created_at,e.fanned_out,"
        "count(d.id),count(*) FILTER (WHERE d.state='sent'),"
        "count(*) FILTER (WHERE d.state='failed') "
        "FROM notification_events e "
        "LEFT JOIN notification_deliveries d ON d.event_id=e.id "
        "GROUP BY e.id ORDER BY e.id DESC LIMIT 200"
    )
    return [
        {
            "id": int(r[0]),
            "kind": str(r[1] or ""),
            "finding_id": int(r[2] or 0),
            "time": _dt(r[3]),
            "fanned_out": bool(r[4]),
            "deliveries": int(r[5] or 0),
            "sent": int(r[6] or 0),
            "failed": int(r[7] or 0),
            "delivered": int(r[6] or 0) > 0,
        }
        for r in rows or []
    ]


def _channel_rows(session: Any) -> list[dict[str, Any]]:
    db = _db(session)
    if db is None:
        return []
    try:
        channels = db.list_notification_channels() or []
    except Exception:  # noqa: BLE001
        return []
    return [
        {
            "id": int(getattr(ch, "id", 0) or 0),
            "name": str(getattr(ch, "name", "") or ""),
            "kind": str(getattr(ch, "kind", "") or ""),
            "mode": str(getattr(ch, "mode", "") or ""),
            "enabled": bool(ch.is_enabled()) if hasattr(ch, "is_enabled") else bool(getattr(ch, "enabled", True)),
            "rate": int(getattr(ch, "rate_per_min", 0) or 0),
        }
        for ch in channels
    ]


def _delivery_rows(session: Any, event_id: int = 0) -> list[dict[str, Any]]:
    db = _db(session)
    if db is None:
        return []
    where = " WHERE d.event_id=%s" if event_id > 0 else ""
    args: tuple[Any, ...] = (event_id,) if event_id > 0 else ()
    rows = db.fetch_all(
        "SELECT d.id,d.event_id,d.channel_id,d.state,d.attempts,"
        "COALESCE(d.last_error,''),d.created_at,d.sent_at,"
        "COALESCE(c.name,''),COALESCE(c.kind,'') "
        "FROM notification_deliveries d "
        "LEFT JOIN notification_channels c ON c.id=d.channel_id"
        + where
        + " ORDER BY d.id DESC LIMIT 200",
        args,
    )
    return [
        {
            "id": int(r[0]),
            "event_id": int(r[1]),
            "channel_id": int(r[2]),
            "state": str(r[3] or ""),
            "attempts": int(r[4] or 0),
            "last_error": str(r[5] or ""),
            "created": _dt(r[6]),
            "sent": _dt(r[7]),
            "channel_name": str(r[8] or ""),
            "channel_kind": str(r[9] or ""),
        }
        for r in rows or []
    ]


def _trigger_rows(session: Any) -> list[dict[str, Any]]:
    db = _db(session)
    if db is None:
        return []
    try:
        rows = db.fetch_all(
            "SELECT id,agent_key,enabled,interval_sec,last_fire FROM agent_triggers ORDER BY id"
        )
    except Exception:  # noqa: BLE001
        return []
    return [
        {
            "id": int(r[0]),
            "agent": str(r[1] or ""),
            "enabled": bool(r[2]),
            "interval": int(r[3] or 0),
            "last_fire": _dt(r[4]),
        }
        for r in rows or []
    ]


def _archive_rows(session: Any) -> list[dict[str, Any]]:
    db = _db(session)
    if db is None:
        return []
    try:
        rows = db.fetch_all(
            "SELECT a.id,a.task_id,"
            "COALESCE(NULLIF(a.task_name,''),a.task_description),"
            "a.state,a.original_status,a.archived_at,a.compressed_size,COALESCE(a.error,'') "
            "FROM task_archives a ORDER BY a.id DESC LIMIT 200"
        )
    except Exception:  # noqa: BLE001
        return []
    return [
        {
            "id": int(r[0]),
            "task_id": int(r[1]),
            "name": str(r[2] or ""),
            "state": str(r[3] or ""),
            "status": str(r[4] or ""),
            "archived": _dt(r[5]),
            "size": int(r[6] or 0),
            "error": str(r[7] or ""),
        }
        for r in rows or []
    ]


# ===========================================================================
# 命令处理
# ===========================================================================
def _conv(session: Any, rest: list[str]) -> str | None:
    db = _db(session)
    sub = rest[0].lower() if rest else ""
    if db is None:
        return "数据库未连接"
    if sub == "rm":
        conv_id = _as_int(rest[1] if len(rest) > 1 else "")
        if conv_id <= 0:
            return "用法: conv rm <id>"
        if not _confirm(session, "删除会话 #%d？" % conv_id):
            return "已取消删除会话 #%d" % conv_id
        try:
            db.delete_conversation(conv_id)
        except Exception as exc:  # noqa: BLE001
            return "删除会话失败: " + str(exc)[:160]
        if int(getattr(session, "conv_id", 0) or 0) == conv_id:
            session.conv_id = 0
        return "已删除会话 #%d" % conv_id
    if sub == "rename":
        conv_id = _as_int(rest[1] if len(rest) > 1 else "")
        title = " ".join(rest[2:]).strip()
        if conv_id <= 0 or not title:
            return "用法: conv rename <id> <新标题>"
        try:
            db.rename_conversation(conv_id, title)
        except Exception as exc:  # noqa: BLE001
            return "重命名会话失败: " + str(exc)[:160]
        return "会话 #%d 已重命名为 %s" % (conv_id, title)
    # 旧形式 conv <id>：模块优先时转回 console 的视图实现。
    if hasattr(session, "_view"):
        try:
            return session._view("conv", rest)
        except Exception as exc:  # noqa: BLE001
            return "打开会话失败: " + str(exc)[:160]
    return "用法: conv rm <id> / conv rename <id> <新标题> / conv <id>"


def _digest(session: Any, rest: list[str]) -> str:
    task = _task(session, "" if not rest or rest[0].lower() == "show" else rest[0])
    if task is None:
        return "任务不存在（用法: digest [task_id]）"
    store = _store(session, task)
    if store is None:
        return "任务没有探索图"
    rows = _digest_rows(task, store)
    if rest and rest[0].lower() == "show":
        digest_id = _as_int(rest[1] if len(rest) > 1 else "")
        if digest_id <= 0:
            return "用法: digest show <digest_id>"
        row = next((item for item in rows if item["id"] == digest_id), None)
        if row is None:
            return "digest #%d 不存在" % digest_id
        try:
            members = store.digest_members(digest_id)
        except Exception:  # noqa: BLE001
            members = []
        lines = [
            "digest #%d" % row["id"],
            "task: #%s" % getattr(task, "id", "?"),
            "generation: %d" % row["generation"],
            "signature: %s" % row["signature"],
            "state: %s" % ("active" if row["active"] else "superseded"),
            "created: %s" % row["created"],
            "members: %d" % len(members),
            "member_ids: %s" % ", ".join(str(m) for m in members),
            "",
            row["body"] or "(空正文)",
        ]
        return "\n".join(lines)
    if not rows:
        return "任务 #%s 没有 digest" % getattr(task, "id", "?")
    table_rows = [
        {
            "id": row["id"],
            "generation": row["generation"],
            "signature": (row["signature"][:16] + "…") if len(row["signature"]) > 16 else row["signature"],
            "members": row["members"],
            "created": row["created"],
            "active": "yes" if row["active"] else "no",
        }
        for row in rows
    ]
    return _render(
        [("id", "id", 6), ("generation", "gen", 4), ("signature", "signature", 18),
         ("members", "members", 8), ("created", "created", 16), ("active", "active", 6)],
        table_rows,
    )


def _retest(session: Any, rest: list[str]) -> str | None:
    db = _db(session)
    if db is None:
        return "数据库未连接"
    if rest and rest[0].lower() != "list":
        # 旧形式 retest <finding_id>：转回 console 的复测入口。
        if hasattr(session, "_retest"):
            try:
                return session._retest(rest[0])
            except Exception as exc:  # noqa: BLE001
                return "发起复测失败: " + str(exc)[:160]
        return "用法: retest list [--finding F] [--status S] / retest <finding_id>"
    finding = _as_int(_flag(rest, "--finding", "0"))
    status = _flag(rest, "--status", "").strip()
    rows = _retest_rows(session, finding, status)
    if _json_mode(session):
        return ""  # json 由 json_payload 输出
    table_rows = [
        {
            "id": row["id"],
            "finding": "#%d" % row["finding_id"],
            "status": row["status"],
            "verdict": row["verdict"] or "-",
            "conv": "-" if row["conversation_id"] is None else "#%d" % row["conversation_id"],
            "started": row["started"],
            "finished": row["finished"],
        }
        for row in rows
    ]
    return _render(
        [("id", "id", 6), ("finding", "finding", 10), ("status", "status", 11),
         ("verdict", "verdict", 12), ("conv", "conv", 8), ("started", "started", 16),
         ("finished", "finished", 16)],
        table_rows,
    )


def _notify(session: Any, rest: list[str]) -> str:
    sub = rest[0].lower() if rest else ""
    if sub == "channels":
        rows = _channel_rows(session)
        table_rows = [
            {"id": row["id"], "name": row["name"], "kind": row["kind"],
             "mode": row["mode"], "enabled": "yes" if row["enabled"] else "no",
             "rate": row["rate"]}
            for row in rows
        ]
        return _render(
            [("id", "id", 6), ("name", "name", 20), ("kind", "kind", 12),
             ("mode", "mode", 9), ("enabled", "on", 4), ("rate", "rate/min", 8)],
            table_rows,
        )
    if sub == "deliveries":
        event_id = _as_int(_flag(rest, "--event", "0"))
        rows = _delivery_rows(session, event_id)
        table_rows = [
            {"id": row["id"], "event": row["event_id"], "channel": row["channel_name"] or row["channel_id"],
             "state": row["state"], "attempts": row["attempts"],
             "created": row["created"], "error": row["last_error"][:40]}
            for row in rows
        ]
        return _render(
            [("id", "id", 6), ("event", "event", 8), ("channel", "channel", 18),
             ("state", "state", 9), ("attempts", "try", 4), ("created", "created", 16),
             ("error", "last_error", 40)],
            table_rows,
        )
    rows = _event_rows(session)
    table_rows = [
        {"id": row["id"], "kind": row["kind"], "finding": "#%d" % row["finding_id"],
         "time": row["time"], "delivered": "yes" if row["delivered"] else "no",
         "deliveries": row["deliveries"], "failed": row["failed"]}
        for row in rows
    ]
    return _render(
        [("id", "id", 6), ("kind", "type", 22), ("finding", "finding", 10),
         ("time", "time", 16), ("delivered", "sent", 5),
         ("deliveries", "deliv", 6), ("failed", "fail", 5)],
        table_rows,
    )


def _triggers(session: Any, rest: list[str]) -> str:
    rows = _trigger_rows(session)
    table_rows = [
        {"id": row["id"], "agent": row["agent"],
         "enabled": "yes" if row["enabled"] else "no",
         "interval": row["interval"], "last_fire": row["last_fire"]}
        for row in rows
    ]
    body = _render(
        [("id", "id", 6), ("agent", "agent", 24), ("enabled", "enabled", 7),
         ("interval", "interval(s)", 11), ("last_fire", "last_fire", 16)],
        table_rows,
    )
    return body + "\nread-only: scheduler disabled by design"


def _export_report(session: Any, rest: list[str]) -> str:
    from rnet.db.findings import FindingFilter
    from rnet.server.support import EXPORT_FORMATS, evidence_store_for, export_findings

    db = _db(session)
    if db is None:
        return "数据库未连接"
    fmt = (_flag(rest, "--format", "md-single") or "md-single").strip()
    if fmt not in EXPORT_FORMATS:
        return "不支持的格式: %s（可选: %s）" % (fmt, " / ".join(EXPORT_FORMATS))
    finding = _as_int(_flag(rest, "--finding", "0"))
    task_id = _as_int(_flag(rest, "--task", ""), 0)
    if finding <= 0 and task_id <= 0:
        task_id = int(getattr(session, "task_id", 0) or 0)
    flt = FindingFilter(task_id=str(task_id) if task_id > 0 else "")
    try:
        items = db.list_findings_for_export(flt, [finding] if finding > 0 else None)
    except Exception as exc:  # noqa: BLE001
        return "读取漏洞失败: " + str(exc)[:160]
    data_dir = str(getattr(session, "data_dir", "") or "")
    try:
        body, _ctype, filename = export_findings(
            items, fmt, evidence_store=evidence_store_for(data_dir)
        )
    except Exception as exc:  # noqa: BLE001
        return "导出失败: " + str(exc)[:200]
    out_dir = _flag(rest, "--out", "").strip() or os.path.join(data_dir or ".", "exports")
    try:
        os.makedirs(out_dir, exist_ok=True)
        path = os.path.join(out_dir, filename)
        with open(path, "wb") as handle:
            handle.write(body)
    except OSError as exc:
        return "写文件失败: " + str(exc)[:160]
    return "已导出 %d 条漏洞（%s，%d 字节）-> %s" % (len(items), fmt, len(body), path)


def _report(session: Any, rest: list[str]) -> str | None:
    if rest and rest[0].lower() == "export":
        return _export_report(session, rest[1:])
    # 旧形式 report [task_id] [--md]：转回 console。
    if hasattr(session, "_report"):
        try:
            return session._report(" ".join(rest))
        except Exception as exc:  # noqa: BLE001
            return "生成任务报告失败: " + str(exc)[:160]
    return "用法: report [task_id] / report export --format ..."


def _run_archive_job(session: Any, db: Any, archive_id: int, *, timeout: float = 120.0) -> tuple[str, str]:
    """同步推进一个归档/恢复作业；返回 (最终 state, error)。"""
    try:
        from rnet.server.task_archive_worker import TaskArchiveWorker

        worker = TaskArchiveWorker(session.rt)
    except Exception as exc:  # noqa: BLE001
        return "", "归档 worker 不可用: " + str(exc)[:160]
    deadline = time.monotonic() + timeout
    last_state = ""
    while time.monotonic() < deadline:
        row = db.fetch_one("SELECT state,COALESCE(error,'') FROM task_archives WHERE id=%s", (archive_id,))
        if row is None:
            return "gone", ""
        last_state = str(row[0] or "")
        if last_state in ("ready", "archive_failed", "restore_failed"):
            # ready 对归档=完成、对恢复=待恢复；看调用方语义
            if last_state == "ready":
                break
            return last_state, str(row[1] or "")
        try:
            worker.run_one()
        except Exception as exc:  # noqa: BLE001
            return last_state, str(exc)[:160]
        time.sleep(0.05)
    row = db.fetch_one("SELECT state,COALESCE(error,'') FROM task_archives WHERE id=%s", (archive_id,))
    if row is None:
        return "gone", ""
    return str(row[0] or ""), str(row[1] or "")


def _tasks(session: Any, rest: list[str]) -> str | None:
    if not _has(rest, "--archived"):
        if hasattr(session, "_view"):
            try:
                return session._view("tasks", rest)
            except Exception as exc:  # noqa: BLE001
                return "打开任务列表失败: " + str(exc)[:160]
        return "用法: tasks [--archived]"
    rows = _archive_rows(session)
    table_rows = [
        {"id": row["id"], "task": "#%d" % row["task_id"], "name": row["name"],
         "state": row["state"], "status": row["status"],
         "archived": row["archived"], "size": row["size"]}
        for row in rows
    ]
    return _render(
        [("id", "archive", 7), ("task", "task", 8), ("name", "name", 28),
         ("state", "state", 14), ("status", "orig", 10),
         ("archived", "archived_at", 16), ("size", "bytes", 10)],
        table_rows,
    )


def _task_cmd(session: Any, rest: list[str]) -> str | None:
    sub = rest[0].lower() if rest else ""
    if sub not in ("archive", "restore"):
        if hasattr(session, "_view"):
            try:
                return session._view("task", rest)
            except Exception as exc:  # noqa: BLE001
                return "打开任务详情失败: " + str(exc)[:160]
        return "用法: task <id> / task archive <id> / task restore <id>"
    db = _db(session)
    if db is None:
        return "数据库未连接"
    task_id = _as_int(rest[1] if len(rest) > 1 else "")
    if task_id <= 0:
        return "用法: task %s <id>" % sub
    if sub == "archive":
        if not _confirm(session, "归档任务 #%d？" % task_id):
            return "已取消归档任务 #%d" % task_id
        # 归档前置条件：paused 或终态，且不能还在准入队列里。
        # CLI 没有专门的 pause 命令，这里先把任务停下/出队再归档（与 Go 的
        # 「已暂停或终态才可归档」护栏一致，而不是绕过它）。
        try:
            from rnet.db.tasks import is_terminal

            row = db.fetch_one(
                "SELECT status,COALESCE(paused,false),COALESCE(queued,false) "
                "FROM tasks WHERE id=%s AND deleted_at IS NULL",
                (task_id,),
            )
        except Exception as exc:  # noqa: BLE001
            return "读取任务失败: " + str(exc)[:160]
        if row is None:
            return "任务不存在: #%d" % task_id
        status, paused, queued = str(row[0] or ""), bool(row[1]), bool(row[2])
        if not paused and not is_terminal(status):
            try:
                db.exec(
                    "UPDATE tasks SET paused=true, queued=false, queued_at=NULL WHERE id=%s",
                    (task_id,),
                )
            except Exception as exc:  # noqa: BLE001
                return "暂停任务失败: " + str(exc)[:160]
        elif queued:
            try:
                db.exec(
                    "UPDATE tasks SET queued=false, queued_at=NULL WHERE id=%s",
                    (task_id,),
                )
            except Exception as exc:  # noqa: BLE001
                return "任务出队失败: " + str(exc)[:160]
        try:
            job = db.queue_task_archive(task_id)
        except Exception as exc:  # noqa: BLE001
            return "归档失败: " + str(exc)[:180]
        state, error = _run_archive_job(session, db, int(getattr(job, "id", 0) or 0))
        if state not in ("ready", "gone"):
            return "归档失败（%s）: %s" % (state, error or "未知错误")
        return "任务 #%d 已归档（archive #%s）" % (task_id, getattr(job, "id", "?"))
    # restore
    archive = None
    try:
        archive = db.get_task_archive_by_task(task_id)
    except Exception as exc:  # noqa: BLE001
        return "读取归档失败: " + str(exc)[:160]
    if archive is None:
        return "任务 #%d 没有归档" % task_id
    if str(getattr(archive, "state", "")) not in ("ready", "restore_failed"):
        return "归档 #%d 状态 %s，不能恢复" % (int(getattr(archive, "id", 0) or 0), getattr(archive, "state", ""))
    try:
        db.queue_task_archive_restore(int(archive.id))
    except Exception as exc:  # noqa: BLE001
        return "恢复失败: " + str(exc)[:180]
    state, error = _run_archive_job(session, db, int(archive.id))
    if state not in ("gone", "ready"):
        return "恢复失败（%s）: %s" % (state, error or "未知错误")
    return "任务 #%d 已从归档恢复" % task_id


def _json_mode(session: Any) -> bool:
    return bool(getattr(session, "json_mode", False))


# ===========================================================================
# 入口
# ===========================================================================
def handle(session: Any, cmd: str, rest: list[str]) -> str | None:
    """执行命令；返回 None 表示已处理但无文本输出。"""
    if cmd == "conv":
        return _conv(session, rest)
    if cmd == "digest":
        return _digest(session, rest)
    if cmd == "retest":
        return _retest(session, rest)
    if cmd == "notify":
        return _notify(session, rest)
    if cmd == "triggers":
        return _triggers(session, rest)
    if cmd == "report":
        return _report(session, rest)
    if cmd == "tasks":
        return _tasks(session, rest)
    if cmd == "task":
        return _task_cmd(session, rest)
    return None


def json_payload(session: Any, cmd: str, rest: list[str]) -> dict[str, Any] | None:
    """json on 时的结构化输出；旧形式（透传 console）返回 None。"""
    if cmd == "conv":
        sub = rest[0].lower() if rest else ""
        if sub == "rm":
            return {"command": "conv rm", "conversation_id": _as_int(rest[1] if len(rest) > 1 else "")}
        if sub == "rename":
            return {"command": "conv rename",
                    "conversation_id": _as_int(rest[1] if len(rest) > 1 else ""),
                    "title": " ".join(rest[2:]).strip()}
        return None
    if cmd == "digest":
        if rest and rest[0].lower() == "show":
            digest_id = _as_int(rest[1] if len(rest) > 1 else "")
            task = _task(session, "")
            store = _store(session, task)
            rows = _digest_rows(task, store) if store is not None else []
            row = next((item for item in rows if item["id"] == digest_id), None)
            if row is None:
                return {"command": "digest show", "digest_id": digest_id, "found": False}
            members = []
            try:
                members = list(store.digest_members(digest_id))
            except Exception:  # noqa: BLE001
                members = []
            return {"command": "digest show", "digest": row, "member_ids": members}
        task = _task(session, rest[0] if rest else "")
        store = _store(session, task)
        rows = _digest_rows(task, store) if store is not None else []
        return {"command": "digest", "task_id": int(getattr(task, "id", 0) or 0) if task else 0,
                "digests": [{k: v for k, v in row.items() if k != "body"} for row in rows]}
    if cmd == "retest":
        if rest and rest[0].lower() != "list":
            return None
        finding = _as_int(_flag(rest, "--finding", "0"))
        status = _flag(rest, "--status", "").strip()
        return {"command": "retest list", "finding_id": finding, "status": status,
                "retests": _retest_rows(session, finding, status)}
    if cmd == "notify":
        sub = rest[0].lower() if rest else ""
        if sub == "channels":
            return {"command": "notify channels", "channels": _channel_rows(session)}
        if sub == "deliveries":
            event_id = _as_int(_flag(rest, "--event", "0"))
            return {"command": "notify deliveries", "event_id": event_id,
                    "deliveries": _delivery_rows(session, event_id)}
        return {"command": "notify", "events": _event_rows(session)}
    if cmd == "triggers":
        return {"command": "triggers", "scheduler": "disabled by design",
                "triggers": _trigger_rows(session)}
    if cmd == "report":
        if rest and rest[0].lower() == "export":
            fmt = (_flag(rest[1:], "--format", "md-single") or "md-single").strip()
            return {"command": "report export",
                    "format": fmt,
                    "finding_id": _as_int(_flag(rest[1:], "--finding", "0")),
                    "task_id": _as_int(_flag(rest[1:], "--task", ""), 0),
                    "out": _flag(rest[1:], "--out", "")}
        return None
    if cmd == "tasks":
        if not _has(rest, "--archived"):
            return None
        return {"command": "tasks --archived", "archives": _archive_rows(session)}
    if cmd == "task":
        sub = rest[0].lower() if rest else ""
        if sub not in ("archive", "restore"):
            return None
        return {"command": "task " + sub, "task_id": _as_int(rest[1] if len(rest) > 1 else "")}
    return None


__all__ = ["HELP", "SUBCOMMANDS", "handle", "json_payload"]