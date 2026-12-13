"""``traffic`` 命令域：列表 / 详情 / 删除 / 统计。

模块由 console 自动发现，暴露：

- ``HELP``: 子命令帮助
- ``handle(session, cmd, rest)``: 处理 ``traffic <sub> ...``
- ``json_payload(session, cmd, rest)``: JSON 模式的结构化数据

只读写 ``<data_dir>/traffic`` 下的 SQLite 索引与 blob；不碰 PG。
"""

from __future__ import annotations

import json
import os
import sqlite3
import time
from datetime import datetime
from typing import Any

HELP: dict[str, str] = {
    "traffic": (
        "流量：list（--host H --task T --limit N）| show <id>（--body 分页）| "
        "stats（--task T）| rm（--host H | --older-than 7d | --all，二次确认）"
    ),
}

#: 内置 ``traffic`` 视图占用了命令名；必须声明这些子命令，console 才会在
#: 内置视图之前把它们交给本模块（p4 的扩展契约）。
SUBCOMMANDS: dict[str, tuple[str, ...]] = {
    "traffic": ("list", "ls", "show", "get", "stats", "stat", "rm", "delete", "del"),
}

_MB = 1024.0 * 1024.0


# ---------------------------------------------------------------------------
# 会话 / 索引
# ---------------------------------------------------------------------------
def _data_dir(session: Any) -> str:
    return str(getattr(session, "data_dir", "") or "")


def _traffic_dir(session: Any) -> str:
    return os.path.join(_data_dir(session), "traffic")


def _index_path(session: Any) -> str:
    return os.path.join(_traffic_dir(session), "_index", "index.sqlite")


def _connect(session: Any, *, writable: bool = False) -> tuple[Any, bool, bool]:
    """返回 ``(connection, owned, fts_enabled)``；索引不存在返回 ``(None, False, False)``。"""
    path = _index_path(session)
    if not os.path.isfile(path):
        return None, False, False

    rt = getattr(session, "rt", None)
    service = getattr(rt, "traffic", None) if rt is not None else None
    existing = getattr(service, "connection", None) if service is not None else None
    if existing is not None:
        return existing, False, bool(getattr(service, "fts_enabled", False))

    if writable:
        from rnet.traffic.store import has_fts, open_index

        conn = open_index(path)
        try:
            fts = bool(has_fts(conn))
        except Exception:  # noqa: BLE001
            fts = bool(_has_fts_table(conn))
        return conn, True, fts

    conn = sqlite3.connect("file:" + path + "?mode=ro", uri=True)
    conn.row_factory = sqlite3.Row
    return conn, True, bool(_has_fts_table(conn))


def _has_fts_table(conn: Any) -> bool:
    try:
        row = conn.execute(
            "SELECT 1 FROM sqlite_master WHERE type IN ('table','view') AND name='ex_fts'"
        ).fetchone()
        return row is not None
    except sqlite3.Error:
        return False


# ---------------------------------------------------------------------------
# 过滤 / 格式化
# ---------------------------------------------------------------------------
def _task_hosts(session: Any, raw: str) -> set[str] | None:
    """``--task T`` 命中的主机集合；None 表示没有任务过滤。"""
    text = str(raw or "").strip().lstrip("#")
    if not text:
        return None
    try:
        task_id = int(text)
    except ValueError:
        return set()
    try:
        db = getattr(session, "db", None)
        return set(db.assets().hosts_by_task(task_id) or [])
    except Exception:  # noqa: BLE001 - 任务不存在/无资产都按空集
        return set()


def _where(host: str, task_hosts: set[str] | None) -> tuple[str, list[Any]]:
    clauses: list[str] = []
    args: list[Any] = []
    if host:
        clauses.append("host LIKE ?")
        args.append("%" + host + "%")
    if task_hosts is not None:
        if not task_hosts:
            return " WHERE 1=0", []
        marks = ",".join("?" for _ in task_hosts)
        clauses.append(f"host IN ({marks})")
        args.extend(sorted(task_hosts))
    if not clauses:
        return "", []
    return " WHERE " + " AND ".join(clauses), args


def _fmt_ts(value: Any) -> str:
    try:
        number = int(value or 0)
    except (TypeError, ValueError):
        return "-"
    if number <= 0:
        return "-"
    try:
        return datetime.fromtimestamp(number).strftime("%Y-%m-%d %H:%M:%S")
    except (OverflowError, OSError, ValueError):
        return "-"


def _fmt_size(value: Any) -> str:
    try:
        number = int(value or 0)
    except (TypeError, ValueError):
        number = 0
    if number < 1024:
        return f"{number}B"
    if number < 1024 * 1024:
        return f"{number / 1024.0:.1f}KB"
    return f"{number / _MB:.2f}MB"


def _fmt_mb(value: Any) -> str:
    try:
        number = int(value or 0)
    except (TypeError, ValueError):
        number = 0
    return f"{number / _MB:.2f} MB"


def _parse_age(raw: str) -> int | None:
    """``7d`` / ``12h`` / ``30m`` / ``90s`` / 纯秒数 → 秒。"""
    text = str(raw or "").strip().lower()
    if not text:
        return None
    units = {"s": 1, "m": 60, "h": 3600, "d": 86400}
    unit = text[-1]
    try:
        if unit in units:
            value = float(text[:-1] or 0)
            seconds = int(value * units[unit])
        else:
            seconds = int(float(text))
    except ValueError:
        return None
    return seconds if seconds > 0 else None


def _parse(rest: list[str]) -> tuple[dict[str, str], list[str]]:
    from core.views import parse_args

    return parse_args(list(rest or []))


def _limit(value: Any, default: int = 50, maximum: int = 500) -> int:
    try:
        number = int(str(value or default))
    except (TypeError, ValueError):
        number = default
    if number <= 0:
        number = default
    return min(number, maximum)


def _json_mode(session: Any) -> bool:
    return bool(getattr(session, "json_mode", False))


def _dump(payload: Any) -> str:
    return json.dumps(payload, ensure_ascii=False, indent=2, default=str)


def _split_head_body(text: str) -> tuple[str, str]:
    for sep in ("\r\n\r\n", "\n\n"):
        index = text.find(sep)
        if index >= 0:
            return text[:index], text[index + len(sep):]
    return text, ""


def _preview(text: str, limit: int = 4096) -> tuple[str, bool]:
    data = str(text or "")
    if len(data) <= limit:
        return data, False
    return data[:limit], True


# ---------------------------------------------------------------------------
# 列表
# ---------------------------------------------------------------------------
def _list_rows(
    conn: Any,
    host: str,
    task_hosts: set[str] | None,
    limit: int,
    offset: int,
) -> list[Any]:
    where, args = _where(host, task_hosts)
    sql = "SELECT * FROM exchanges" + where + " ORDER BY ts DESC LIMIT ? OFFSET ?"
    args = list(args) + [int(limit), int(offset)]
    return conn.execute(sql, args).fetchall()


def _list_payload(session: Any, rest: list[str]) -> dict[str, Any]:
    opts, pos = _parse(rest)
    host = str(opts.get("host") or (pos[0] if pos else "") or "")
    task_hosts = _task_hosts(session, opts.get("task", ""))
    limit = _limit(opts.get("limit"), 50)
    offset = max(0, int(opts.get("offset", "0") or 0)) if str(opts.get("offset", "0")).lstrip("-").isdigit() else 0
    conn, owned, _fts = _connect(session)
    if conn is None:
        return {"host": host, "task": opts.get("task", ""), "exchanges": [], "total": 0}
    try:
        where, args = _where(host, task_hosts)
        total = int(conn.execute("SELECT COUNT(*) AS n FROM exchanges" + where, args).fetchone()["n"] or 0)
        rows = _list_rows(conn, host, task_hosts, limit, offset)
        return {
            "host": host,
            "task": str(opts.get("task", "") or ""),
            "limit": limit,
            "offset": offset,
            "total": total,
            "exchanges": [
                {
                    "id": str(row["id"] or ""),
                    "method": str(row["method"] or ""),
                    "url": str(row["url"] or ""),
                    "host": str(row["host"] or ""),
                    "status": int(row["status"] or 0),
                    "ts": _fmt_ts(row["ts"]),
                    "req_len": int(row["req_len"] or 0),
                    "resp_len": int(row["resp_len"] or 0),
                    "size": int(row["req_len"] or 0) + int(row["resp_len"] or 0),
                }
                for row in rows
            ],
        }
    finally:
        if owned:
            conn.close()


def _cmd_list(session: Any, rest: list[str]) -> str:
    payload = _list_payload(session, rest)
    if _json_mode(session):
        return _dump(payload)
    rows = payload["exchanges"]
    if not rows:
        return "没有匹配的流量（total=0）"
    from core.table import Table, num_col, text_col

    table = Table(
        [
            text_col("id", "id", 22),
            text_col("method", "method", 7),
            text_col("url", "url", 52),
            num_col("status", "status", 6),
            text_col("ts", "time", 19),
            num_col("size", "size", 9),
        ]
    )
    table.extend(
        [
            {
                "id": item["id"],
                "method": item["method"],
                "url": item["url"],
                "status": item["status"],
                "ts": item["ts"],
                "size": _fmt_size(item["size"]),
            }
            for item in rows
        ]
    )
    head = f"{payload['total']} exchanges  (显示 {len(rows)} 条，offset={payload['offset']})"
    return head + "\n" + table.render(total=100, indent="  ")


# ---------------------------------------------------------------------------
# 详情
# ---------------------------------------------------------------------------
def _show_payload(session: Any, rest: list[str]) -> dict[str, Any]:
    opts, pos = _parse(rest)
    if not pos:
        raise ValueError("用法: traffic show <exchange_id>")
    exchange_id = str(pos[0]).strip().lstrip("#")
    conn, owned, _fts = _connect(session)
    if conn is None:
        raise ValueError("流量索引不存在")
    try:
        from rnet.traffic.query import get, get_meta

        meta = get_meta(conn, exchange_id)
        if meta is None:
            raise ValueError(f"交换 {exchange_id} 不存在")
        try:
            request, response = get(conn, _traffic_dir(session), exchange_id)
        except RuntimeError as exc:
            raise ValueError(str(exc)) from exc
        request_head, request_body = _split_head_body(request)
        response_head, response_body = _split_head_body(response)
        return {
            "id": exchange_id,
            "request_head": request_head,
            "response_head": response_head,
            "request_body_len": len(request_body.encode("utf-8", "replace")),
            "response_body_len": len(response_body.encode("utf-8", "replace")),
            "request_body": request_body,
            "response_body": response_body,
            "meta": {
                "req_len": meta.req_len,
                "resp_len": meta.resp_len,
                "req_total_len": meta.req_total_len,
                "resp_total_len": meta.resp_total_len,
                "req_truncated": bool(meta.req_truncated),
                "resp_truncated": bool(meta.resp_truncated),
                "client_proto": meta.client_proto,
                "target_proto": meta.target_proto,
            },
        }
    finally:
        if owned:
            conn.close()


def _cmd_show(session: Any, rest: list[str]) -> str:
    opts, _pos = _parse(rest)
    try:
        payload = _show_payload(session, rest)
    except ValueError as exc:
        return str(exc)
    if _json_mode(session):
        return _dump(payload)
    meta = payload["meta"]
    lines = [
        f"exchange {payload['id']}  {meta['client_proto']} -> {meta['target_proto']}",
        "",
        "== request ==",
        payload["request_head"] or "(无请求头)",
        f"body: {payload['request_body_len']} bytes",
        "",
        "== response ==",
        payload["response_head"] or "(无响应头)",
        f"body: {payload['response_body_len']} bytes",
    ]
    if meta["req_truncated"] or meta["req_total_len"] > meta["req_len"]:
        lines.append(
            f"request truncated: 原始 {meta['req_total_len']} bytes，记录 {meta['req_len']} bytes"
        )
    if meta["resp_truncated"] or meta["resp_total_len"] > meta["resp_len"]:
        lines.append(
            f"response truncated: 原始 {meta['resp_total_len']} bytes，记录 {meta['resp_len']} bytes"
        )
    if max(meta["req_total_len"], meta["resp_total_len"]) >= 32 * 1024 * 1024:
        lines.append("注意: 该记录达到 32MB 截断上限，完整正文需从上游/代理侧获取。")

    body_mode = bool(opts.get("body"))
    side = "resp" if str(opts.get("side", "req")).lower().startswith("resp") else "req"
    body_text = payload["response_body"] if side == "resp" else payload["request_body"]
    body_len = len(body_text)
    if body_mode:
        offset = int(str(opts.get("offset", "0") or 0))
        chunk_len = int(str(opts.get("len", str(64 * 1024)) or (64 * 1024)))
        offset = max(0, offset)
        chunk_len = max(1, min(chunk_len, 4 * 1024 * 1024))
        chunk = body_text[offset: offset + chunk_len]
        lines.extend(
            [
                "",
                f"== body[{side}] offset={offset} len={chunk_len} total={body_len} ==",
                chunk.replace("\r", ""),
            ]
        )
        if offset + chunk_len < body_len:
            lines.append(
                f"[分页] 还有 {body_len - offset - chunk_len} bytes；"
                f"继续: traffic show {payload['id']} --body --side {side} "
                f"--offset {offset + chunk_len} --len {chunk_len}"
            )
    else:
        preview, cut = _preview(body_text)
        if preview:
            lines.extend(["", f"== body[{side}] 摘要 ==", preview.replace("\r", "")])
        if cut:
            lines.append(
                f"[body 截断] 显示前 {len(preview)}/{body_len} 字符；"
                f"分页: traffic show {payload['id']} --body --side {side} --offset 0 --len 65536"
            )
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# 统计
# ---------------------------------------------------------------------------
def _stats_payload(session: Any, rest: list[str]) -> dict[str, Any]:
    opts, _pos = _parse(rest)
    task = str(opts.get("task", "") or "")
    task_hosts = _task_hosts(session, task)
    conn, owned, _fts = _connect(session)
    if conn is None:
        return {"task": task, "total": 0, "hosts": 0, "bytes": 0, "range": ["", ""], "statuses": [], "top_hosts": []}
    try:
        where, args = _where("", task_hosts)
        row = conn.execute(
            "SELECT COUNT(*) AS n, COUNT(DISTINCT host) AS h, "
            "COALESCE(SUM(COALESCE(req_len,0)+COALESCE(resp_len,0)),0) AS b, "
            "MIN(ts) AS first, MAX(ts) AS last FROM exchanges" + where,
            args,
        ).fetchone()
        statuses = conn.execute(
            "SELECT status, COUNT(*) AS n FROM exchanges" + where
            + " GROUP BY status ORDER BY n DESC LIMIT 12",
            args,
        ).fetchall()
        top_hosts = conn.execute(
            "SELECT host, COUNT(*) AS n FROM exchanges" + where
            + " GROUP BY host ORDER BY n DESC LIMIT 10",
            args,
        ).fetchall()
        return {
            "task": task,
            "total": int(row["n"] or 0),
            "hosts": int(row["h"] or 0),
            "bytes": int(row["b"] or 0),
            "range": [_fmt_ts(row["first"]), _fmt_ts(row["last"])],
            "statuses": [
                {"status": int(item["status"] or 0), "count": int(item["n"] or 0)}
                for item in statuses
            ],
            "top_hosts": [
                {"host": str(item["host"] or ""), "count": int(item["n"] or 0)}
                for item in top_hosts
            ],
        }
    finally:
        if owned:
            conn.close()


def _cmd_stats(session: Any, rest: list[str]) -> str:
    payload = _stats_payload(session, rest)
    if _json_mode(session):
        return _dump(payload)
    if not payload["total"]:
        return "没有流量（total=0）"
    lines = [
        f"exchanges {payload['total']}   hosts {payload['hosts']}   "
        f"bytes {_fmt_mb(payload['bytes'])}"
        + (f"   task {payload['task']}" if payload["task"] else ""),
        f"时间范围 {payload['range'][0]} ~ {payload['range'][1]}",
    ]
    statuses = ", ".join(f"{item['status']}:{item['count']}" for item in payload["statuses"])
    lines.append("状态码 " + (statuses or "-"))
    hosts = ", ".join(f"{item['host']}({item['count']})" for item in payload["top_hosts"])
    lines.append("主机 " + (hosts or "-"))
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# 删除
# ---------------------------------------------------------------------------
def _confirm(session: Any, question: str) -> bool:
    fn = getattr(session, "confirm_fn", None)
    if callable(fn):
        try:
            return bool(fn(question, default=False))
        except TypeError:
            return bool(fn(question))
    try:
        return input(question + " [y/N] ").strip().lower() in ("y", "yes")
    except (EOFError, KeyboardInterrupt):
        return False


def _read_line(session: Any, prompt: str) -> str:
    fn = getattr(session, "input_fn", None)
    if callable(fn):
        try:
            return str(fn(prompt) or "")
        except TypeError:
            return str(fn() or "")
    try:
        return input(prompt)
    except (EOFError, KeyboardInterrupt):
        return ""


def _rm_count(
    conn: Any, host: str, older_seconds: int | None, all_mode: bool, task_hosts: set[str] | None
) -> tuple[int, int]:
    if all_mode:
        where, args = _where("", task_hosts)
    elif older_seconds is not None:
        cutoff = int(time.time()) - int(older_seconds)
        where, args = _where("", task_hosts)
        where = (where + " AND " if where else " WHERE ") + "ts < ?"
        args = list(args) + [cutoff]
    else:
        where, args = _where(host, task_hosts)
    row = conn.execute(
        "SELECT COUNT(*) AS n, "
        "COALESCE(SUM(COALESCE(req_len,0)+COALESCE(resp_len,0)),0) AS b "
        "FROM exchanges" + where,
        args,
    ).fetchone()
    return int(row["n"] or 0), int(row["b"] or 0)


def _cmd_rm(session: Any, rest: list[str]) -> str:
    opts, _pos = _parse(rest)
    host = str(opts.get("host", "") or "")
    older_raw = opts.get("older-than")
    all_mode = "all" in opts
    selected = sum(1 for value in (host, older_raw, all_mode if all_mode else "") if value)
    if selected != 1:
        return "用法: traffic rm --host H | --older-than 7d | --all"
    older_seconds = _parse_age(str(older_raw)) if older_raw else None
    if older_raw and older_seconds is None:
        return "时间格式无效，示例: 7d / 12h / 30m"
    if all_mode and older_raw:
        return "用法: traffic rm --host H | --older-than 7d | --all（三选一）"

    conn, owned, fts = _connect(session, writable=True)
    if conn is None:
        return "流量索引不存在"
    try:
        # rm 不支持 --task：计数与删除必须用同一条件，否则会把任务外流量算进来/删掉。
        count, total_bytes = _rm_count(conn, host, older_seconds, all_mode, None)
        if count <= 0:
            return "没有匹配的流量，未删除"
        summary = f"将删除 {count} 条、占用 {_fmt_mb(total_bytes)}"
        if _json_mode(session):
            return _dump({"matched": count, "bytes": total_bytes, "deleted": 0, "cancelled": True})
        if all_mode:
            answer = _read_line(session, summary + "。不可恢复；输入 DELETE 确认: ")
            if answer.strip() != "DELETE":
                return summary + "；已取消（未输入 DELETE）"
        else:
            if not _confirm(session, summary + "。不可恢复，确认删除?"):
                return summary + "；已取消"

        from rnet.traffic import maintenance

        traffic_dir = _traffic_dir(session)
        if all_mode:
            result = maintenance.delete_all(conn, traffic_dir, fts)
            deleted = int(getattr(result, "deleted", 0) or 0)
        elif older_seconds is not None:
            cutoff = int(time.time()) - int(older_seconds)
            # delete_where 的契约是「调用方负责事务边界」；不包 BEGIN/COMMIT
            # 会留下未提交删除，后续 VACUUM 还会报 "within a transaction"。
            try:
                conn.execute("BEGIN")
            except sqlite3.Error:
                pass
            try:
                deleted = int(maintenance.delete_where(conn, fts, "ts < ?", [cutoff]))
                conn.execute("COMMIT")
            except Exception:
                try:
                    conn.execute("ROLLBACK")
                except sqlite3.Error:
                    pass
                raise
            try:
                maintenance.gc_blobs(conn, traffic_dir)
            except Exception:  # noqa: BLE001
                pass
        else:
            deleted = int(maintenance.delete_host(conn, traffic_dir, host, fts))
        if _json_mode(session):
            return _dump(
                {"matched": count, "bytes": total_bytes, "deleted": deleted, "cancelled": False}
            )
        return f"已删除 {deleted} 条（约 {_fmt_mb(total_bytes)}；不可恢复）"
    finally:
        if owned:
            conn.close()


# ---------------------------------------------------------------------------
# 入口
# ---------------------------------------------------------------------------
def _dispatch(session: Any, cmd: str, rest: list[str]) -> str:
    args = list(rest or [])
    sub = str(args.pop(0)).lower() if args else "list"
    if sub in ("ls", "list"):
        return _cmd_list(session, args)
    if sub in ("show", "get"):
        return _cmd_show(session, args)
    if sub in ("stats", "stat"):
        return _cmd_stats(session, args)
    if sub in ("rm", "delete", "del"):
        return _cmd_rm(session, args)
    return "用法: traffic list|show|stats|rm（help traffic 看详情）"


def handle(session: Any, cmd: str, rest: list[str]) -> str | None:
    if str(cmd or "").lower() not in ("traffic", "t"):
        return None
    return _dispatch(session, cmd, rest)


def json_payload(session: Any, cmd: str, rest: list[str]) -> Any:
    args = list(rest or [])
    sub = str(args.pop(0)).lower() if args else "list"
    if sub in ("ls", "list"):
        return _list_payload(session, args)
    if sub in ("show", "get"):
        try:
            return _show_payload(session, args)
        except ValueError as exc:
            return {"error": str(exc)}
    if sub in ("stats", "stat"):
        return _stats_payload(session, args)
    return None


__all__ = ["HELP", "handle", "json_payload"]