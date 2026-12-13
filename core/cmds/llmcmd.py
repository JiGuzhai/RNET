"""``llm`` 扩展子命令 + ``usage``。

只依赖 DB 公开方法（list_profiles / profile_by_id / save_profile / delete_profile）
和 ``llm_usage`` 表；不启动内核、不跑 LLM 请求。
"""

from __future__ import annotations

import re
from typing import Any

HELP: dict[str, str] = {
    "llm": "LLM 配置：list / show <id> / rm <id> / order <id,id,...> / use <id> / test [id] / add ...",
    "usage": "LLM 用量：usage [--profile N] [--day YYYY-MM-DD]（按 profile/日期汇总 token 与请求数）",
}

#: 子命令抢先：只有这些子命令交给本模块，裸 ``llm`` / add / use / test
#: 继续走 console 内置视图，避免改变旧行为。
SUBCOMMANDS = {"llm": ("show", "order", "rm", "list")}

_MASK_PREFIX = "sk-..."


def _db(session: Any) -> Any:
    return getattr(session, "db", None)


def _mask(key: str) -> str:
    raw = str(key or "")
    if not raw:
        return "(空)"
    if raw.startswith("sk-") and len(raw) >= 8:
        return "sk-..." + raw[-4:]
    if len(raw) <= 4:
        return "*" * len(raw)
    return raw[:3] + "..." + raw[-4:]


def _profiles(db: Any) -> list[Any]:
    try:
        return list(db.list_profiles() or [])
    except Exception:  # noqa: BLE001
        return []


def _profile(db: Any, raw: str) -> Any:
    try:
        pid = int(str(raw).strip().lstrip("#"))
    except (TypeError, ValueError):
        return None
    try:
        return db.profile_by_id(pid)
    except Exception:  # noqa: BLE001
        return None


def _active_id(db: Any) -> int:
    try:
        active = db.active_profile()
        return int(getattr(active, "id", 0) or 0) if active is not None else 0
    except Exception:  # noqa: BLE001
        return 0


def _references(db: Any, profile_id: int) -> list[dict[str, Any]]:
    """profile 被任务/agent/会话引用的清单。"""
    try:
        rows = db.fetch_all(
            """
SELECT 'task' AS kind, t.id AS id, COALESCE(t.goal, t.description, '') AS label
FROM tasks t
WHERE t.llm_profile_id=%s OR t.active_llm_profile_id=%s
   OR EXISTS (SELECT 1 FROM task_llm_profiles x WHERE x.task_id=t.id AND x.profile_id=%s)
UNION ALL
SELECT 'agent', a.id, a.key FROM agents a WHERE a.llm_profile_id=%s
UNION ALL
SELECT 'conversation', c.id, COALESCE(c.title, '') FROM conversations c WHERE c.llm_profile_id=%s
ORDER BY 1, 2
""",
            (profile_id, profile_id, profile_id, profile_id, profile_id),
        )
    except Exception:  # noqa: BLE001 - 旧库缺引用表时不阻断 show
        return []
    return [
        {"kind": str(r[0]), "id": int(r[1]), "label": str(r[2] or "")[:80]}
        for r in (rows or [])
    ]


def _confirm(session: Any, question: str, *, default: bool = False) -> bool:
    fn = getattr(session, "confirm_fn", None)
    if callable(fn):
        try:
            return bool(fn(question, default=default))
        except Exception:  # noqa: BLE001
            return False
    try:
        answer = input(question + (" [Y/n] " if default else " [y/N] ")).strip().lower()
    except (EOFError, KeyboardInterrupt):
        return False
    if not answer:
        return default
    return answer in ("y", "yes", "是", "1")


def _chain(db: Any) -> list[Any]:
    """active 优先，其余按 priority DESC、id ASC；与 llm_profiles 视图同语义。"""
    rows = _profiles(db)
    active = _active_id(db)
    return sorted(
        rows,
        key=lambda p: (
            0 if int(getattr(p, "id", 0) or 0) == active else 1,
            -int(getattr(p, "priority", 0) or 0),
            int(getattr(p, "id", 0) or 0),
        ),
    )


def _show(db: Any, raw_id: str) -> tuple[str, dict[str, Any] | None]:
    profile = _profile(db, raw_id)
    if profile is None:
        return "没有配置 #%s" % str(raw_id).lstrip("#"), None
    pid = int(getattr(profile, "id", 0) or 0)
    refs = _references(db, pid)
    active = _active_id(db) == pid
    payload = {
        "id": pid,
        "name": str(getattr(profile, "name", "") or ""),
        "format": str(getattr(profile, "format", "") or ""),
        "model": str(getattr(profile, "model", "") or ""),
        "base_url": str(getattr(profile, "base_url", "") or ""),
        "api_key": _mask(str(getattr(profile, "api_key", "") or "")),
        "active": active,
        "priority": int(getattr(profile, "priority", 0) or 0),
        "references": refs,
        "reference_count": len(refs),
    }
    lines = [
        "LLM 配置 #%d" % pid,
        "  name      : %s" % payload["name"],
        "  model     : %s" % payload["model"],
        "  format    : %s" % payload["format"],
        "  base_url  : %s" % payload["base_url"],
        "  api_key   : %s" % payload["api_key"],
        "  active    : %s" % ("yes" if active else "no"),
        "  priority  : %d" % payload["priority"],
        "  references: %d" % len(refs),
    ]
    for ref in refs[:20]:
        lines.append("    - %s #%d %s" % (ref["kind"], ref["id"], ref["label"]))
    return "\n".join(lines), payload


def _order(db: Any, raw_ids: str) -> str:
    parts = [p.strip().lstrip("#") for p in str(raw_ids or "").split(",") if p.strip()]
    if not parts:
        return "用法: llm order <id,id,...>（按 fallback 链顺序）"
    try:
        wanted = [int(p) for p in parts]
    except ValueError:
        return "id 必须是数字，用逗号分隔，例如 1,2,3"
    if len(set(wanted)) != len(wanted):
        return "id 不能重复"
    profiles = _profiles(db)
    known = {int(getattr(p, "id", 0) or 0) for p in profiles}
    missing = [pid for pid in wanted if pid not in known]
    if missing:
        return "没有配置: " + ", ".join("#%d" % pid for pid in missing)
    rest = [int(getattr(p, "id", 0) or 0) for p in profiles if int(getattr(p, "id", 0) or 0) not in wanted]
    sequence = wanted + rest
    total = len(sequence)
    for index, pid in enumerate(sequence):
        db.exec("UPDATE llm_profiles SET priority=%s WHERE id=%s", (total - index, pid))
    by_id = {int(getattr(p, "id", 0) or 0): p for p in profiles}
    lines = ["fallback 链已重排（priority 越大越前；active 仍恒在最前）："]
    for index, pid in enumerate(sequence, 1):
        p = by_id.get(pid)
        lines.append(
            "  %2d. #%d %-20s priority=%d%s"
            % (
                index,
                pid,
                str(getattr(p, "name", "") if p else "")[:20],
                total - index + 1,
                "  [active]" if pid == _active_id(db) else "",
            )
        )
    return "\n".join(lines)


def _remove(db: Any, session: Any, raw_id: str) -> str:
    profile = _profile(db, raw_id)
    if profile is None:
        return "没有配置 #%s" % str(raw_id).lstrip("#")
    pid = int(getattr(profile, "id", 0) or 0)
    name = str(getattr(profile, "name", "") or "")
    if _active_id(db) == pid:
        others = [p for p in _profiles(db) if int(getattr(p, "id", 0) or 0) != pid]
        hint = ("，可先 llm use #%d" % int(getattr(others[0], "id", 0))) if others else "（当前没有其他配置可切换）"
        return "配置 #%d 是 active，先切换 active 再删除%s" % (pid, hint)
    refs = _references(db, pid)
    lines = ["即将删除配置 #%d %s" % (pid, name)]
    if refs:
        lines.append("它正被以下对象引用（删除会解除引用）：")
        for ref in refs[:30]:
            lines.append("  - %s #%d %s" % (ref["kind"], ref["id"], ref["label"]))
        if len(refs) > 30:
            lines.append("  ... 另有 %d 条" % (len(refs) - 30))
    question = "确认删除配置 #%d %s？" % (pid, name)
    if not _confirm(session, question, default=False):
        return "\n".join(lines + ["已取消"])
    try:
        db.delete_profile(pid)
    except Exception as exc:  # noqa: BLE001
        return "\n".join(lines + ["删除失败: " + str(exc)[:180]])
    return "\n".join(lines + ["deleted #%d" % pid])


def _usage(db: Any, rest: list[str]) -> tuple[str, dict[str, Any]]:
    profile_id = 0
    day = ""
    i = 0
    while i < len(rest):
        token = str(rest[i])
        if token == "--profile" and i + 1 < len(rest):
            try:
                profile_id = int(str(rest[i + 1]).lstrip("#"))
            except ValueError:
                return "用法: usage [--profile N] [--day YYYY-MM-DD]", {}
            i += 2
            continue
        if token.startswith("--profile="):
            try:
                profile_id = int(token.split("=", 1)[1].lstrip("#"))
            except ValueError:
                return "用法: usage [--profile N] [--day YYYY-MM-DD]", {}
            i += 1
            continue
        if token == "--day" and i + 1 < len(rest):
            day = str(rest[i + 1]).strip()
            i += 2
            continue
        if token.startswith("--day="):
            day = token.split("=", 1)[1].strip()
            i += 1
            continue
        return "用法: usage [--profile N] [--day YYYY-MM-DD]", {}
    if day and not re.fullmatch(r"\d{4}-\d{2}-\d{2}", day):
        return "日期格式应为 YYYY-MM-DD", {}

    profile_name = ""
    if profile_id:
        p = _profile(db, str(profile_id))
        if p is None:
            return "没有配置 #%d" % profile_id, {}
        profile_name = str(getattr(p, "name", "") or "")

    clauses = []
    args: list[Any] = []
    if profile_name:
        clauses.append("profile_name=%s")
        args.append(profile_name)
    if day:
        clauses.append("to_char(ts, 'YYYY-MM-DD')=%s")
        args.append(day)
    where = (" WHERE " + " AND ".join(clauses)) if clauses else ""
    try:
        rows = db.fetch_all(
            "SELECT profile_name, count(*) AS calls, "
            "COALESCE(sum(input_tokens),0), COALESCE(sum(output_tokens),0), "
            "COALESCE(sum(cache_read),0), COALESCE(sum(cache_write),0) "
            "FROM llm_usage" + where + " GROUP BY profile_name ORDER BY profile_name",
            tuple(args),
        )
    except Exception as exc:  # noqa: BLE001
        return "读取 llm_usage 失败: " + str(exc)[:180], {}

    items = [
        {
            "profile": str(r[0] or ""),
            "calls": int(r[1] or 0),
            "input_tokens": int(r[2] or 0),
            "output_tokens": int(r[3] or 0),
            "cache_read": int(r[4] or 0),
            "cache_write": int(r[5] or 0),
        }
        for r in (rows or [])
    ]
    totals: dict[str, int] = {
        "calls": sum(x["calls"] for x in items),
        "input_tokens": sum(x["input_tokens"] for x in items),
        "output_tokens": sum(x["output_tokens"] for x in items),
        "cache_read": sum(x["cache_read"] for x in items),
        "cache_write": sum(x["cache_write"] for x in items),
    }
    lines = []
    if profile_name:
        lines.append("usage profile=#%d %s" % (profile_id, profile_name))
    else:
        lines.append("usage all profiles")
    if day:
        lines.append("day=" + day)
    if items:
        for item in items:
            lines.append(
                "  %-24s calls=%d in=%d out=%d cache_r=%d cache_w=%d"
                % (
                    item["profile"] or "-",
                    item["calls"],
                    item["input_tokens"],
                    item["output_tokens"],
                    item["cache_read"],
                    item["cache_write"],
                )
            )
    lines.append(
        "  TOTAL                    calls=%d in=%d out=%d cache_r=%d cache_w=%d"
        % (
            totals["calls"],
            totals["input_tokens"],
            totals["output_tokens"],
            totals["cache_read"],
            totals["cache_write"],
        )
    )
    return "\n".join(lines), {"profile_id": profile_id, "profile": profile_name, "day": day, "rows": items, "total": totals}


def handle(session: Any, cmd: str, rest: list[str]) -> str | None:
    db = _db(session)
    if db is None:
        return "数据库未连接"
    if cmd == "usage":
        text, _payload = _usage(db, rest)
        session.status = "usage"
        return text
    if cmd != "llm":
        return None
    sub = str(rest[0]).lower() if rest else ""
    if sub == "show":
        if len(rest) < 2:
            return "用法: llm show <id>"
        text, _ = _show(db, rest[1])
        session.status = "llm show"
        return text
    if sub == "rm":
        if len(rest) < 2:
            return "用法: llm rm <id>"
        text = _remove(db, session, rest[1])
        session.status = "llm rm"
        return text
    if sub == "order":
        if len(rest) < 2:
            return "用法: llm order <id,id,...>"
        text = _order(db, rest[1])
        session.status = "llm order"
        return text
    if sub == "list" or not sub:
        lines = ["%d profiles" % len(_chain(db))]
        for index, p in enumerate(_chain(db), 1):
            pid = int(getattr(p, "id", 0) or 0)
            lines.append(
                "  %2d. #%d %-20s %-8s %-20s%s"
                % (
                    index,
                    pid,
                    str(getattr(p, "name", "") or "")[:20],
                    str(getattr(p, "format", "") or "")[:8],
                    str(getattr(p, "model", "") or "")[:20],
                    "  [active]" if pid == _active_id(db) else "",
                )
            )
        session.status = "llm"
        return "\n".join(lines)
    return "用法: llm show <id> | rm <id> | order <id,id> | list"


def json_payload(session: Any, cmd: str, rest: list[str]) -> dict[str, Any] | None:
    db = _db(session)
    if db is None:
        return {"error": "数据库未连接"}
    if cmd == "usage":
        _text, payload = _usage(db, rest)
        return {"view": "usage", **payload}
    if cmd != "llm":
        return None
    sub = str(rest[0]).lower() if rest else ""
    if sub == "show" and len(rest) >= 2:
        _text, payload = _show(db, rest[1])
        return {"view": "llm-show", **(payload or {"error": _text})}
    if sub == "list" or not sub:
        return {
            "view": "llm-list",
            "profiles": [
                {
                    "id": int(getattr(p, "id", 0) or 0),
                    "name": str(getattr(p, "name", "") or ""),
                    "format": str(getattr(p, "format", "") or ""),
                    "model": str(getattr(p, "model", "") or ""),
                    "base_url": str(getattr(p, "base_url", "") or ""),
                    "priority": int(getattr(p, "priority", 0) or 0),
                    "active": int(getattr(p, "id", 0) or 0) == _active_id(db),
                }
                for p in _chain(db)
            ],
        }
    return None


__all__ = ["HELP", "handle", "json_payload"]