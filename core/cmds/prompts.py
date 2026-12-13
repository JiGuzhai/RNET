"""``prompts`` 扩展命令：show / versions / diff / rollback。

版本写入走 DB ``save_prompt``（追加新版本并更新 agents.current_prompt_id），
永不删旧版本。
"""

from __future__ import annotations

import difflib
from typing import Any

HELP: dict[str, str] = {
    "prompts": "提示词：prompts show <agent> | versions <agent> | diff <agent> <v1> <v2> | rollback <agent> <v>",
}

#: 子命令抢先：仅声明过的子命令走本模块；裸 ``prompts`` 继续走内置视图。
SUBCOMMANDS = {"prompts": ("show", "versions", "diff", "rollback")}


def _db(session: Any) -> Any:
    return getattr(session, "db", None)


def _agent(db: Any, key: str) -> Any:
    try:
        return db.get_agent_by_key(str(key or "").strip())
    except Exception:  # noqa: BLE001
        return None


def _current_version_rows(db: Any, agent_id: int) -> tuple[int, list[dict[str, Any]]]:
    """返回 ``(current_prompt_id, versions)``；version 是版本号，id 是行 id。"""
    current_id = 0
    try:
        row = db.fetch_one("SELECT COALESCE(current_prompt_id,0) FROM agents WHERE id=%s", (agent_id,))
        if row is not None:
            current_id = int(row[0] or 0)
    except Exception:  # noqa: BLE001
        current_id = 0
    try:
        rows = db.fetch_all(
            "SELECT id,version,template_text,COALESCE(note,''),created_at "
            "FROM agent_prompts WHERE agent_id=%s ORDER BY version DESC",
            (agent_id,),
        )
    except Exception:  # noqa: BLE001
        rows = []
    out = []
    for r in rows or []:
        text = str(r[2] or "")
        out.append(
            {
                "id": int(r[0] or 0),
                "version": int(r[1] or 0),
                "template": text,
                "length": len(text),
                "note": str(r[3] or ""),
                "created_at": r[4],
                "current": int(r[0] or 0) == current_id,
            }
        )
    return current_id, out


def _find_version(versions: list[dict[str, Any]], raw: str) -> dict[str, Any] | None:
    token = str(raw or "").strip().lstrip("#vV")
    try:
        value = int(token)
    except ValueError:
        return None
    for item in versions:
        if int(item["version"]) == value:
            return item
    for item in versions:
        if int(item["id"]) == value:
            return item
    return None


def _fmt_time(value: Any) -> str:
    try:
        return value.strftime("%Y-%m-%d %H:%M:%S")
    except Exception:  # noqa: BLE001
        return str(value or "")[:19]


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


def _resolve_agent(db: Any, raw: str) -> tuple[Any, list[dict[str, Any]], int]:
    agent = _agent(db, raw)
    if agent is None:
        return None, [], 0
    current_id, versions = _current_version_rows(db, int(getattr(agent, "id", 0) or 0))
    return agent, versions, current_id


def _show(db: Any, raw_agent: str) -> tuple[str, dict[str, Any] | None]:
    agent, versions, current_id = _resolve_agent(db, raw_agent)
    if agent is None:
        return "没有 agent: " + str(raw_agent), None
    try:
        text = str(db.current_prompt(int(getattr(agent, "id", 0) or 0)) or "")
    except Exception:  # noqa: BLE001
        text = ""
    current = next((v for v in versions if v["id"] == current_id), None)
    payload = {
        "agent": str(getattr(agent, "key", "") or ""),
        "agent_id": int(getattr(agent, "id", 0) or 0),
        "current_prompt_id": current_id,
        "version": int(current["version"]) if current else 0,
        "chars": len(text),
        "prompt": text,
    }
    return text, payload


def _versions(db: Any, raw_agent: str) -> tuple[str, dict[str, Any] | None]:
    agent, versions, current_id = _resolve_agent(db, raw_agent)
    if agent is None:
        return "没有 agent: " + str(raw_agent), None
    lines = [
        "%s 的提示词版本（共 %d 条；* 为当前）" % (getattr(agent, "key", raw_agent), len(versions))
    ]
    for item in versions:
        lines.append(
            "  %s id=%-4d version=%-3d chars=%-5d %s%s"
            % (
                "*" if item["current"] else " ",
                item["id"],
                item["version"],
                item["length"],
                _fmt_time(item["created_at"]),
                ("  " + item["note"][:50]) if item["note"] else "",
            )
        )
    if not versions:
        lines.append("  （没有版本记录，当前提示词来自内置默认）")
    payload = {
        "agent": str(getattr(agent, "key", "") or ""),
        "agent_id": int(getattr(agent, "id", 0) or 0),
        "current_prompt_id": current_id,
        "versions": [
            {
                "id": v["id"],
                "version": v["version"],
                "chars": v["length"],
                "created_at": _fmt_time(v["created_at"]),
                "current": v["current"],
                "note": v["note"],
            }
            for v in versions
        ],
    }
    return "\n".join(lines), payload


def _diff(db: Any, raw_agent: str, raw_v1: str, raw_v2: str) -> tuple[str, dict[str, Any] | None]:
    agent, versions, _current = _resolve_agent(db, raw_agent)
    if agent is None:
        return "没有 agent: " + str(raw_agent), None
    left = _find_version(versions, raw_v1)
    right = _find_version(versions, raw_v2)
    if left is None:
        return "没有版本: " + str(raw_v1), None
    if right is None:
        return "没有版本: " + str(raw_v2), None
    a = str(left["template"]).splitlines()
    b = str(right["template"]).splitlines()
    lines = [
        "--- %s v%s (id=%d, %d 行)" % (getattr(agent, "key", raw_agent), left["version"], left["id"], len(a)),
        "+++ %s v%s (id=%d, %d 行)" % (getattr(agent, "key", raw_agent), right["version"], right["id"], len(b)),
    ]
    matcher = difflib.SequenceMatcher(None, a, b)
    plus = minus = 0
    for tag, i1, i2, j1, j2 in matcher.get_opcodes():
        if tag == "equal":
            for offset in range(i1, i2):
                lines.append("  %4d  %s" % (offset + 1, a[offset]))
            continue
        lines.append("@@ -%d,%d +%d,%d @@" % (i1 + 1, i2 - i1, j1 + 1, j2 - j1))
        for offset in range(i1, i2):
            lines.append("- %4d  %s" % (offset + 1, a[offset]))
            minus += 1
        for offset in range(j1, j2):
            lines.append("+ %4d  %s" % (offset + 1, b[offset]))
            plus += 1
    payload = {
        "agent": str(getattr(agent, "key", "") or ""),
        "v1": left["version"],
        "v2": right["version"],
        "added": plus,
        "removed": minus,
        "diff": "\n".join(lines),
    }
    return "\n".join(lines), payload


def _rollback(db: Any, session: Any, raw_agent: str, raw_version: str) -> tuple[str, dict[str, Any] | None]:
    agent, versions, _current = _resolve_agent(db, raw_agent)
    if agent is None:
        return "没有 agent: " + str(raw_agent), None
    target = _find_version(versions, raw_version)
    if target is None:
        return "没有版本: " + str(raw_version), None
    key = str(getattr(agent, "key", raw_agent))
    if not _confirm(
        session,
        "回滚 %s 到 v%d（会新增一条版本记录，旧版本保留）？" % (key, target["version"]),
        default=False,
    ):
        return "已取消", None
    try:
        new_version = int(
            db.save_prompt(
                int(getattr(agent, "id", 0) or 0),
                str(target["template"]),
                note="回滚到 v%d" % target["version"],
                by="cli",
            )
        )
    except Exception as exc:  # noqa: BLE001
        return "回滚失败: " + str(exc)[:180], None
    try:
        row = db.fetch_one("SELECT current_prompt_id FROM agents WHERE id=%s", (int(getattr(agent, "id", 0) or 0),))
        current_id = int(row[0] or 0) if row is not None else 0
    except Exception:  # noqa: BLE001
        current_id = 0
    text = "rolled back %s to v%d -> new version v%d (current_prompt_id=%d)" % (
        key,
        target["version"],
        new_version,
        current_id,
    )
    return text, {
        "agent": key,
        "from_version": target["version"],
        "new_version": new_version,
        "current_prompt_id": current_id,
        "ok": True,
    }


def handle(session: Any, cmd: str, rest: list[str]) -> str | None:
    db = _db(session)
    if db is None:
        return "数据库未连接"
    sub = str(rest[0]).lower() if rest else ""
    args = [str(x) for x in rest[1:]]
    if sub == "show":
        if not args:
            return "用法: prompts show <agent>"
        text, _payload = _show(db, args[0])
        session.status = "prompts show"
        return text
    if sub == "versions":
        if not args:
            return "用法: prompts versions <agent>"
        text, _payload = _versions(db, args[0])
        session.status = "prompts versions"
        return text
    if sub == "diff":
        if len(args) < 3:
            return "用法: prompts diff <agent> <v1> <v2>"
        text, _payload = _diff(db, args[0], args[1], args[2])
        session.status = "prompts diff"
        return text
    if sub == "rollback":
        if len(args) < 2:
            return "用法: prompts rollback <agent> <v>"
        text, _payload = _rollback(db, session, args[0], args[1])
        session.status = "prompts rollback"
        return text
    return "用法: prompts show <agent> | versions <agent> | diff <agent> <v1> <v2> | rollback <agent> <v>"


def json_payload(session: Any, cmd: str, rest: list[str]) -> dict[str, Any] | None:
    db = _db(session)
    if db is None:
        return {"error": "数据库未连接"}
    sub = str(rest[0]).lower() if rest else ""
    args = [str(x) for x in rest[1:]]
    if sub == "show" and args:
        _text, payload = _show(db, args[0])
        return {"view": "prompts-show", **(payload or {"error": _text})}
    if sub == "versions" and args:
        _text, payload = _versions(db, args[0])
        return {"view": "prompts-versions", **(payload or {"error": _text})}
    if sub == "diff" and len(args) >= 3:
        _text, payload = _diff(db, args[0], args[1], args[2])
        return {"view": "prompts-diff", **(payload or {"error": _text})}
    if sub == "rollback" and len(args) >= 2:
        _text, payload = _rollback(db, session, args[0], args[1])
        return {"view": "prompts-rollback", **(payload or {"error": _text})}
    return None


__all__ = ["HELP", "handle", "json_payload"]