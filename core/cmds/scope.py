"""任务授权范围与任务级拦截规则命令。

本模块只通过公开的 DB/AssetStore 方法写库，不碰 console.py。

命令由 ``core/cmds/__init__.py`` 自动发现；命令名以下面的 ``HELP`` 为准。
"""

from __future__ import annotations

import ipaddress
from typing import Any

from rnet.db.company_scope import ScopeInput, parse_scope_input


HELP: dict[str, str] = {
    "scope": (
        "任务授权范围。scope（所有任务概览）| scope <task_id> | "
        "scope add <task_id> <kind> <value> | "
        "scope rm <task_id> <scope_id>  "
        "(kind: company|root_domain|subdomain|ip|cidr|icp|keyword)"
    ),
    "intercept-task": (
        "任务级拦截规则。intercept-task <task_id> | "
        "intercept-task add <task_id> block|allow <域名|IP|CIDR> [备注] | "
        "intercept-task rm <task_id> <rule_id>"
    ),
}

#: console 的内置 ``scope`` 视图由本模块整体接管（p4 OWN_FULL 机制）。
OWN_FULL = ("scope",)
#: 兼容尚未支持 OWN_FULL 的旧调度：至少让写子命令先到模块。
SUBCOMMANDS = {"scope": ("add", "rm")}

_SCOPE_KINDS = (
    "company",
    "root_domain",
    "subdomain",
    "ip",
    "cidr",
    "icp",
    "keyword",
)


def _one_line(text: Any) -> str:
    return " ".join(str(text or "").split())


def _error(text: Any) -> str:
    return "错误: " + (_one_line(text)[:240] or "未知错误")


def _task_id(raw: Any) -> int:
    text = str(raw or "").strip().lstrip("#")
    try:
        value = int(text)
    except (TypeError, ValueError) as exc:
        raise ValueError("task_id 必须是正整数") from exc
    if value <= 0:
        raise ValueError("task_id 必须是正整数")
    return value


def _task(db: Any, raw: Any) -> tuple[int, Any]:
    tid = _task_id(raw)
    task = db.get_task(tid)
    if task is None:
        raise ValueError("任务不存在: #%d" % tid)
    return tid, task


def _asset_store(db: Any) -> Any:
    store = db.assets()
    if store is None:
        raise ValueError("AssetStore 未启用")
    return store


def _scope_value(scope: Any) -> str:
    # TaskScope 的不同 kind 把值放在不同列：domain / net / value / raw。
    for attr in ("domain", "net", "value", "raw"):
        value = getattr(scope, attr, "")
        if value:
            return str(value)
    return "-"


def _scope_company(scope: Any) -> str:
    name = str(getattr(scope, "company_name", "") or "")
    if name:
        return name
    company_id = getattr(scope, "company_id", None)
    if company_id:
        return "#%s" % company_id
    return "-"


def _scope_line(scope: Any) -> str:
    return "#%s  %-12s %-42s source=%s  reason=%s" % (
        getattr(scope, "id", 0) or "-",
        str(getattr(scope, "kind", "") or "-"),
        _scope_value(scope)[:42],
        str(getattr(scope, "source", "") or "-"),
        _one_line(getattr(scope, "reason", "") or "-")[:80],
    )


def _rule_line(rule: Any) -> str:
    action = str(getattr(rule, "action", "") or "block")
    return "#%s  %-5s %-12s %-42s enabled=%s  note=%s" % (
        getattr(rule, "id", 0) or "-",
        action,
        str(getattr(rule, "kind", "") or "-"),
        str(getattr(rule, "pattern", "") or "")[:42],
        "yes" if getattr(rule, "enabled", False) else "no",
        _one_line(getattr(rule, "note", "") or "-")[:80],
    )


def _scope_item(scope: Any) -> dict[str, Any]:
    return {
        "id": int(getattr(scope, "id", 0) or 0),
        "kind": str(getattr(scope, "kind", "") or ""),
        "value": _scope_value(scope),
        "source": str(getattr(scope, "source", "") or ""),
        "reason": str(getattr(scope, "reason", "") or ""),
        "company": _scope_company(scope),
    }


def _scope_payload(store: Any, tid: int) -> dict[str, Any]:
    rows = store.list_task_scope(tid) or []
    return {"scope": [_scope_item(row) for row in rows]}


def _rules_payload(store: Any, tid: int) -> dict[str, Any]:
    rows = store.list_task_intercept_rules(tid) or []
    return {"rules": [row.to_dict() for row in rows]}


def _scope_overview(db: Any) -> dict[str, Any]:
    """所有任务的 scope 计数概览（只读）。"""
    rows = db.fetch_all(
        """
        SELECT task_id, kind, COALESCE(source,''), count(*)
        FROM task_scope
        GROUP BY task_id, kind, COALESCE(source,'')
        ORDER BY task_id, kind, COALESCE(source,'')
        """
    ) or []
    tasks: dict[int, dict[str, Any]] = {}
    for task_id, kind, source, count in rows:
        item = tasks.setdefault(
            int(task_id),
            {"task_id": int(task_id), "total": 0, "kinds": {}, "sources": {}},
        )
        count = int(count or 0)
        item["total"] += count
        item["kinds"][str(kind or "-")] = item["kinds"].get(str(kind or "-"), 0) + count
        src = str(source or "-")
        item["sources"][src] = item["sources"].get(src, 0) + count
    return {"scope": [], "tasks": [tasks[key] for key in sorted(tasks)]}


def _validate_scope_value(kind: str, value: str) -> str:
    """用后端同一套 parser 预校验，并返回要落库的规范化 value。"""
    if kind == "ip":
        parse_scope_input(ScopeInput(value=value, kind="ip"))
        # 裸 IP 交给 add_agent_scope 归一成 /32（不要传 /32 否则会被当成 cidr）。
        return value
    if kind == "cidr":
        parsed = parse_scope_input(ScopeInput(value=value, kind="cidr"))
        return str(parsed.net)
    if kind == "icp":
        parsed = parse_scope_input(ScopeInput(value=value, kind="icp"))
        return str(parsed.value)
    if kind == "keyword":
        parsed = parse_scope_input(ScopeInput(value=value, kind="keyword"))
        return str(parsed.value)
    return value


def _rule_kind(pattern: str) -> str:
    text = pattern.strip()
    if not text:
        raise ValueError("pattern 不能为空")
    if any(ch.isspace() for ch in text):
        raise ValueError("pattern 不能包含空白；备注请放到参数最后")
    if "/" in text:
        try:
            ipaddress.ip_network(text, strict=False)
        except ValueError as exc:
            raise ValueError("无效 CIDR: %s" % text) from exc
        return "cidr"
    try:
        ipaddress.ip_address(text)
        return "exact_ip"
    except ValueError:
        pass
    if text.startswith(("http://", "https://")):
        return "fuzzy_url" if "*" in text else "exact_url"
    if "*" in text:
        return "fuzzy_domain"
    return "exact_domain"


def _scope_text(store: Any, tid: int) -> str:
    rows = store.list_task_scope(tid) or []
    lines = [
        "#%d scope %d 条" % (tid, len(rows)),
        "  %-5s %-14s %-34s %-7s %-24s %-20s"
        % ("id", "kind", "value", "source", "reason", "company"),
        "  %-5s %-14s %-34s %-7s %-24s %-20s"
        % ("-" * 5, "-" * 14, "-" * 34, "-" * 7, "-" * 24, "-" * 20),
    ]
    if not rows:
        lines.append("  -")
    else:
        for row in rows:
            lines.append(
                "  %-5s %-14s %-34s %-7s %-24s %-20s"
                % (
                    getattr(row, "id", "-"),
                    str(getattr(row, "kind", "") or "-")[:14],
                    _scope_value(row)[:34],
                    str(getattr(row, "source", "") or "-")[:7],
                    _one_line(getattr(row, "reason", "") or "-")[:24],
                    _scope_company(row)[:20],
                )
            )
    return "\n".join(lines)


def _scope_overview_text(db: Any) -> str:
    payload = _scope_overview(db)
    tasks = payload.get("tasks") or []
    if not tasks:
        return "没有 task_scope 记录。用法: scope <task_id>"
    lines = ["scope 概览  任务数=%d" % len(tasks)]
    for item in tasks:
        kinds = ", ".join(
            "%s:%d" % (key, value) for key, value in sorted(item["kinds"].items())
        )
        sources = ", ".join(
            "%s:%d" % (key, value) for key, value in sorted(item["sources"].items())
        )
        lines.append(
            "  #%-5s total=%-4s kinds=%-30s sources=%s"
            % (item["task_id"], item["total"], kinds, sources)
        )
    return "\n".join(lines)


def _rules_text(store: Any, tid: int) -> str:
    rows = store.list_task_intercept_rules(tid) or []
    lines = ["#%d task intercept %d 条" % (tid, len(rows))]
    if not rows:
        lines.append("  -")
    else:
        lines.extend("  " + _rule_line(row) for row in rows)
    return "\n".join(lines)


def _run_scope(session: Any, rest: list[str]) -> tuple[str, dict[str, Any]]:
    db = session.db
    if not rest:
        return _scope_overview_text(db), _scope_overview(db)

    sub = rest[0].lower()
    if sub == "add":
        if len(rest) < 4:
            raise ValueError(
                "用法: scope add <task_id> <kind> <value> "
                "(kind: %s)" % "|".join(_SCOPE_KINDS)
            )
        tid, _task_obj = _task(db, rest[1])
        kind = rest[2].strip().lower()
        value = " ".join(rest[3:]).strip()
        if kind not in _SCOPE_KINDS:
            raise ValueError(
                "不支持的 kind: %s（可用: %s）"
                % (kind or "-", "|".join(_SCOPE_KINDS))
            )
        if not value:
            raise ValueError("value 不能为空")
        value = _validate_scope_value(kind, value)
        store = _asset_store(db)
        scope = store.add_agent_scope(
            tid, kind, value, reason="CLI scope add", source="agent"
        )
        payload = _scope_payload(store, tid)
        return (
            "已添加 scope: %s %s（source=agent）"
            % (getattr(scope, "kind", kind), _scope_value(scope)),
            payload,
        )

    if sub == "rm":
        if len(rest) < 3:
            raise ValueError("用法: scope rm <task_id> <scope_id>")
        tid, _task_obj = _task(db, rest[1])
        try:
            scope_id = int(str(rest[2]).lstrip("#"))
        except (TypeError, ValueError) as exc:
            raise ValueError("scope_id 必须是正整数") from exc
        if scope_id <= 0:
            raise ValueError("scope_id 必须是正整数")
        store = _asset_store(db)
        removed = bool(store.delete_task_scope(tid, scope_id))
        payload = _scope_payload(store, tid)
        return (
            ("已删除 scope #%d（task #%d）" % (scope_id, tid))
            if removed
            else ("没有找到 scope #%d（task #%d）" % (scope_id, tid)),
            payload,
        )

    # 列表：scope <task_id>
    tid, _task_obj = _task(db, rest[0])
    store = _asset_store(db)
    return _scope_text(store, tid), _scope_payload(store, tid)


def _run_intercept(session: Any, rest: list[str]) -> tuple[str, dict[str, Any]]:
    db = session.db
    if not rest:
        raise ValueError(
            "用法: intercept-task <task_id> | add <task_id> block|allow <pattern> [备注] | rm <task_id> <rule_id>"
        )

    sub = rest[0].lower()
    if sub == "add":
        if len(rest) < 4:
            raise ValueError(
                "用法: intercept-task add <task_id> block|allow <域名|IP|CIDR> [备注]"
            )
        tid, _task_obj = _task(db, rest[1])
        action = rest[2].strip().lower()
        if action not in ("block", "allow"):
            raise ValueError("action 只能是 block 或 allow")
        pattern = rest[3].strip()
        note = " ".join(rest[4:]).strip()
        kind = _rule_kind(pattern)
        store = _asset_store(db)
        rule = store.create_task_intercept_rule(
            tid, action, kind, pattern, note, True
        )
        payload = _rules_payload(store, tid)
        return "已添加拦截规则: " + _rule_line(rule), payload

    if sub == "rm":
        if len(rest) < 3:
            raise ValueError("用法: intercept-task rm <task_id> <rule_id>")
        tid, _task_obj = _task(db, rest[1])
        try:
            rule_id = int(str(rest[2]).lstrip("#"))
        except (TypeError, ValueError) as exc:
            raise ValueError("rule_id 必须是正整数") from exc
        if rule_id <= 0:
            raise ValueError("rule_id 必须是正整数")
        store = _asset_store(db)
        removed = bool(store.delete_task_intercept_rule(tid, rule_id))
        payload = _rules_payload(store, tid)
        return (
            ("已删除拦截规则 #%d（task #%d）" % (rule_id, tid))
            if removed
            else ("没有找到拦截规则 #%d（task #%d）" % (rule_id, tid)),
            payload,
        )

    # 列表：intercept-task <task_id>
    tid, _task_obj = _task(db, rest[0])
    store = _asset_store(db)
    return _rules_text(store, tid), _rules_payload(store, tid)


def _run(session: Any, cmd: str, rest: list[str]) -> tuple[str, dict[str, Any] | None]:
    if cmd == "scope":
        return _run_scope(session, rest)
    if cmd == "intercept-task":
        return _run_intercept(session, rest)
    raise ValueError("未知命令: " + str(cmd))


def _is_write(cmd: str, rest: list[str]) -> bool:
    return bool(rest) and str(rest[0]).lower() in ("add", "rm")


def _cache_key(cmd: str, rest: list[str]) -> tuple[str, tuple[str, ...]]:
    return cmd, tuple(str(item) for item in rest)


def handle(session: Any, cmd: str, rest: list[str]) -> str | None:
    """执行 scope / intercept-task 命令。"""
    try:
        text, payload = _run(session, cmd, list(rest))
    except Exception as exc:  # noqa: BLE001 - CLI 只输出一行，不抛栈
        return _error(exc)
    if payload is not None:
        try:
            setattr(session, "_scope_cmd_cache", (_cache_key(cmd, rest), payload))
        except Exception:  # noqa: BLE001 - 测试替身可能禁止设属性
            pass
    return text


def json_payload(session: Any, cmd: str, rest: list[str]) -> dict[str, Any] | None:
    """JSON 输出；写入命令在 handle 未先执行时才会执行一次。

    p4 的 console 若先调用 handle 再调用本函数，命中缓存，不会重复写库。
    """
    if cmd not in HELP:
        return None
    try:
        # 写入命令：优先用 handle 已生成的同参数结果，避免重复写库。
        if _is_write(cmd, list(rest)):
            cache = getattr(session, "_scope_cmd_cache", None)
            if (
                isinstance(cache, tuple)
                and len(cache) == 2
                and cache[0] == _cache_key(cmd, rest)
            ):
                payload = cache[1]
                return payload if isinstance(payload, dict) else None
            text = handle(session, cmd, list(rest))
            if str(text or "").startswith("错误:"):
                return {"error": str(text)[:240]}
            cache = getattr(session, "_scope_cmd_cache", None)
            if (
                isinstance(cache, tuple)
                and len(cache) == 2
                and cache[0] == _cache_key(cmd, rest)
                and isinstance(cache[1], dict)
            ):
                return cache[1]
            return None

        # 列表命令：直接读当前状态，避免缓存过期。
        if cmd == "scope":
            if not rest:
                return _scope_overview(session.db)
            tid, _task_obj = _task(session.db, rest[0])
            store = _asset_store(session.db)
            return _scope_payload(store, tid)
        if cmd == "intercept-task":
            if not rest:
                raise ValueError("用法: intercept-task <task_id>")
            tid, _task_obj = _task(session.db, rest[0])
            store = _asset_store(session.db)
            return _rules_payload(store, tid)
        return None
    except Exception as exc:  # noqa: BLE001
        return {"error": _one_line(exc)[:240] or "未知错误"}


__all__ = ["HELP", "handle", "json_payload"]