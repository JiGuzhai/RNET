"""资产手工维护与全局资产拦截规则。

命令模块（由 ``core/cmds/__init__.py`` 自动发现，不修改 console.py）：

    assets add <task_id> <type> <value> [...字段]
    assets edit <asset_id> <字段>=<值> [...]
    assets rm <asset_id>
    assets rm --host <host>
    assets rm --task <task_id>
    assets count [task_id]
    intercept-assets
    intercept-assets add block <域名|IP|CIDR> [备注]
    intercept-assets rm <rule_id>

新增统一走 ``rnet.server.asset_tools.insert_assets``，因此与 worker 的
``insert_assets`` 完全同一套 upsert / 自动入范围 / 拦截闸门语义。
"""

from __future__ import annotations

import ipaddress
import json
from typing import Any

from rnet.server.asset_tools import insert_assets

HELP: dict[str, str] = {
    "assets": (
        "资产手工维护。assets add <task_id> <type> <value> [...字段] | "
        "assets edit <asset_id> <字段>=<值> [...] | "
        "assets rm <asset_id> | assets rm --host <host> | "
        "assets rm --task <task_id> | assets count [task_id]  "
        "(type: root_domain|subdomain|ip|app|service|endpoint)"
    ),
    "intercept-assets": (
        "全局资产拦截规则。intercept-assets | "
        "intercept-assets add block <域名|IP|CIDR> [备注] | "
        "intercept-assets rm <rule_id>"
    ),
}

#: ``assets`` 是 console 的内置视图名；只有这些子命令交给本模块。
SUBCOMMANDS: dict[str, tuple[str, ...]] = {
    "assets": ("add", "edit", "rm", "count"),
}

VIEW_NAMES: tuple[str, ...] = ()

ASSET_TYPES = ("root_domain", "subdomain", "ip", "app", "service", "endpoint")
_ARRAY_FIELDS = {"technologies", "bound_domains", "record_value"}
_JSON_FIELDS = {"open_ports", "auth", "params"}
_SCALAR_FIELDS = {
    "domain": "domain",
    "root_domain": "root_domain",
    "ip": "ip",
    "port": "port",
    "icp": "icp",
    "record_type": "record_type",
    "bundle_id": "bundle_id",
    "app_name": "app_name",
    "name": "app_name",
    "category": "category",
    "description": "app_description",
    "app_description": "app_description",
    "app_icp": "app_icp",
    "url": "url",
    "service_type": "service_type",
    "service_name": "service_name",
    "favicon_mmh3": "favicon_mmh3",
    "status_code": "status_code",
    "content_length": "content_length",
    "page_title": "page_title",
    "method": "method",
}
_INT_FIELDS = {"port", "status_code", "content_length"}


def _one_line(value: Any) -> str:
    return " ".join(str(value or "").split())


def _error(value: Any) -> str:
    return "错误: " + (_one_line(value)[:240] or "未知错误")


def _positive_int(raw: Any, label: str) -> int:
    text = str(raw or "").strip().lstrip("#")
    try:
        value = int(text)
    except (TypeError, ValueError) as exc:
        raise ValueError(label + " 必须是正整数") from exc
    if value <= 0:
        raise ValueError(label + " 必须是正整数")
    return value


def _task_id(raw: Any) -> int:
    return _positive_int(raw, "task_id")


def _task(db: Any, raw: Any) -> tuple[int, Any]:
    tid = _task_id(raw)
    task = db.get_task(tid)
    if task is None:
        raise ValueError("任务不存在: #%d" % tid)
    return tid, task


def _store(session: Any) -> Any:
    store = session.db.assets()
    if store is None:
        raise ValueError("AssetStore 未启用")
    return store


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


def _ask_text(session: Any, prompt: str) -> str:
    ask = getattr(session, "_form_ask", None)
    if callable(ask):
        try:
            return str(ask(prompt)).strip()
        except Exception:  # noqa: BLE001
            return ""
    try:
        return input(prompt).strip()
    except (EOFError, KeyboardInterrupt):
        return ""


def _parse_fields(tokens: list[str]) -> dict[str, Any]:
    fields: dict[str, Any] = {}
    for token in tokens:
        if "=" not in str(token):
            raise ValueError("字段格式必须是 字段=值: " + str(token))
        key, value = str(token).split("=", 1)
        key = key.strip().lower()
        if not key:
            raise ValueError("字段名不能为空")
        value = value.strip()
        if key in _ARRAY_FIELDS:
            fields[key] = [item.strip() for item in value.split(",") if item.strip()]
        elif key in _JSON_FIELDS:
            try:
                parsed = json.loads(value) if value else []
            except ValueError as exc:
                raise ValueError("%s 必须是 JSON 数组: %s" % (key, value)) from exc
            if not isinstance(parsed, list):
                raise ValueError("%s 必须是 JSON 数组" % key)
            fields[key] = parsed
        else:
            fields[key] = value
    return fields


def _add_item(kind: str, value: str, fields: dict[str, Any]) -> dict[str, Any]:
    item: dict[str, Any] = {"type": kind}
    if kind == "ip":
        item["ip"] = value
    elif kind in ("root_domain", "subdomain"):
        item["domain"] = value
    elif kind == "app":
        item["app_name"] = value
    elif kind in ("service", "endpoint"):
        item["url"] = value
    item.update(fields)
    if kind == "ip" and not str(item.get("ip") or "").strip():
        raise ValueError("ip 不能为空")
    if kind in ("root_domain", "subdomain") and not str(item.get("domain") or "").strip():
        raise ValueError(kind + " 需要 domain/value")
    if kind == "app" and not str(item.get("app_name") or "").strip():
        raise ValueError("app 需要 app_name/value")
    if kind == "endpoint" and not str(item.get("url") or "").strip():
        raise ValueError("endpoint 需要 url/value")
    return item


def _add(session: Any, rest: list[str]) -> tuple[str, dict[str, Any]]:
    if len(rest) < 3:
        raise ValueError("用法: assets add <task_id> <type> <value> [...字段]")
    tid, _task_obj = _task(session.db, rest[0])
    kind = rest[1].strip().lower()
    if kind not in ASSET_TYPES:
        raise ValueError("不支持的 type: %s（可用: %s）" % (kind or "-", "|".join(ASSET_TYPES)))
    value = rest[2].strip()
    if not value:
        raise ValueError("value 不能为空")
    fields = _parse_fields(rest[3:])
    item = _add_item(kind, value, fields)
    result = insert_assets(_store(session), tid, {"assets": [item]})
    errors = list(result.get("errors") or [])
    if errors:
        first = errors[0]
        message = first.get("error") if isinstance(first, dict) else str(first)
        raise ValueError(message or "新增失败")
    rows = list(result.get("results") or [])
    if not rows:
        raise ValueError("新增失败：没有返回资产 id")
    row = rows[0]
    asset_id = int(row.get("id") or 0)
    payload = {
        "view": "assets",
        "action": "add",
        "task_id": tid,
        "asset_id": asset_id,
        "type": kind,
        "value": value,
        "fields": fields,
    }
    return "已添加资产 #%d  type=%s  task=#%d" % (asset_id, kind, tid), payload


def _edit(session: Any, rest: list[str]) -> tuple[str, dict[str, Any]]:
    if len(rest) < 2:
        raise ValueError("用法: assets edit <asset_id> <字段>=<值> [...]")
    asset_id = _positive_int(rest[0], "asset_id")
    fields = _parse_fields(rest[1:])
    if not fields:
        raise ValueError("至少给一个 字段=值")
    store = _store(session)
    existing = store.get_by_ids([asset_id])
    if not existing:
        raise ValueError("资产不存在: #%d" % asset_id)

    from rnet.db.assets import validate_asset_ip

    assignments: list[str] = []
    params: list[Any] = []
    for key, value in fields.items():
        if key in _ARRAY_FIELDS:
            values = value if isinstance(value, list) else [str(value)]
            assignments.append(
                ("%s = (SELECT ARRAY(SELECT DISTINCT unnest("
                 "COALESCE(%s, '{}'::text[]) || %%s::text[])))" % (key, key))
            )
            params.append(values)
            continue
        column = _SCALAR_FIELDS.get(key)
        if column is None:
            raise ValueError("不支持编辑字段: %s" % key)
        if column == "ip":
            validate_asset_ip(str(value or ""))
        if column in _INT_FIELDS:
            try:
                value = int(str(value))
            except (TypeError, ValueError) as exc:
                raise ValueError("%s 必须是整数" % key) from exc
        if column == "service_type" and str(value) not in ("http", "other", ""):
            raise ValueError("service_type 只能是 http 或 other")
        assignments.append(column + "=%s")
        params.append(value if value != "" else None)
    if not assignments:
        raise ValueError("没有可更新的字段")
    params.append(asset_id)
    row = session.db.fetch_one(
        "UPDATE assets SET " + ", ".join(assignments) + ", updated_at=now() WHERE id=%s RETURNING id",
        tuple(params),
    )
    if row is None:
        raise ValueError("资产不存在: #%d" % asset_id)
    payload = {
        "view": "assets",
        "action": "edit",
        "asset_id": asset_id,
        "fields": fields,
    }
    return "已更新资产 #%d  %s" % (asset_id, ", ".join(sorted(fields))), payload


def _count_text(counts: dict[str, int], scope: str) -> str:
    keys = sorted(counts)
    lines = ["%s: %d 类，共 %d" % (scope, len(keys), sum(counts.values()))]
    if not keys:
        lines.append("  -")
    else:
        for key in keys:
            lines.append("  %-14s %d" % (key, counts[key]))
    return "\n".join(lines)


def _count(session: Any, rest: list[str]) -> tuple[str, dict[str, Any]]:
    store = _store(session)
    if rest:
        tid, _task_obj = _task(session.db, rest[0])
        counts = dict(store.counts_by_type_for_task(tid) or {})
        scope = "task #%d" % tid
        payload = {
            "view": "assets-count",
            "task_id": tid,
            "counts": {str(k): int(v) for k, v in counts.items()},
            "total": sum(int(v) for v in counts.values()),
        }
    else:
        counts = dict(store.counts_by_type() or {})
        scope = "global"
        payload = {
            "view": "assets-count",
            "task_id": 0,
            "counts": {str(k): int(v) for k, v in counts.items()},
            "total": sum(int(v) for v in counts.values()),
        }
    return _count_text(counts, scope), payload


def _rm(session: Any, rest: list[str]) -> tuple[str, dict[str, Any]]:
    if not rest:
        raise ValueError("用法: assets rm <asset_id> | --host <host> | --task <task_id>")
    store = _store(session)
    head = rest[0].strip().lower()

    if head == "--host":
        if len(rest) < 2:
            raise ValueError("用法: assets rm --host <host>")
        host = rest[1].strip()
        if not host:
            raise ValueError("host 不能为空")
        if not _confirm(session, "确认删除 host %s 的全部资产？" % host, default=False):
            return "已取消，未删除", {"view": "assets", "action": "rm", "deleted": 0, "cancelled": True}
        counts = dict(store.delete_by_host(host) or {})
        total = sum(int(v) for v in counts.values())
        payload = {"view": "assets", "action": "rm-host", "host": host, "deleted": counts, "total": total}
        return ("已删除 host %s 的 %d 条资产" % (host, total)) if total else ("没有找到 host %s 的资产" % host), payload

    if head == "--task":
        if len(rest) < 2:
            raise ValueError("用法: assets rm --task <task_id>")
        tid, _task_obj = _task(session.db, rest[0 + 1])
        if not _confirm(session, "确认删除任务 #%d 的全部资产？" % tid, default=False):
            return "已取消，未删除", {"view": "assets", "action": "rm-task", "task_id": tid, "deleted": 0, "cancelled": True}
        typed = _ask_text(session, "危险操作：请输入任务 id #%d 确认删除：" % tid)
        if typed.strip().lstrip("#") != str(tid):
            return "已取消：输入的任务 id 不匹配", {
                "view": "assets", "action": "rm-task", "task_id": tid, "deleted": 0, "cancelled": True,
            }
        deleted = int(store.delete_by_task_id(tid) or 0)
        payload = {"view": "assets", "action": "rm-task", "task_id": tid, "deleted": deleted}
        return "已删除任务 #%d 的 %d 条资产" % (tid, deleted), payload

    asset_id = _positive_int(head, "asset_id")
    if not store.get_by_ids([asset_id]):
        raise ValueError("资产不存在: #%d" % asset_id)
    if not _confirm(session, "确认删除资产 #%d？" % asset_id, default=False):
        return "已取消，未删除", {"view": "assets", "action": "rm", "asset_id": asset_id, "deleted": 0, "cancelled": True}
    deleted = int(store.delete_by_ids([asset_id]) or 0)
    payload = {"view": "assets", "action": "rm", "asset_id": asset_id, "deleted": deleted}
    return (("已删除资产 #%d" % asset_id) if deleted else ("没有找到资产 #%d" % asset_id)), payload


def _rule_kind(pattern: str) -> str:
    text = pattern.strip()
    if not text:
        raise ValueError("pattern 不能为空")
    if any(ch.isspace() for ch in text):
        raise ValueError("pattern 不能包含空白；备注请放到最后")
    if "/" in text:
        try:
            ipaddress.ip_network(text, strict=False)
        except ValueError as exc:
            raise ValueError("无效 CIDR: " + text) from exc
        return "cidr"
    try:
        ipaddress.ip_address(text)
        return "exact_ip"
    except ValueError:
        pass
    if "*" in text:
        return "fuzzy_url" if text.startswith(("http://", "https://")) else "fuzzy_domain"
    if text.startswith(("http://", "https://")):
        return "exact_url"
    return "exact_domain"


def _rule_line(rule: Any) -> str:
    return "#%s  %-12s %-42s enabled=%s  note=%s" % (
        getattr(rule, "id", 0) or "-",
        str(getattr(rule, "kind", "") or "-"),
        str(getattr(rule, "pattern", "") or "-")[:42],
        "yes" if getattr(rule, "enabled", False) else "no",
        _one_line(getattr(rule, "note", "") or "-")[:80],
    )


def _intercept_payload(session: Any) -> dict[str, Any]:
    rules = list(session.db.list_asset_intercept_rules() or [])
    return {"view": "intercept-assets", "rules": [rule.to_dict() for rule in rules]}


def _intercept(session: Any, rest: list[str]) -> tuple[str, dict[str, Any]]:
    db = session.db
    if not rest:
        rules = list(db.list_asset_intercept_rules() or [])
        lines = ["全局资产拦截规则 %d 条" % len(rules)]
        lines.extend("  " + _rule_line(rule) for rule in rules) if rules else lines.append("  -")
        return "\n".join(lines), _intercept_payload(session)

    sub = rest[0].strip().lower()
    if sub == "add":
        if len(rest) < 3:
            raise ValueError("用法: intercept-assets add block <域名|IP|CIDR> [备注]")
        action = rest[1].strip().lower()
        if action == "allow":
            raise ValueError(
                "全局拦截规则不支持 allow（backend asset_intercept_rules 无 action 列）；"
                "白名单请用任务级：intercept-task add <task_id> allow 1.2.3.4"
            )
        if action != "block":
            raise ValueError("action 只能是 block")
        pattern = rest[2].strip()
        note = " ".join(rest[3:]).strip()
        kind = _rule_kind(pattern)
        # TODO: 若 asset_intercept_rules 增加 action 列，这里按 action=block/allow 写入，
        # 并在 _gate_decision 中把全局 allow 拆入 allow_rules（当前全局只支持 block）。
        rule = db.create_asset_intercept_rule(kind, pattern, note, True)
        return "已添加全局拦截规则: " + _rule_line(rule), _intercept_payload(session)

    if sub == "rm":
        if len(rest) < 2:
            raise ValueError("用法: intercept-assets rm <rule_id>")
        rule_id = _positive_int(rest[1], "rule_id")
        if not _confirm(session, "确认删除全局拦截规则 #%d？" % rule_id, default=False):
            return "已取消，未删除", {"view": "intercept-assets", "deleted": 0, "cancelled": True}
        db.delete_asset_intercept_rule(rule_id)
        return "已删除全局拦截规则 #%d" % rule_id, _intercept_payload(session)

    raise ValueError("未知子命令: " + sub)


def _run(session: Any, cmd: str, rest: list[str]) -> tuple[str, dict[str, Any]]:
    if cmd == "assets":
        if not rest:
            raise ValueError("用法: " + HELP["assets"])
        sub = rest[0].strip().lower()
        if sub == "add":
            return _add(session, rest[1:])
        if sub == "edit":
            return _edit(session, rest[1:])
        if sub == "rm":
            return _rm(session, rest[1:])
        if sub == "count":
            return _count(session, rest[1:])
        raise ValueError("未知子命令: " + sub)
    if cmd == "intercept-assets":
        return _intercept(session, rest)
    raise ValueError("未知命令: " + str(cmd))


def _cache_key(cmd: str, rest: list[str]) -> tuple[str, tuple[str, ...]]:
    return cmd, tuple(str(item) for item in rest)


def handle(session: Any, cmd: str, rest: list[str]) -> str | None:
    """执行命令；错误统一为一行 ``错误: ...``。"""
    try:
        text, payload = _run(session, cmd, list(rest))
    except Exception as exc:  # noqa: BLE001 - CLI 只显示一行，不打印栈
        return _error(exc)
    try:
        setattr(session, "_assets_cmd_cache", (_cache_key(cmd, rest), payload))
    except Exception:  # noqa: BLE001 - 测试替身可能禁止设属性
        pass
    return text


def json_payload(session: Any, cmd: str, rest: list[str]) -> dict[str, Any] | None:
    """``json on`` 下的结构化输出；写入命令优先复用 handle 的缓存，避免重复执行。"""
    if cmd not in HELP:
        return None
    key = _cache_key(cmd, rest)
    cache = getattr(session, "_assets_cmd_cache", None)
    if isinstance(cache, tuple) and len(cache) == 2 and cache[0] == key and isinstance(cache[1], dict):
        return cache[1]
    # 读命令（count / intercept 列表）可直接重算；写入命令若无缓存则执行一次。
    try:
        text, payload = _run(session, cmd, list(rest))
    except Exception as exc:  # noqa: BLE001
        return {"error": _one_line(exc)[:240] or "未知错误"}
    if str(text or "").startswith("错误:"):
        return {"error": str(text)[:240]}
    try:
        setattr(session, "_assets_cmd_cache", (key, payload))
    except Exception:  # noqa: BLE001
        pass
    return payload


__all__ = ["HELP", "SUBCOMMANDS", "VIEW_NAMES", "handle", "json_payload"]