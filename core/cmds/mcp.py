"""MCP 服务器 CRUD 命令（``core/cmds/mcp.py``）。

    mcp                                     列表
    mcp show <id>                           详情
    mcp add <名称> <stdio|sse|http> <目标> [env=k=v,k=v] [headers=k=v,k=v]
    mcp edit <id> <字段>=<值>                改 command/url/env/headers/enabled/name/transport
    mcp rm <id>                             二次确认后删除
    mcp enable|disable <id>                 启停

保存只走 ``db.save_mcp`` / ``db.delete_mcp`` / ``db.list_mcp``，不直接写 SQL。
HTTP/SSE 的自定义请求头在现有 schema 里由 ``env`` 承载（与 mcphttp 客户端一致），
因此 ``headers=`` 是 ``env=`` 的语义别名。
"""

from __future__ import annotations

import json
import shlex
from typing import Any

from rnet.db.config import MCPServer

HELP: dict[str, str] = {
    "mcp": (
        "MCP 服务器：list | show <id> | add <名称> <stdio|sse|http> <目标> "
        "[env=k=v,...] [headers=k=v,...] | edit <id> <字段>=<值> | "
        "enable|disable <id> | rm <id>"
    ),
}

VIEW_NAMES: tuple[str, ...] = ()
_TRANSPORTS = ("stdio", "http", "sse")


def _db(session: Any) -> Any:
    return session.db


def _servers(session: Any) -> list[Any]:
    try:
        return list(_db(session).list_mcp() or [])
    except Exception:  # noqa: BLE001
        return []


def _server_by_id(session: Any, server_id: int) -> Any:
    for server in _servers(session):
        if int(getattr(server, "id", 0) or 0) == server_id:
            return server
    return None


def _parse_map(raw: str) -> dict[str, str]:
    """解析 ``k=v,k=v`` 或 ``k=v;k=v``；空串表示清空。"""
    text = str(raw or "").strip()
    if not text:
        return {}
    out: dict[str, str] = {}
    for part in text.replace(";", ",").split(","):
        part = part.strip()
        if not part:
            continue
        if "=" not in part:
            raise ValueError("映射项需要 k=v: " + part)
        key, value = part.split("=", 1)
        key = key.strip()
        if not key:
            raise ValueError("映射 key 不能为空")
        out[key] = value.strip()
    return out


def _map_text(value: Any) -> str:
    if isinstance(value, str):
        try:
            value = json.loads(value)
        except ValueError:
            return value
    if isinstance(value, dict) and value:
        return ", ".join("%s=%s" % (k, v) for k, v in value.items())
    return "-"


def _args(value: Any) -> list[str]:
    if isinstance(value, str):
        try:
            value = json.loads(value)
        except ValueError:
            value = []
    if isinstance(value, (list, tuple)):
        return [str(x) for x in value if str(x)]
    return []


def _arg_text(value: Any) -> str:
    parts = _args(value)
    return " ".join(shlex.quote(x) for x in parts) if parts else "-"


def _enabled(raw: str) -> bool:
    text = str(raw or "").strip().lower()
    if text in ("1", "true", "yes", "y", "on", "是", "开"):
        return True
    if text in ("0", "false", "no", "n", "off", "否", "关"):
        return False
    raise ValueError("enabled 需要 true/false")


def _show_text(server: Any) -> str:
    transport = str(getattr(server, "transport", "") or "")
    env = getattr(server, "env", None) or {}
    headers = env if transport in ("http", "sse") else {}
    lines = [
        "MCP #%d  %s" % (int(server.id), server.name),
        "transport  %s" % transport,
        "enabled    %s" % ("true" if server.enabled else "false"),
        "command    %s" % (getattr(server, "command", "") or "-"),
        "args       %s" % _arg_text(getattr(server, "args", None)),
        "url        %s" % (getattr(server, "url", "") or "-"),
        "env        %s" % _map_text(env),
        "headers    %s" % _map_text(headers),
        "insecure   %s" % ("true" if getattr(server, "insecure", False) else "false"),
        "tools      %d" % len(getattr(server, "tools", None) or []),
    ]
    return "\n".join(lines)


def _list_text(session: Any) -> str:
    servers = _servers(session)
    if not servers:
        return "没有 MCP 服务器。用 mcp add <名称> <stdio|sse|http> <目标> 新建"
    lines = ["%d MCP servers" % len(servers), ""]
    lines.append("%-5s %-24s %-8s %-8s %s" % ("id", "name", "transport", "enabled", "tools"))
    for server in servers:
        lines.append(
            "%-5d %-24s %-8s %-8s %d"
            % (
                int(getattr(server, "id", 0) or 0),
                str(getattr(server, "name", "") or "")[:24],
                str(getattr(server, "transport", "") or "")[:8],
                "true" if getattr(server, "enabled", False) else "false",
                len(getattr(server, "tools", None) or []),
            )
        )
    return "\n".join(lines)


def _save(server: Any, db: Any) -> int:
    """统一把内存对象转成 save_mcp 接受的 JSON 字符串字段。"""
    server.args = json.dumps(_args(getattr(server, "args", None)), ensure_ascii=False)
    env = getattr(server, "env", None) or {}
    if not isinstance(env, str):
        env = json.dumps(env, ensure_ascii=False, sort_keys=True)
    server.env = env
    return int(db.save_mcp(server))


def _add(session: Any, rest: list[str]) -> str:
    if len(rest) < 3:
        return "用法: mcp add <名称> <stdio|sse|http> <目标> [env=k=v,...] [headers=k=v,...]"
    name = rest[0].strip()
    transport = rest[1].strip().lower()
    if not name:
        return "名称不能为空"
    if transport not in _TRANSPORTS:
        return "transport 必须是 stdio / sse / http"
    # console 的 shlex 会把带引号的 stdio 命令拆成多个 token（如 npx -y server），
    # 因此把遇到 env=/headers= 之前的所有 token 拼成目标。
    target_parts: list[str] = []
    extras: list[str] = []
    for token in rest[2:]:
        low = token.lower()
        if low.startswith("env=") or low.startswith("headers="):
            extras.append(token)
        elif extras:
            return "未知参数: %s（只支持 env=... / headers=...）" % token
        else:
            target_parts.append(token)
    target = " ".join(target_parts).strip()
    # console 的简单分词会保留引号；去掉成对引号后再交给 shlex 拆分命令。
    if len(target) >= 2 and target[0] == target[-1] and target[0] in ("'", '"'):
        target = target[1:-1].strip()
    if not target:
        return "目标不能为空"
    env: dict[str, str] = {}
    for token in extras:
        if token.lower().startswith("env="):
            env.update(_parse_map(token.split("=", 1)[1]))
        elif token.lower().startswith("headers="):
            env.update(_parse_map(token.split("=", 1)[1]))
    command = ""
    args: list[str] = []
    url = ""
    if transport == "stdio":
        parts = shlex.split(target)
        if not parts:
            return "stdio 目标不能为空"
        command, args = parts[0], parts[1:]
    else:
        url = target
    server = MCPServer(
        id=0,
        name=name,
        transport=transport,
        command=command,
        args=json.dumps(args, ensure_ascii=False),
        env=json.dumps(env, ensure_ascii=False, sort_keys=True),
        url=url,
        enabled=True,
        insecure=False,
    )
    try:
        server_id = _save(server, _db(session))
    except Exception as exc:  # noqa: BLE001
        return "新建 MCP 失败: %s: %s" % (type(exc).__name__, str(exc)[:180])
    return "已新建 MCP #%d  %s (%s)" % (server_id, name, transport)


def _edit(session: Any, rest: list[str]) -> str:
    if len(rest) < 2:
        return "用法: mcp edit <id> <字段>=<值>"
    try:
        server_id = int(str(rest[0]).lstrip("#"))
    except ValueError:
        return "id 必须是数字"
    server = _server_by_id(session, server_id)
    if server is None:
        return "没有 MCP #%d" % server_id
    changed: list[str] = []
    for token in rest[1:]:
        if "=" not in token:
            return "字段格式应为 字段=值: %s" % token
        key, value = token.split("=", 1)
        key = key.strip().lower()
        value = value.strip()
        if key == "name":
            if not value:
                return "name 不能为空"
            server.name = value
        elif key == "transport":
            value = value.lower()
            if value not in _TRANSPORTS:
                return "transport 必须是 stdio / sse / http"
            server.transport = value
        elif key == "command":
            if len(value) >= 2 and value[0] == value[-1] and value[0] in ("'", '"'):
                value = value[1:-1].strip()
            parts = shlex.split(value)
            if not parts:
                return "command 不能为空"
            server.command = parts[0]
            server.args = json.dumps(parts[1:], ensure_ascii=False)
        elif key == "args":
            server.args = json.dumps(shlex.split(value), ensure_ascii=False)
        elif key == "url":
            server.url = value
        elif key in ("env", "headers"):
            server.env = json.dumps(_parse_map(value), ensure_ascii=False, sort_keys=True)
        elif key == "enabled":
            server.enabled = _enabled(value)
        elif key == "insecure":
            server.insecure = _enabled(value)
        else:
            return "不支持的字段: %s（支持 name/transport/command/args/url/env/headers/enabled/insecure）" % key
        changed.append(key)
    if not changed:
        return "没有要修改的字段"
    try:
        _save(server, _db(session))
    except Exception as exc:  # noqa: BLE001
        return "更新 MCP 失败: %s: %s" % (type(exc).__name__, str(exc)[:180])
    return "已更新 MCP #%d: %s" % (server_id, ", ".join(changed))


def _confirm(session: Any, question: str) -> bool:
    fn = getattr(session, "confirm_fn", None)
    if callable(fn):
        try:
            return bool(fn(question, default=False))
        except Exception:  # noqa: BLE001
            return False
    try:
        answer = input(question + " [y/N] ").strip().lower()
    except (EOFError, KeyboardInterrupt):
        return False
    return answer in ("y", "yes", "是", "1")


def _rm(session: Any, rest: list[str]) -> str:
    if not rest:
        return "用法: mcp rm <id>"
    try:
        server_id = int(str(rest[0]).lstrip("#"))
    except ValueError:
        return "id 必须是数字"
    server = _server_by_id(session, server_id)
    if server is None:
        return "没有 MCP #%d" % server_id
    if not _confirm(session, "删除 MCP #%d %s？" % (server_id, server.name)):
        return "已取消删除 MCP #%d" % server_id
    try:
        _db(session).delete_mcp(server_id)
    except Exception as exc:  # noqa: BLE001
        return "删除 MCP 失败: %s: %s" % (type(exc).__name__, str(exc)[:180])
    return "已删除 MCP #%d %s" % (server_id, server.name)


def _set_enabled(session: Any, rest: list[str], enabled: bool) -> str:
    if not rest:
        return "用法: mcp %s <id>" % ("enable" if enabled else "disable")
    try:
        server_id = int(str(rest[0]).lstrip("#"))
    except ValueError:
        return "id 必须是数字"
    server = _server_by_id(session, server_id)
    if server is None:
        return "没有 MCP #%d" % server_id
    server.enabled = enabled
    try:
        _save(server, _db(session))
    except Exception as exc:  # noqa: BLE001
        return "%s MCP 失败: %s: %s" % ("启用" if enabled else "停用", type(exc).__name__, str(exc)[:180])
    return "已%s MCP #%d %s" % ("启用" if enabled else "停用", server_id, server.name)


def handle(session: Any, cmd: str, rest: list[str]) -> str | None:
    if cmd != "mcp":
        return None
    sub = rest[0].lower() if rest else ""
    try:
        if sub in ("", "list"):
            return _list_text(session)
        if sub == "show":
            if len(rest) < 2:
                return "用法: mcp show <id>"
            try:
                server_id = int(str(rest[1]).lstrip("#"))
            except ValueError:
                return "id 必须是数字"
            server = _server_by_id(session, server_id)
            if server is None:
                return "没有 MCP #%d" % server_id
            return _show_text(server)
        if sub == "add":
            return _add(session, rest[1:])
        if sub == "edit":
            return _edit(session, rest[1:])
        if sub == "rm":
            return _rm(session, rest[1:])
        if sub == "enable":
            return _set_enabled(session, rest[1:], True)
        if sub == "disable":
            return _set_enabled(session, rest[1:], False)
        return "用法: " + HELP["mcp"]
    except ValueError as exc:
        return "参数错误: " + str(exc)
    except Exception as exc:  # noqa: BLE001
        return "MCP 操作失败: %s: %s" % (type(exc).__name__, str(exc)[:180])


def _server_dict(server: Any) -> dict[str, Any]:
    transport = str(getattr(server, "transport", "") or "")
    env = getattr(server, "env", None) or {}
    if isinstance(env, str):
        try:
            env = json.loads(env)
        except ValueError:
            env = {}
    if not isinstance(env, dict):
        env = {}
    return {
        "id": int(getattr(server, "id", 0) or 0),
        "name": str(getattr(server, "name", "") or ""),
        "transport": transport,
        "command": str(getattr(server, "command", "") or ""),
        "args": _args(getattr(server, "args", None)),
        "url": str(getattr(server, "url", "") or ""),
        "env": env,
        "headers": dict(env) if transport in ("http", "sse") else {},
        "enabled": bool(getattr(server, "enabled", False)),
        "insecure": bool(getattr(server, "insecure", False)),
        "tools": list(getattr(server, "tools", None) or []),
    }


def json_payload(session: Any, cmd: str, rest: list[str]) -> dict | None:
    if cmd != "mcp":
        return None
    sub = rest[0].lower() if rest else ""
    if sub in ("", "list"):
        return {"view": "mcp", "servers": [_server_dict(s) for s in _servers(session)]}
    if sub == "show" and len(rest) >= 2:
        try:
            server_id = int(str(rest[1]).lstrip("#"))
        except ValueError:
            return {"error": "id 必须是数字"}
        server = _server_by_id(session, server_id)
        if server is None:
            return {"error": "没有 MCP #%d" % server_id}
        return {"view": "mcp", "server": _server_dict(server)}
    return None


__all__ = ["HELP", "VIEW_NAMES", "handle", "json_payload"]
