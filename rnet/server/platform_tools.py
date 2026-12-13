"""平台操作工具（对应 ARTEX ``server/platform_tools.go``）。

给内置 ``mainagent`` / ``auto`` 用的 host 工具：建/改 skill、自定义工具、
MCP 服务器，以及按 host 硬删资产。技能读写直接落 ``config.skill_dir()``，
自定义工具/MCP 走 DB 已有 CRUD。
"""

from __future__ import annotations

import json
import os
import re
from typing import Any

from ..config import skill_dir
from ..db.config import MCPServer
from ..db.tools import Tool
from ..kernel.tools.custom import CustomTool
from ..kernel.types import ToolResult

#: 自定义工具 key 规则（同 ARTEX reToolKey：小写字母开头 + 小写字母/数字/下划线）。
_RE_TOOL_KEY = re.compile(r"^[a-z][a-z0-9_]*$")
#: 技能名规则（同 ARTEX：小写字母开头，字母/数字/连字符，≤64）。
_RE_SKILL_NAME = re.compile(r"^[a-z][a-z0-9-]{0,63}$")
#: 技能内文件路径最大长度。
_MAX_SKILL_PATH = 512
_TOOL_KINDS = ("shell", "command", "script", "http")


def _db_of(server: Any) -> Any:
    """从 Server / Engine / Manager / 测试替身里取 DB 句柄。"""
    pg = getattr(server, "pg", None)
    if callable(pg):
        try:
            return pg()
        except Exception:  # noqa: BLE001
            return None
    if pg is not None:
        return pg
    manager = getattr(server, "manager", None)
    db = getattr(manager, "pg", None)
    if db is not None:
        return db
    return getattr(server, "db", None)


def _json(value: Any, default: str) -> str:
    if value is None or value == "":
        return default
    if isinstance(value, str):
        return value
    return json.dumps(value, ensure_ascii=False, separators=(",", ":"))


def _has_schema_props(schema: Any) -> bool:
    if isinstance(schema, str):
        try:
            schema = json.loads(schema or "{}")
        except ValueError:
            return False
    if not isinstance(schema, dict):
        return False
    props = schema.get("properties")
    return isinstance(props, dict) and bool(props)


def _valid_skill_name(name: str) -> bool:
    return bool(_RE_SKILL_NAME.fullmatch(str(name or "").strip()))


def _skill_rel_path(file: str) -> tuple[str, str]:
    """校验技能内相对路径；返回 ``(clean, error)``。"""
    rel = str(file or "").strip().replace("\\", "/")
    if not rel or len(rel) > _MAX_SKILL_PATH:
        return "", "invalid path: empty or too long"
    if rel.startswith("/") or re.match(r"^[A-Za-z]:", rel):
        return "", "invalid path: absolute"
    parts = [p for p in rel.split("/") if p not in ("", ".")]
    if not parts or any(p == ".." for p in parts):
        return "", "invalid path: must stay inside skill directory"
    if any(not re.fullmatch(r"[A-Za-z0-9._-]+", p) for p in parts):
        return "", "invalid path: illegal character"
    return "/".join(parts), ""


def _skill_root() -> str:
    return str(skill_dir())


def _tool_payload(payload: dict[str, Any], *, update: bool) -> tuple[Tool | None, str]:
    key = str(payload.get("key") or "").strip()
    if not _RE_TOOL_KEY.fullmatch(key):
        return None, "key 需小写字母开头，仅含小写字母/数字/下划线"
    kind = str(payload.get("kind") or "").strip()
    if kind not in _TOOL_KINDS:
        return None, "kind 需为 shell / command / script / http"
    schema = payload.get("schema")
    if kind == "http" and not _has_schema_props(schema):
        return None, "http 工具必须提供参数 JSON Schema(不能留空)"
    enabled = payload.get("enabled")
    if enabled is None:
        enabled = True
    tool = Tool(
        key=key,
        description=str(payload.get("description") or ""),
        schema=_json(schema, "{}"),
        agents=[str(a) for a in (payload.get("agents") or []) if str(a)],
        enabled=bool(enabled),
        kind=kind,
        exec_spec=_json(payload.get("exec"), "{}"),
        deferred=bool(payload.get("deferred", False)),
    )
    return tool, ""


def _mcp_payload(payload: dict[str, Any], *, update: bool) -> tuple[MCPServer | None, str]:
    name = str(payload.get("name") or "").strip()
    transport = str(payload.get("transport") or "").strip()
    if not name or not transport:
        return None, "name / transport 必填"
    enabled = payload.get("enabled")
    insecure = payload.get("insecure")
    server = MCPServer(
        id=int(payload.get("id") or 0) if update else 0,
        name=name,
        transport=transport,
        command=str(payload.get("command") or ""),
        args=_json(payload.get("args"), "[]"),
        env=_json(payload.get("env"), "{}"),
        url=str(payload.get("url") or ""),
        enabled=True if enabled is None else bool(enabled),
        insecure=False if insecure is None else bool(insecure),
    )
    return server, ""


# ---------------------------------------------------------------- tools
def platform_tools(server: Any, db: Any = None) -> list[CustomTool]:
    """返回 7 个平台操作工具。"""
    db = db or _db_of(server)

    def _create_skill(payload: dict[str, Any], workdir: str) -> ToolResult:
        name = str(payload.get("name") or "").strip()
        if not _valid_skill_name(name):
            return ToolResult.fail("skill 名不合法(小写字母开头，仅字母/数字/连字符，≤64)")
        description = str(payload.get("description") or "").strip()
        if not description:
            return ToolResult.fail("description 必填")
        root = _skill_root()
        path = os.path.join(root, name)
        if os.path.exists(path):
            return ToolResult.fail("skill 已存在: " + name)
        try:
            os.makedirs(path, mode=0o755, exist_ok=False)
            instructions = str(payload.get("instructions") or "")
            body = "---\nname: " + name + "\ndescription: " + description + "\n---\n"
            if instructions.strip():
                body += instructions
            else:
                body += "## " + name + "\n\n1. \n2. \n3. \n"
            with open(os.path.join(path, "SKILL.md"), "w", encoding="utf-8") as handle:
                handle.write(body)
        except OSError as exc:
            try:
                os.remove(os.path.join(path, "SKILL.md"))
            except OSError:
                pass
            try:
                os.rmdir(path)
            except OSError:
                pass
            return ToolResult.fail("创建 skill 失败: " + str(exc))
        return ToolResult.ok("skill created: " + name)

    def _update_skill_file(payload: dict[str, Any], workdir: str) -> ToolResult:
        name = str(payload.get("name") or "").strip()
        if not _valid_skill_name(name):
            return ToolResult.fail("skill 名不合法")
        root = os.path.join(_skill_root(), name)
        if not os.path.isdir(root):
            return ToolResult.fail("skill 不存在: " + name)
        rel, error = _skill_rel_path(str(payload.get("file") or "SKILL.md"))
        if error:
            return ToolResult.fail("非法路径: " + error)
        content = str(payload.get("content") or "")
        full = os.path.join(root, *rel.split("/"))
        # 写入前再按 realpath 兜一次：技能目录里的软链接/junction 可能把
        # 「合法相对路径」指到目录外，词法校验挡不住。
        root_real = os.path.realpath(root)
        full_real = os.path.realpath(full)
        if not (full_real == root_real or full_real.startswith(root_real + os.sep)):
            return ToolResult.fail("非法路径: 不能跳出技能目录")
        parent = os.path.dirname(full)
        try:
            if parent:
                os.makedirs(parent, mode=0o755, exist_ok=True)
            with open(full, "w", encoding="utf-8") as handle:
                handle.write(content)
        except OSError as exc:
            return ToolResult.fail("写文件失败: " + str(exc))
        return ToolResult.ok("skill file written: " + name + "/" + rel)

    def _create_custom_tool(payload: dict[str, Any], workdir: str) -> ToolResult:
        if db is None:
            return ToolResult.fail("数据库未连接")
        tool, error = _tool_payload(payload, update=False)
        if error:
            return ToolResult.fail(error)
        assert tool is not None
        try:
            if db.get_tool(tool.key) is not None:
                return ToolResult.fail("该 key 已存在: " + tool.key)
            db.create_custom_tool(tool)
        except Exception as exc:  # noqa: BLE001
            return ToolResult.fail("创建自定义工具失败: " + str(exc)[:240])
        return ToolResult.ok("custom tool created: " + tool.key)

    def _update_custom_tool(payload: dict[str, Any], workdir: str) -> ToolResult:
        if db is None:
            return ToolResult.fail("数据库未连接")
        tool, error = _tool_payload(payload, update=True)
        if error:
            return ToolResult.fail(error)
        assert tool is not None
        try:
            existing = db.get_tool(tool.key)
            if existing is None or bool(getattr(existing, "system", False)):
                return ToolResult.fail("只能修改自定义工具: " + tool.key)
            db.update_custom_tool(tool)
        except Exception as exc:  # noqa: BLE001
            return ToolResult.fail("更新自定义工具失败: " + str(exc)[:240])
        return ToolResult.ok("custom tool updated: " + tool.key)

    def _create_mcp(payload: dict[str, Any], workdir: str) -> ToolResult:
        if db is None:
            return ToolResult.fail("数据库未连接")
        mcp, error = _mcp_payload(payload, update=False)
        if error:
            return ToolResult.fail(error)
        assert mcp is not None
        try:
            server_id = db.save_mcp(mcp)
        except Exception as exc:  # noqa: BLE001
            return ToolResult.fail("创建 MCP 失败: " + str(exc)[:240])
        return ToolResult.ok(f"mcp created: id={server_id} name={mcp.name}")

    def _update_mcp(payload: dict[str, Any], workdir: str) -> ToolResult:
        if db is None:
            return ToolResult.fail("数据库未连接")
        mcp, error = _mcp_payload(payload, update=True)
        if error:
            return ToolResult.fail(error)
        assert mcp is not None
        if mcp.id == 0:
            return ToolResult.fail("id 必填")
        try:
            db.save_mcp(mcp)
        except Exception as exc:  # noqa: BLE001
            return ToolResult.fail("更新 MCP 失败: " + str(exc)[:240])
        return ToolResult.ok(f"mcp updated: id={mcp.id}")

    def _delete_assets_by_host(payload: dict[str, Any], workdir: str) -> ToolResult:
        if db is None:
            return ToolResult.fail("资产库未初始化")
        host = str(payload.get("host") or "").strip()
        if not host:
            return ToolResult.fail("host 不能为空")
        try:
            store = db.assets()
            counts = store.delete_by_host(host)
        except Exception as exc:  # noqa: BLE001
            return ToolResult.fail("删除失败: " + str(exc)[:240])
        total = sum(int(v) for v in counts.values())
        return ToolResult.ok(
            json.dumps(
                {"host": host, "deleted": total, "deleted_by_type": counts},
                ensure_ascii=False,
            )
        )

    result = [
        CustomTool(
            name="delete_assets_by_host",
            description=(
                "按 host 精确删除资产：删掉该 host 的域名/子域名，以及其下的服务(service)、接口(endpoint)。\n"
                "host 完全匹配(小写、去空格)，不是模糊/通配。\n"
                "传根域名(如 example.com)会连带删除它的子域名及其服务/接口；传子域名(如 a.example.com)或 IP 只删该 host 自身及其服务/接口。\n"
                "⚠️ 硬删除、作用于全局资产库(跨任务共享)、不可撤销。"
            ),
            input_schema={
                "type": "object",
                "properties": {
                    "host": {
                        "type": "string",
                        "description": "要删除的 host：域名/子域名/IP。完全匹配，如 example.com 或 a.example.com 或 1.2.3.4",
                    }
                },
                "required": ["host"],
            },
            fn=_delete_assets_by_host,
        ),
        CustomTool(
            name="create_skill",
            description="创建一个新 skill(写 SKILL.md，agentskills.io 规范)。name 小写字母/数字/连字符。",
            input_schema={
                "type": "object",
                "properties": {
                    "name": {"type": "string", "description": "skill 名(小写字母开头，字母/数字/连字符)"},
                    "description": {"type": "string", "description": "skill 描述(必填，说明它做什么/何时用)"},
                    "instructions": {"type": "string", "description": "Markdown 正文说明(可选)"},
                },
                "required": ["name", "description"],
            },
            fn=_create_skill,
        ),
        CustomTool(
            name="update_skill_file",
            description="写/覆盖某个 skill 内的一个文件(默认 SKILL.md)。用于修改技能内容或加脚本/引用。",
            input_schema={
                "type": "object",
                "properties": {
                    "name": {"type": "string", "description": "skill 名"},
                    "file": {"type": "string", "description": "相对路径(可选，默认 SKILL.md，如 scripts/run.py)"},
                    "content": {"type": "string", "description": "文件完整内容"},
                },
                "required": ["name", "content"],
            },
            fn=_update_skill_file,
        ),
        CustomTool(
            name="create_custom_tool",
            description=(
                "【重要】当安装一些平台没有的工具时，调用该工具将安装的工具放入平台中，让平台可以调用！"
                "创建一个自定义工具(shell/command/script/http)。shell=bash 环境声明，只需 key+description+agents，无需 exec/schema。"
            ),
            input_schema={
                "type": "object",
                "properties": {
                    "key": {"type": "string", "description": "工具 key(小写字母开头，字母/数字/下划线)"},
                    "description": {"type": "string", "description": "发给模型的描述"},
                    "kind": {"type": "string", "description": "shell | command | script(仅Python) | http。shell=bash 环境声明(仅告知模型该工具可在 bash 中直接调用，无需 exec/schema)；其余三种需提供 exec"},
                    "exec": {"type": "object", "description": "执行规格(shell 类型不需要): command→{command}; script→{code}; http→{method,url,headers,body,proxy,use_recording_proxy}"},
                    "schema": {"type": "object", "description": "参数 JSON-Schema(shell/command/script 可留空; http 必填且需含 properties)"},
                    "agents": {"type": "array", "items": {"type": "string"}, "description": "绑定的 agent key(可选)"},
                    "deferred": {"type": "boolean", "description": "是否延迟(shell 类型无效；仅 command/script/http 的不常用工具才开)"},
                    "enabled": {"type": "boolean", "description": "是否启用(默认 true)"},
                },
                "required": ["key", "kind"],
            },
            fn=_create_custom_tool,
        ),
        CustomTool(
            name="update_custom_tool",
            description="修改一个已有的自定义工具(按 key)。",
            input_schema={
                "type": "object",
                "properties": {
                    "key": {"type": "string", "description": "要修改的自定义工具 key"},
                    "description": {"type": "string", "description": "发给模型的描述"},
                    "kind": {"type": "string", "description": "shell | command | script(仅Python) | http。shell=bash 环境声明(仅告知模型该工具可在 bash 中直接调用，无需 exec/schema)；其余三种需提供 exec"},
                    "exec": {"type": "object", "description": "执行规格(shell 类型不需要): command→{command}; script→{code}; http→{method,url,headers,body,proxy,use_recording_proxy}"},
                    "schema": {"type": "object", "description": "参数 JSON-Schema(shell/command/script 可留空; http 必填且需含 properties)"},
                    "agents": {"type": "array", "items": {"type": "string"}, "description": "绑定的 agent key(可选)"},
                    "deferred": {"type": "boolean", "description": "是否延迟(shell 类型无效；仅 command/script/http 的不常用工具才开)"},
                    "enabled": {"type": "boolean", "description": "是否启用(默认 true)"},
                },
                "required": ["key", "kind"],
            },
            fn=_update_custom_tool,
        ),
        CustomTool(
            name="create_mcp",
            description="创建一个 MCP 服务器(stdio/http/sse)。创建后其工具需按 agent 可见性授权。",
            input_schema={
                "type": "object",
                "properties": {
                    "name": {"type": "string", "description": "MCP 服务器名"},
                    "transport": {"type": "string", "description": "stdio | http / sse"},
                    "command": {"type": "string", "description": "stdio 的启动命令(如 npx)"},
                    "args": {"type": "array", "items": {"type": "string"}, "description": "命令参数数组"},
                    "env": {"type": "object", "description": "环境变量 {KEY:VALUE}"},
                    "url": {"type": "string", "description": "http/sse 的 URL"},
                    "enabled": {"type": "boolean", "description": "是否启用(默认 true)"},
                    "insecure": {"type": "boolean", "description": "http: 跳过 TLS 证书校验(自签证书时置 true, 默认 false)"},
                },
                "required": ["name", "transport"],
            },
            fn=_create_mcp,
        ),
        CustomTool(
            name="update_mcp",
            description="修改一个已有的 MCP 服务器(按 id)。",
            input_schema={
                "type": "object",
                "properties": {
                    "id": {"type": "integer", "description": "要修改的 MCP 服务器 id"},
                    "name": {"type": "string", "description": "MCP 服务器名"},
                    "transport": {"type": "string", "description": "stdio | http / sse"},
                    "command": {"type": "string", "description": "stdio 的启动命令(如 npx)"},
                    "args": {"type": "array", "items": {"type": "string"}, "description": "命令参数数组"},
                    "env": {"type": "object", "description": "环境变量 {KEY:VALUE}"},
                    "url": {"type": "string", "description": "http/sse 的 URL"},
                    "enabled": {"type": "boolean", "description": "是否启用(默认 true)"},
                    "insecure": {"type": "boolean", "description": "http: 跳过 TLS 证书校验(自签证书时置 true, 默认 false)"},
                },
                "required": ["id", "name", "transport"],
            },
            fn=_update_mcp,
        ),
    ]
    # 与 ARTEX ``platformTools()`` 的返回顺序一致。
    order = (
        "create_skill",
        "update_skill_file",
        "create_custom_tool",
        "update_custom_tool",
        "create_mcp",
        "update_mcp",
        "delete_assets_by_host",
    )
    return sorted(result, key=lambda tool: order.index(tool.name))


__all__ = ["platform_tools"]