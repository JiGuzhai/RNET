"""内置工具目录与自定义工具。

``key`` + handler 在代码里,这张表只存**页面可编辑**的部分:描述、参数 schema
(结构只读,每个参数的描述/默认值可改)、agent 绑定、开关。
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from typing import Any

from .db import DB


@dataclass(slots=True)
class Tool:
    """内置工具目录的一行。"""

    key: str = ""
    system: bool = False
    description: str = ""
    schema: str = "{}"        # JSON 文本
    agents: list[str] = field(default_factory=list)
    enabled: bool = False
    kind: str = ""            # builtin | command | script | http
    exec_spec: str = "{}"     # 自定义工具执行规格(kind != builtin);JSON 文本
    deferred: bool = False    # schema 延迟(走 SearchExtraTools/ExecuteExtraTool)
    calls: int = 0            # 运行时台账聚合,不存在 tools 表里


#: 工具列(9 列)。
TOOL_COLS = "key, system, description, schema, agents, enabled, kind, exec, deferred"


def _json_or_default(raw: Any, default: str) -> str:
    if raw is None or raw == "" or raw == []:
        return default
    if isinstance(raw, str):
        return raw
    return json.dumps(raw, ensure_ascii=False, separators=(",", ":"))


def _seed_tool(
    self: DB, key: str, desc: str, schema: Any = None, agents: Any = None
) -> None:
    """只插入一次内置工具的代码默认值。

    ``ON CONFLICT DO NOTHING``:已存在的行(可能被 UI 改过)启动时**绝不覆盖** ——
    这正是页面编辑不会被每次重启擦掉的原因。要显式"重置为代码默认"用
    ``upsert_tool_force``。
    """
    self.exec(
        """
INSERT INTO tools(key, system, description, schema, agents, enabled)
VALUES (%s, true, %s, %s, %s, true)
ON CONFLICT (key) DO NOTHING""",
        (key, desc, _json_or_default(schema, "{}"), _json_or_default(agents, "[]")),
    )


def _add_agent_to_tool_binding(self: DB, agent_key: str, keys: list[str]) -> None:
    """把 agent key 加进这些工具的 agents 数组(幂等)。"""
    for key in keys:
        self.exec(
            "UPDATE tools SET agents = agents || to_jsonb(%s::text) "
            "WHERE key=%s AND NOT (agents ? %s)",
            (agent_key, key, agent_key),
        )


def _remove_agent_from_tool_bindings(self: DB, agent_key: str) -> None:
    """从所有工具里摘掉某个 agent key(删自定义 agent 时用)。"""
    self.exec("UPDATE tools SET agents = agents - %s WHERE agents ? %s", (agent_key, agent_key))


def _remove_agent_from_tool(self: DB, agent_key: str, tool_key: str) -> None:
    """从**单个**工具里摘掉 agent key(一次性迁移用)。"""
    self.exec(
        "UPDATE tools SET agents = agents - %s WHERE key=%s AND agents ? %s",
        (agent_key, tool_key, agent_key),
    )


def _upsert_tool_force(
    self: DB, key: str, desc: str, schema: Any = None, agents: Any = None
) -> None:
    """用代码默认值覆盖一行(页面上的"重置"动作)。

    重置描述/schema/agents 并重新启用,但保持 ``system=true``。
    """
    self.exec(
        """
INSERT INTO tools(key, system, description, schema, agents, enabled)
VALUES (%s, true, %s, %s, %s, true)
ON CONFLICT (key) DO UPDATE
  SET description = EXCLUDED.description,
      schema      = EXCLUDED.schema,
      agents      = EXCLUDED.agents,
      enabled     = true""",
        (key, desc, _json_or_default(schema, "{}"), _json_or_default(agents, "[]")),
    )


def _refresh_tool_defaults(self: DB, key: str, desc: str, schema: Any = None) -> None:
    """刷新系统工具的描述+schema,**保留**用户的 agent 绑定与开关。

    一次性迁移用它传播代码里的 schema 变化(``seed_tool`` 只插不改,新增参数
    否则永远到不了已存在的行)。自定义工具/未知 key 是 no-op。
    """
    self.exec(
        "UPDATE tools SET description=%s, schema=%s, updated_at=now() WHERE key=%s AND system",
        (desc, _json_or_default(schema, "{}"), key),
    )


def scan_tool(row: tuple[Any, ...] | None) -> tuple[Tool, bool]:
    """扫描一行工具。返回 (对象, 是否存在)。"""
    if row is None:
        return Tool(), False
    agents_raw = row[4]
    if isinstance(agents_raw, (bytes, bytearray)):
        agents_raw = agents_raw.decode("utf-8", "replace")
    agents: list[str] = []
    if agents_raw:
        try:
            parsed = json.loads(agents_raw) if isinstance(agents_raw, str) else agents_raw
            if isinstance(parsed, list):
                agents = [str(a) for a in parsed]
        except (ValueError, TypeError):
            agents = []
    schema_raw = row[3]
    exec_raw = row[7]
    if isinstance(schema_raw, (bytes, bytearray)):
        schema_raw = schema_raw.decode("utf-8", "replace")
    if isinstance(exec_raw, (bytes, bytearray)):
        exec_raw = exec_raw.decode("utf-8", "replace")
    return (
        Tool(
            key=str(row[0] or ""),
            system=bool(row[1]),
            description=str(row[2] or ""),
            schema=schema_raw if isinstance(schema_raw, str) else _json_or_default(schema_raw, "{}"),
            agents=agents,
            enabled=bool(row[5]),
            kind=str(row[6] or ""),
            exec_spec=exec_raw if isinstance(exec_raw, str) else _json_or_default(exec_raw, "{}"),
            deferred=bool(row[8]),
        ),
        True,
    )


def _list_tools(self: DB) -> list[Tool]:
    """整个工具目录,按 key 排序。"""
    rows = self.fetch_all("SELECT " + TOOL_COLS + " FROM tools ORDER BY key")
    return [scan_tool(row)[0] for row in rows]


def _get_tool(self: DB, key: str) -> Tool | None:
    """取一行工具;不存在返回 None。"""
    row = self.fetch_one("SELECT " + TOOL_COLS + " FROM tools WHERE key=%s", (key,))
    tool, ok = scan_tool(row)
    return tool if ok else None


def _create_custom_tool(self: DB, tool: Tool) -> None:
    """插入用户自定义工具(system=false)。key 已存在则会违反唯一约束。"""
    agents = json.dumps(tool.agents or [], ensure_ascii=False, separators=(",", ":"))
    self.exec(
        """
INSERT INTO tools(key, system, description, schema, agents, enabled, kind, exec, deferred)
VALUES (%s, false, %s, %s, %s, %s, %s, %s, %s)""",
        (
            tool.key,
            tool.description,
            _json_or_default(tool.schema, "{}"),
            agents,
            tool.enabled,
            tool.kind,
            _json_or_default(tool.exec_spec, "{}"),
            tool.deferred,
        ),
    )


def _update_custom_tool(self: DB, tool: Tool) -> None:
    """更新自定义工具的可编辑字段(只碰 system=false 的行)。"""
    agents = json.dumps(tool.agents or [], ensure_ascii=False, separators=(",", ":"))
    self.exec(
        """
UPDATE tools SET description=%s, schema=%s, agents=%s, enabled=%s, kind=%s, exec=%s, deferred=%s
WHERE key=%s AND system=false""",
        (
            tool.description,
            _json_or_default(tool.schema, "{}"),
            agents,
            tool.enabled,
            tool.kind,
            _json_or_default(tool.exec_spec, "{}"),
            tool.deferred,
            tool.key,
        ),
    )


def _delete_custom_tool(self: DB, key: str) -> None:
    """删除自定义工具(内置受保护)。"""
    self.exec("DELETE FROM tools WHERE key=%s AND system=false", (key,))


def _list_custom_tools(self: DB) -> list[Tool]:
    """只列用户自定义工具。"""
    rows = self.fetch_all("SELECT " + TOOL_COLS + " FROM tools WHERE system=false ORDER BY key")
    return [scan_tool(row)[0] for row in rows]


def _update_tool(
    self: DB, key: str, desc: str, schema: Any = None, agents: Any = None, enabled: bool = False
) -> None:
    """保存页面可编辑字段。``key`` 永不改变(它焊死在 Go handler 上)。

    系统工具:调用方必须保持 schema **结构**不变——只有每个参数的描述/默认值
    和 agent 绑定是允许改的。
    """
    self.exec(
        "UPDATE tools SET description=%s, schema=%s, agents=%s, enabled=%s WHERE key=%s",
        (desc, _json_or_default(schema, "{}"), _json_or_default(agents, "[]"), enabled, key),
    )


def _list_tools_for_agent(
    self: DB, agent_key: str, *, enabled_only: bool = True
) -> list[Tool]:
    """列出绑定给某个 agent 且启用的工具(按 key 排序)。

    对应 ARTEX ``ToolResolve`` 的按 agent 过滤:``agents`` 是 JSONB 字符串数组,
    ``agents ? key`` 判断顶层数组是否包含该字符串(等价
    ``agents @> to_jsonb('key'::text)``,写法与现有绑定代码一致)。
    """
    key = str(agent_key or "").strip()
    if not key:
        return []
    sql = "SELECT " + TOOL_COLS + " FROM tools WHERE agents ? %s"
    if enabled_only:
        sql += " AND enabled"
    sql += " ORDER BY key"
    rows = self.fetch_all(sql, (key,))
    return [scan_tool(row)[0] for row in rows]


DB.seed_tool = _seed_tool  # type: ignore[attr-defined]
DB.list_tools_for_agent = _list_tools_for_agent  # type: ignore[attr-defined]
DB.add_agent_to_tool_binding = _add_agent_to_tool_binding  # type: ignore[attr-defined]
DB.remove_agent_from_tool_bindings = _remove_agent_from_tool_bindings  # type: ignore[attr-defined]
DB.remove_agent_from_tool = _remove_agent_from_tool  # type: ignore[attr-defined]
DB.upsert_tool_force = _upsert_tool_force  # type: ignore[attr-defined]
DB.refresh_tool_defaults = _refresh_tool_defaults  # type: ignore[attr-defined]
DB.list_tools = _list_tools  # type: ignore[attr-defined]
DB.get_tool = _get_tool  # type: ignore[attr-defined]
DB.create_custom_tool = _create_custom_tool  # type: ignore[attr-defined]
DB.update_custom_tool = _update_custom_tool  # type: ignore[attr-defined]
DB.delete_custom_tool = _delete_custom_tool  # type: ignore[attr-defined]
DB.list_custom_tools = _list_custom_tools  # type: ignore[attr-defined]
DB.update_tool = _update_tool  # type: ignore[attr-defined]