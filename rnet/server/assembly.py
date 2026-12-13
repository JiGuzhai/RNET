"""Agent 工具装配(对应 ARTEX ``server/assembly.go`` 的一小段)。

本模块提供 ARTEX ``ToolResolve`` 中「交互式 shell」这一段的等价实现:

- ``bashInteractiveShellNote``:逐字保留的能力提示;
- ``decorate_bash_description``:按开关决定是否追加;
- ``DecorateTool`` / ``resolve_agent_tools``:把 Bash 描述替换成装饰后的副本,
  并在 agent 开启 ``interactive_shell`` 时注入全部 5 个 ``shell_*`` 工具。

**接线约束**:调用方必须用 ``resolve_agent_tools`` 一次性完成「装饰 + 注入」——
只追加说明而不注入工具会让模型去调不存在的 ``shell_open``,比缺提示更糟。
"""

from __future__ import annotations

from typing import Any

#: 追加到 Bash 描述后面的交互式 shell 说明。**逐字**对应 ARTEX
#: ``server/assembly.go`` 的 ``bashInteractiveShellNote``。
bashInteractiveShellNote = '\n\n需要【交互输入】的程序（msfconsole / ssh 交互登录 / mysql、psql、python 等 REPL / 密码或 yes/no 提示 / nc 反弹 shell）不要用 Bash（它没有 stdin、会卡住），改用 shell_open 开交互会话（用完 shell_close）。一次性、非交互命令仍用 Bash。'


def interactive_shell_enabled(agent: Any) -> bool:
    """agent 行是否开启交互式 shell(对应 Go 的 ``a.InteractiveShell``)。"""
    return bool(getattr(agent, "interactive_shell", False))


def decorate_bash_description(
    description: str,
    *,
    interactive_shell: bool,
    shell_tools_available: bool,
) -> str:
    """按 Go ``ToolResolve`` 的规则决定 Bash 描述要不要追加交互式 shell 说明。

    - ``interactive_shell`` 关闭 → 原样返回(绝不出现悬空引用);
    - 开启但 ``shell_*`` 工具不可用 → 也不追加(同上);
    - 开启且工具可用 → 追加 ARTEX 原文。
    """
    if not (interactive_shell and shell_tools_available):
        return description
    if description.endswith(bashInteractiveShellNote):
        return description
    return description + bashInteractiveShellNote


class DecorateTool:
    """工具代理:覆盖 ``description``(以及可选的 ``input_schema``),其余转发。

    对应 Go 的 ``agent.DecorateTool``。之所以必须包一层而不是改原对象:
    Bash 实例是全局共享的,直接改 ``description`` 会串到未开启交互式 shell 的
    agent;每个 agent 的工具列表必须拿到自己的装饰副本。
    """

    def __init__(
        self,
        inner: Any,
        *,
        description: str | None = None,
        input_schema: dict[str, Any] | None = None,
    ) -> None:
        self._inner = inner
        self.name = str(getattr(inner, "name", "") or "")
        self.description = str(
            getattr(inner, "description", "") if description is None else description
        )
        self.input_schema = (
            getattr(inner, "input_schema", {})
            if input_schema is None
            else input_schema
        )

    def call(self, payload: dict[str, Any], *, workdir: str) -> Any:
        return self._inner.call(payload, workdir=workdir)

    def __getattr__(self, item: str) -> Any:
        return getattr(self._inner, item)


def resolve_agent_tools(
    base_tools: list[Any],
    *,
    db: Any = None,
    agent_key: str = "",
    task_id: int = 0,
    server: Any = None,
) -> list[Any]:
    """按 agent 配置装配工具(交互式 shell 这一段)。

    ``interactive_shell`` 关闭(或全局 kill-switch、DB 查不到 agent)时原样返回;
    开启时:

    1. 把 Bash 工具换成 ``DecorateTool(Bash, description=Bash+note)``;
    2. 追加 ``shell_open`` / ``shell_send`` / ``shell_read`` / ``shell_close`` / ``shell_list`` 五个 ``CustomTool``。

    幂等:已存在的 ``shell_*`` 不会重复追加;重复调用不会重复叠加 note
    (因为每次都从传入的 base 列表重新开始)。
    """
    tools = list(base_tools or [])
    from .shell_tools import (
        interactive_shell_disabled,
        shell_session_tools,
    )

    if interactive_shell_disabled():
        return tools
    agent = None
    if db is not None and agent_key:
        try:
            agent = db.get_agent_by_key(agent_key)
        except Exception:  # noqa: BLE001 - 读配置失败按关闭处理,不加悬空提示
            agent = None
    if not interactive_shell_enabled(agent):
        return tools

    shell_tools = shell_session_tools(server, task_id)
    existing = {str(getattr(tool, "name", "") or "") for tool in tools}
    for index, tool in enumerate(tools):
        if str(getattr(tool, "name", "") or "") != "Bash":
            continue
        tools[index] = DecorateTool(
            tool,
            description=decorate_bash_description(
                str(getattr(tool, "description", "") or ""),
                interactive_shell=True,
                shell_tools_available=bool(shell_tools),
            ),
        )
        break
    for tool in shell_tools:
        name = str(getattr(tool, "name", "") or "")
        if name and name not in existing:
            tools.append(tool)
            existing.add(name)
    return tools


__all__ = [
    "DecorateTool",
    "bashInteractiveShellNote",
    "decorate_bash_description",
    "interactive_shell_enabled",
    "resolve_agent_tools",
]
