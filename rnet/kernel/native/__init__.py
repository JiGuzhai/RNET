"""RNET 原生内核后端（注册名 ``rnet``）。

**薄执行层**：不重写流式解析、不另起一套 Agent 循环。做的事只有两件：

1. 按 ``request.agent_key`` 选角色（:mod:`rnet.agent.roles`），把角色提示词
   拼到 system 前面，并把 ``request.tools`` 夹到角色白名单；
2. 交给现有 ``rnet.agent.kernel._run_events_python``（LLM 客户端 + 工具循环 +
   NDJSON 语义事件流）执行，逐条给事件盖上 ``layer = agent | worker``。

外层编排（planner 轮 → 意图派发 → worker → 结束判定）在
:mod:`rnet.server.agent_loop`；本模块只负责"一次内核运行"。
"""

from __future__ import annotations

import copy
import logging
from dataclasses import replace
from typing import Any, Callable, Iterator

log = logging.getLogger(__name__)

#: 后端注册名（与 kernel_registry.BACKEND_RNET 一致）。
BACKEND_NAME = "rnet"


def available() -> tuple[bool, str]:
    """当前环境是否可用；永不抛异常。"""
    try:
        from ...agent.roles import role_keys

        keys = role_keys()
        if not keys:
            return False, "没有注册任何角色"
        return True, "native (roles=%d)" % len(keys)
    except Exception as exc:  # noqa: BLE001
        return False, "native 不可用: %s: %s" % (type(exc).__name__, exc)


def compose_system(role: Any, base: Any) -> list[str]:
    """角色提示词在前，调用方原有 system 在后（去空、保留顺序）。"""
    out: list[str] = []
    prompt = str(getattr(role, "prompt", "") or "").strip()
    if prompt:
        out.append(prompt)
    for item in base or []:
        text = str(item or "").strip()
        if text:
            out.append(text)
    return out


def apply_role(request: Any, role: Any) -> Any:
    """返回按角色改写后的请求副本（不修改入参）。

    - ``system``：角色提示词 + 原 system
    - ``tools``：夹到角色白名单（``None`` 指针语义 → 角色白名单本身）
    - ``max_turns``：角色给了建议上限时，取更小的非零值
    - ``agent_key``：规范成角色 key（供日志/事件追踪）
    """
    from ...agent.roles import apply_role_tools

    tools = apply_role_tools(role, getattr(request, "tools", None))
    max_turns = int(getattr(request, "max_turns", 0) or 0)
    role_turns = int(getattr(role, "max_turns", 0) or 0)
    if role_turns > 0 and (max_turns <= 0 or max_turns > role_turns):
        max_turns = role_turns
    updates = {
        "system": compose_system(role, getattr(request, "system", None)),
        "tools": tools,
        "max_turns": max_turns,
        "agent_key": str(getattr(role, "key", "") or ""),
    }
    try:
        return replace(request, **updates)
    except (TypeError, ValueError):
        # 兼容 rnet.kernel.types.KernelRequest（没有 agent_key 字段）。
        clone = copy.copy(request)
        for key, value in updates.items():
            try:
                setattr(clone, key, value)
            except Exception:  # noqa: BLE001 - slots 对象缺字段就跳过
                pass
        return clone


def run(
    request: Any,
    cancel: Any = None,
    on_event: Callable[[Any], None] | None = None,
) -> Iterator[Any]:
    """按 ``request.agent_key`` 选角色后跑一次薄执行层，事件带 ``layer``。"""
    from ...agent.kernel import _run_events_python
    from ...agent.roles import get_role

    role = get_role(str(getattr(request, "agent_key", "") or ""))
    effective = apply_role(request, role)
    layer = str(getattr(role, "layer", "") or "")
    log.info(
        "[native] role=%s layer=%s tools=%d system_parts=%d",
        getattr(role, "key", "?"),
        layer or "-",
        len(list(getattr(effective, "tools", []) or [])),
        len(list(getattr(effective, "system", []) or [])),
    )
    for event in _run_events_python(
        effective, on_event=on_event, cancel_event=cancel
    ):
        try:
            event.layer = layer
        except Exception:  # noqa: BLE001 - 事件对象不可写时不影响主流程
            pass
        yield event


class RnetNativeBackend:
    """``KernelBackend`` 协议的 RNET 原生实现。"""

    name = BACKEND_NAME
    kind = "RNET 原生内核（七角色提示词 + 薄执行层）"

    def available(self) -> tuple[bool, str]:
        return available()

    def run(
        self,
        request: Any,
        cancel: Any = None,
        on_event: Callable[[Any], None] | None = None,
    ) -> Iterator[Any]:
        yield from run(request, cancel=cancel, on_event=on_event)


def backend() -> RnetNativeBackend:
    """工厂：注册表每次取后端都拿新实例。"""
    return RnetNativeBackend()


__all__ = [
    "BACKEND_NAME",
    "RnetNativeBackend",
    "apply_role",
    "available",
    "backend",
    "compose_system",
    "run",
]
