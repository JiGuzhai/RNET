"""Agent 工具执行前的「武器开关」闸门（来自 ``pytex.py weap config``）。

本模块只保留薄封装：匹配逻辑与进程级注册表在 :mod:`rnet.weapon_switch`
（``DB.__init__`` 打开即注册，Bash 工具无显式 guard 时自动回落，避免
「Runtime 没装/装错模块」导致开关失效）。
"""

from __future__ import annotations


from ..weapon_switch import (
    DISABLED_MESSAGE,
    disabled_weapon_names,
    find_violation,
    make_weapon_guard,
)

__all__ = [
    "DISABLED_MESSAGE",
    "disabled_weapon_names",
    "find_violation",
    "make_weapon_guard",
]