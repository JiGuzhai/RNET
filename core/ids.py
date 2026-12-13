"""复合编号：任务 ``t<N>``、会话 ``c<N>``、activity ``a<N>``、执行流 ``x<N>``。

三张表的自增 id 各自独立，裸数字迟早会撞（任务 219 与会话 219 同时存在）。
命令行里统一带类型前缀后，编号全局可区分，``cd c38`` 也不用再声明「这是会话」。
``x<N>`` 不是新表：它是任务 ``t<N>`` 的执行流视图句柄（等价 ``traces t<N>``）。
"""

from __future__ import annotations

import re

_TASK_RE = re.compile(r"^t(\d+)$", re.IGNORECASE)
_CONV_RE = re.compile(r"^c(\d+)$", re.IGNORECASE)
_ACT_RE = re.compile(r"^a(\d+)$", re.IGNORECASE)
_TRACE_RE = re.compile(r"^x(\d+)$", re.IGNORECASE)


def task_ref(node_id: int) -> str:
    """任务编号：``t224``。"""
    return "t%d" % int(node_id)


def conv_ref(node_id: int) -> str:
    """会话编号：``c38``。"""
    return "c%d" % int(node_id)


def activity_ref(node_id: int) -> str:
    """activity 编号：``a6577``。"""
    return "a%d" % int(node_id)


def trace_ref(task_id: int) -> str:
    """执行流句柄：``x219``（任务 219 的 activity 视图）。"""
    return "x%d" % int(task_id)


def parse_ref(text: object) -> tuple[str, int]:
    """把用户输入解析成 ``(kind, id)``。

    kind: ``"tsk"`` / ``"conv"`` / ``"activity"`` / ``"trace"``；
    裸数字返回 ``("", n)``（由调用方决定按哪种实体解释）。非法输入返回 ``("", 0)``。
    """
    raw = str(text or "").strip().lstrip("#")
    match = _TASK_RE.match(raw)
    if match:
        return "tsk", int(match.group(1))
    match = _CONV_RE.match(raw)
    if match:
        return "conv", int(match.group(1))
    match = _ACT_RE.match(raw)
    if match:
        return "activity", int(match.group(1))
    match = _TRACE_RE.match(raw)
    if match:
        return "trace", int(match.group(1))
    try:
        value = int(raw)
    except (TypeError, ValueError):
        return "", 0
    return "", value


__all__ = ["activity_ref", "conv_ref", "parse_ref", "task_ref", "trace_ref"]