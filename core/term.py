"""终端基础能力：颜色、宽度、截断、分页、表格。

所有 ANSI 输出都集中到这里：
- ``NO_COLOR=1`` / ``--no-color`` / 非 TTY → :func:`color` 原样返回（零 ANSI）。
- 宽度优先读 ``COLUMNS``（测试/CI 可注入），其次 ``os.get_terminal_size``。
- 分页复用 :mod:`core.pager`（纯内置实现，不依赖 less）。
"""

from __future__ import annotations

import os
import sys
from typing import Any, Iterable, Sequence

from . import pager as _pager
from .table import Column, Table, truncate as _truncate

#: 颜色开关：None = 自动（TTY 且未设置 NO_COLOR），True/False = 强制。
_COLOR: bool | None = None

#: 基础 ANSI 色（终端原生 8/16 色，不含背景色块/渐变）。
RESET = "\x1b[0m"
YELLOW = "93"
WHITE = "97"
GREY = "90"
RED = "91"
GREEN = "92"
BOLD = "1"


def _stdout_tty() -> bool:
    try:
        return bool(sys.stdout.isatty())
    except Exception:  # noqa: BLE001
        return False


def set_color(enabled: bool | None) -> None:
    """``None`` 恢复自动；``False`` 全关；``True`` 强制开。"""
    global _COLOR
    _COLOR = enabled


def supports_color() -> bool:
    if _COLOR is not None:
        return _COLOR
    if os.environ.get("NO_COLOR"):
        return False
    if str(os.environ.get("TERM", "")).lower() == "dumb":
        return False
    return _stdout_tty()


def color(text: Any, code: str = YELLOW) -> str:
    """按开关包一层 ANSI；关色时原样返回（不产生任何 ``\\x1b[``）。"""
    value = str(text if text is not None else "")
    if not supports_color() or not code:
        return value
    return "\x1b[" + str(code) + "m" + value + RESET


def bold(text: Any) -> str:
    return color(text, BOLD + ";" + WHITE)


def truncate(text: Any, width: int, ellipsis: str = "..") -> str:
    """按显示宽度截断（ASCII ``..``，中英混排也不串行）。"""
    return _truncate(str(text if text is not None else ""), max(1, int(width)), ellipsis)


def term_width(default: int = 100) -> int:
    """终端列宽；``COLUMNS`` 优先（非 TTY 也能按测试宽度排版）。"""
    raw = str(os.environ.get("COLUMNS", "")).strip()
    if raw.isdigit():
        return max(40, int(raw))
    try:
        return max(40, os.get_terminal_size().columns)
    except OSError:
        return default


def term_height(default: int = 24) -> int:
    raw = str(os.environ.get("LINES", "")).strip()
    if raw.isdigit():
        return max(8, int(raw))
    try:
        return max(8, os.get_terminal_size().lines)
    except OSError:
        return default


def table(
    headers: Sequence[str],
    rows: Iterable[Sequence[Any]],
    *,
    widths: Sequence[int] | None = None,
    align: Sequence[str] | None = None,
    total: int = 0,
    indent: str = "  ",
) -> list[str]:
    """通用表格：返回行列表（表头 + 分隔线 + 数据）。

    ``widths`` 缺省时按内容/终端宽度自动分配（描述列吃剩余）。
    """
    headers = list(headers)
    widths = list(widths or [])
    align = list(align or [])
    columns = [
        Column(
            "c%d" % index,
            str(title),
            width=int(widths[index]) if index < len(widths) and widths[index] else 0,
            align=str(align[index]) if index < len(align) and align[index] else "left",
        )
        for index, title in enumerate(headers)
    ]
    data = [{"c%d" % index: value for index, value in enumerate(row)} for row in rows]
    renderer = Table(columns).extend(data)
    budget = total or max(20, term_width() - 2 - len(indent))
    return renderer.render(total=budget, indent=indent).splitlines()


def pager(text: str, title: str = "", *, force: bool = False) -> bool:
    """需要时进内置分页（q 退出/空格翻页）；已分页返回 True。

    非 TTY（管道/重定向）或内容不足一屏时返回 False，调用方直接打印全文。
    """
    lines = str(text).splitlines()
    if not lines:
        return False
    interactive = False
    try:
        interactive = bool(sys.stdout.isatty() and sys.stdin.isatty())
    except Exception:  # noqa: BLE001
        interactive = False
    if not interactive:
        return False
    if not force and len(lines) <= term_height() - 2:
        return False
    _pager.Pager(text, title=title, height=term_height(), width=term_width()).run()
    return True


__all__ = [
    "BOLD",
    "GREEN",
    "GREY",
    "RED",
    "RESET",
    "WHITE",
    "YELLOW",
    "bold",
    "color",
    "pager",
    "set_color",
    "supports_color",
    "table",
    "term_height",
    "term_width",
    "truncate",
]