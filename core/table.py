"""表格排版：中英混排对齐、截断、排序、筛选。

为什么要自己写：Python 的 ``str.ljust`` 按字符数补空格，中文占两列宽，
一列中文就把整张表弄歪。这里按**显示宽度**算。
"""

from __future__ import annotations

import unicodedata
from typing import Any, Callable, Iterable, Sequence


# ---------------------------------------------------------------------------
# 显示宽度
# ---------------------------------------------------------------------------
_WIDE_RANGES = (
    (0x1100, 0x115F),
    (0x2E80, 0xA4CF),
    (0xA960, 0xA97F),
    (0xAC00, 0xD7A3),
    (0xF900, 0xFAFF),
    (0xFE10, 0xFE19),
    (0xFE30, 0xFE6F),
    (0xFF00, 0xFF60),
    (0xFFE0, 0xFFE6),
    (0x1F300, 0x1F64F),
    (0x1F900, 0x1F9FF),
    (0x20000, 0x2FFFD),
    (0x30000, 0x3FFFD),
)


def char_width(ch: str) -> int:
    """单个字符占几列。"""
    code = ord(ch)
    if code == 0:
        return 0
    if unicodedata.combining(ch):
        return 0
    for low, high in _WIDE_RANGES:
        if low <= code <= high:
            return 2
    return 1


def display_width(text: str) -> int:
    """整串占几列。"""
    return sum(char_width(ch) for ch in str(text))


def pad(text: str, width: int, align: str = "left") -> str:
    """按显示宽度补空格。"""
    text = str(text)
    pad_width = width - display_width(text)
    if pad_width <= 0:
        return text
    if align == "right":
        return " " * pad_width + text
    if align == "center":
        left = pad_width // 2
        return " " * left + text + " " * (pad_width - left)
    return text + " " * pad_width


def truncate(text: str, width: int, ellipsis: str = "..") -> str:
    """按显示宽度截断，超出部分用省略符。"""
    text = str(text)
    if width <= 0:
        return ""
    if display_width(text) <= width:
        return text
    limit = width - display_width(ellipsis)
    if limit <= 0:
        return ellipsis[:width]
    out: list[str] = []
    used = 0
    for ch in text:
        w = char_width(ch)
        if used + w > limit:
            break
        out.append(ch)
        used += w
    return "".join(out) + ellipsis


def cell(text: Any, width: int, align: str = "left") -> str:
    """把一个单元格排成固定宽度。"""
    return pad(truncate("" if text is None else str(text), width), width, align)


# ---------------------------------------------------------------------------
# 表格
# ---------------------------------------------------------------------------
class Column:
    """一列的配置。"""

    __slots__ = ("key", "title", "width", "align", "fmt")

    def __init__(
        self,
        key: str,
        title: str,
        *,
        width: int = 0,
        align: str = "left",
        fmt: Callable[[Any], str] | None = None,
    ) -> None:
        self.key = key
        self.title = title or key
        self.width = int(width or 0)
        self.align = align
        self.fmt = fmt

    def value(self, row: Any) -> str:
        raw = row.get(self.key) if isinstance(row, dict) else getattr(row, self.key, "")
        if self.fmt is not None:
            try:
                return str(self.fmt(raw))
            except Exception:  # noqa: BLE001
                return str(raw)
        return "" if raw is None else str(raw)


class Table:
    """一个可排序、可筛选、可渲染的表格。"""

    def __init__(self, columns: Sequence[Column], *, gap: int = 2) -> None:
        self.columns = list(columns)
        self.gap = max(1, int(gap))
        self.rows: list[Any] = []

    # ---------------------------------------------------------------- 数据
    def add(self, row: Any) -> "Table":
        self.rows.append(row)
        return self

    def extend(self, rows: Iterable[Any]) -> "Table":
        for row in rows:
            self.rows.append(row)
        return self

    def filter(self, predicate: Callable[[Any], bool] | None) -> "Table":
        if predicate is not None:
            self.rows = [r for r in self.rows if predicate(r)]
        return self

    def sort(self, key: str, *, reverse: bool = False) -> "Table":
        def sort_key(row: Any) -> Any:
            raw = row.get(key) if isinstance(row, dict) else getattr(row, key, "")
            if isinstance(raw, (int, float)):
                return (0, float(raw))
            text = str(raw or "")
            return (1, text)

        self.rows.sort(key=sort_key, reverse=reverse)
        return self

    def keep(self, limit: int) -> "Table":
        if limit > 0:
            self.rows = self.rows[:limit]
        return self

    # ---------------------------------------------------------------- 尺寸
    def _widths(self, total: int = 0) -> list[int]:
        widths: list[int] = []
        for col in self.columns:
            if col.width:
                widths.append(col.width)
                continue
            widest = display_width(col.title)
            for row in self.rows:
                widest = max(widest, display_width(col.value(row)))
            widths.append(widest)
        if total > 0:
            widths = self._shrink(widths, total)
        return widths

    def _shrink(self, widths: list[int], total: int) -> list[int]:
        """总量超宽时，从最宽的列开始削，保留至少 8 列。"""
        budget = total - self.gap * (len(widths) - 1)
        if budget <= 0:
            return [max(4, w) for w in widths]
        while sum(widths) > budget:
            widest = max(range(len(widths)), key=lambda i: widths[i])
            if widths[widest] <= 8:
                break
            widths[widest] -= 1
        return widths

    # ---------------------------------------------------------------- 渲染
    def render(self, *, total: int = 0, header: bool = True, indent: str = "  ") -> str:
        if not self.columns:
            return ""
        widths = self._widths(total)
        lines: list[str] = []
        if header:
            parts = [
                pad(truncate(col.title, widths[i]), widths[i], col.align)
                for i, col in enumerate(self.columns)
            ]
            lines.append(indent + (" " * self.gap).join(parts).rstrip())
            rule = []
            for width in widths:
                rule.append("-" * width)
            lines.append(indent + (" " * self.gap).join(rule).rstrip())
        for row in self.rows:
            parts = [
                cell(col.value(row), widths[i], col.align)
                for i, col in enumerate(self.columns)
            ]
            lines.append(indent + (" " * self.gap).join(parts).rstrip())
        return "\n".join(lines)

    def render_count(self, *, total: int = 0) -> str:
        """表尾的条数说明。"""
        shown = len(self.rows)
        if total > 0 and total != shown:
            return "%d of %d" % (shown, total)
        return "%d" % shown


# ---------------------------------------------------------------------------
# 便捷构造
# ---------------------------------------------------------------------------
def text_col(key: str, title: str, width: int = 0, align: str = "left") -> Column:
    return Column(key, title, width=width, align=align)


def num_col(key: str, title: str, width: int = 0) -> Column:
    return Column(key, title, width=width, align="right")


def time_col(key: str, title: str, width: int = 16) -> Column:
    def fmt(raw: Any) -> str:
        text = str(raw or "")
        return text[-16:] if len(text) > 16 else text

    return Column(key, title, width=width, fmt=fmt)


def yesno_col(key: str, title: str, width: int = 3) -> Column:
    def fmt(raw: Any) -> str:
        return "on" if raw else "off"

    return Column(key, title, width=width, fmt=fmt)