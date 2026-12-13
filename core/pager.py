"""分页器：输出比屏幕长时进 less 式浏览。

只接管**输出**，不抢 stdin 的常规读取：进分页后逐键处理，
``q`` 退出并把屏幕还原，避免把终端搞坏。

按键::

    space / f / PgDn   下一页
    b / PgUp          上一页
    j / Down          下一行
    k / Up            上一行
    g                 开头
    G                 结尾
    /pattern          向下搜索
    n / N             下一个 / 上一个匹配
    q                 退出
"""

from __future__ import annotations

import os
import re
import sys
from typing import Callable


def _term_height(default: int = 24) -> int:
    try:
        return max(10, os.get_terminal_size().lines)
    except OSError:
        return default


def _term_width(default: int = 100) -> int:
    try:
        return max(40, os.get_terminal_size().columns)
    except OSError:
        return default


class KeyReader:
    """逐键读取（Windows 用 msvcrt，其它系统读一个字节）。"""

    def __init__(self) -> None:
        self._msvcrt = None
        self._windows = os.name == "nt"
        if self._windows:
            try:
                import msvcrt

                self._msvcrt = msvcrt
            except Exception:  # noqa: BLE001
                self._msvcrt = None

    def get(self) -> str:
        if self._msvcrt is not None:
            ch = self._msvcrt.getwch()
            if ch in ("\x00", "\xe0"):
                code = self._msvcrt.getwch()
                return {"H": "UP", "P": "DOWN", "I": "PGUP", "Q": "PGDN", "G": "HOME", "O": "END"}.get(code, "")
            if ch == "\r":
                return "ENTER"
            if ch == " ":
                return "SPACE"
            if ch == "\x1b":
                return "ESC"
            if ch == "\x03":
                raise KeyboardInterrupt
            return ch
        data = sys.stdin.read(1)
        if not data:
            return "q"
        if data == "\x1b":
            # 读出后续序列，识别方向键
            seq = sys.stdin.read(2)
            return {"[A": "UP", "[B": "DOWN", "[5": "PGUP", "[6": "PGDN", "[H": "HOME", "[F": "END"}.get(seq, "ESC")
        if data == "\r":
            try:
                sys.stdin.read(1)  # 吃掉 \n
            except Exception:  # noqa: BLE001
                pass
            return "ENTER"
        return data


class Pager:
    """把一段文本分页显示。"""

    def __init__(
        self,
        text: str,
        *,
        title: str = "",
        get_key: Callable[[], str] | None = None,
        write: Callable[[str], None] | None = None,
        height: int | None = None,
        width: int | None = None,
    ) -> None:
        self.lines = str(text).splitlines() or [""]
        self.title = title
        self._get_key = get_key
        self._write = write or (lambda s: (sys.stdout.write(s), sys.stdout.flush()))
        self.height = height or _term_height()
        self.width = width or _term_width()
        self.top = 0
        self.pattern = ""
        self.hits: list[int] = []

    # ---------------------------------------------------------------- 渲染
    def _body_rows(self) -> int:
        return max(4, self.height - 3)

    def _frame(self) -> str:
        rows = self._body_rows()
        total = len(self.lines)
        self.top = max(0, min(self.top, max(0, total - rows)))
        chunk = self.lines[self.top : self.top + rows]
        head = "-- %s  [%d-%d/%d] %s" % (
            self.title or "output",
            self.top + 1 if total else 0,
            min(self.top + rows, total),
            total,
            ("/" + self.pattern) if self.pattern else "",
        )
        foot = " q quit  space next  b back  j/k line  g/G ends  / search  n next "
        out = ["\x1b[2J\x1b[H", head[: self.width]]
        for index, line in enumerate(chunk):
            text = line
            if self.pattern and re.search(self.pattern, line, re.I):
                text = "> " + line[2:] if line.startswith("  ") else "> " + line
            else:
                text = "  " + line
            out.append(text[: self.width])
        out.append(" " * max(0, rows - len(chunk)))
        out.append(foot[: self.width])
        return "\n".join(out)

    def draw(self) -> None:
        self._write(self._frame())

    # ---------------------------------------------------------------- 搜索
    def search(self, pattern: str, *, forward: bool = True) -> bool:
        if not pattern:
            return False
        try:
            rx = re.compile(pattern, re.I)
        except re.error:
            return False
        self.pattern = pattern
        self.hits = [i for i, line in enumerate(self.lines) if rx.search(line)]
        if not self.hits:
            return False
        if forward:
            nxt = next((i for i in self.hits if i > self.top), self.hits[0])
        else:
            prev = [i for i in self.hits if i < self.top]
            nxt = prev[-1] if prev else self.hits[-1]
        self.top = max(0, nxt - self._body_rows() // 3)
        return True

    def next_hit(self, direction: int = 1) -> None:
        if not self.hits:
            return
        rows = self._body_rows()
        if direction > 0:
            nxt = next((i for i in self.hits if i > self.top), self.hits[0])
        else:
            prev = [i for i in self.hits if i < self.top]
            nxt = prev[-1] if prev else self.hits[-1]
        self.top = max(0, nxt - rows // 3)

    # ---------------------------------------------------------------- 交互
    def run(self) -> None:
        rows = self._body_rows()
        while True:
            self.draw()
            key = self._key()
            if key in ("q", "ESC"):
                self._write("\x1b[2J\x1b[H")
                return
            if key in ("SPACE", "f", "PGDN"):
                self.top += rows
            elif key in ("b", "PGUP"):
                self.top = max(0, self.top - rows)
            elif key in ("j", "DOWN"):
                self.top += 1
            elif key in ("k", "UP"):
                self.top = max(0, self.top - 1)
            elif key == "g":
                self.top = 0
            elif key == "G":
                self.top = max(0, len(self.lines) - rows)
            elif key == "/":
                self._search_prompt()
            elif key == "n":
                self.next_hit(1)
            elif key == "N":
                self.next_hit(-1)

    def _key(self) -> str:
        if self._get_key is not None:
            return self._get_key()
        return KeyReader().get()

    def _search_prompt(self) -> None:
        self._write("%s/%s" % ("\x1b[%d;1H" % self.height, ""))
        try:
            pattern = input("/")
        except (EOFError, KeyboardInterrupt):
            return
        if pattern:
            self.search(pattern)


def show(
    text: str,
    *,
    title: str = "",
    force: bool = False,
    min_lines: int = 0,
    height: int | None = None,
) -> None:
    """需要时进分页，否则直接打印。"""
    lines = str(text).splitlines()
    limit = min_lines or _term_height()
    interactive = False
    try:
        interactive = sys.stdout.isatty() and sys.stdin.isatty()
    except Exception:  # noqa: BLE001
        interactive = False
    if (force or len(lines) > limit) and interactive:
        Pager(text, title=title, height=height).run()
        return
    sys.stdout.write(text + ("\n" if not text.endswith("\n") else ""))