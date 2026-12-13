"""行编辑：命令历史 + Tab 补全 + 光标移动。

为什么要自己写：``input()`` 在 Windows 上没有历史（上箭头没用），也没有补全。
但 ``input()`` 的优点是**输入法正常**。所以这里做成可选：

    tui_line_editor = true    raw 模式，有历史/补全，但中文要先把目标写进文件
    tui_line_editor = false   退回 input()，输入法正常，没有历史

按键::

    左右 / Home / End    移动光标
    上下                 历史
    Tab                  补全（再按一次换下一个候选）
    Ctrl-A/E/U/K/W       行首/行尾/清行/删到行尾/删一个词
    Ctrl-C               中断当前行
    Ctrl-D               空行时退出
"""

from __future__ import annotations

import os
import re
from typing import Callable

from . import term as termlib
from .table import display_width

#: ANSI 转义序列（算显示宽度前先剥掉）。
_ANSI_RE = re.compile(r"\x1b\[[0-9;?]*[ -/]*[@-~]")


def visible_width(text: str) -> int:
    """忽略 ANSI 转义后的显示宽度（中文算 2 列）。"""
    return display_width(_ANSI_RE.sub("", str(text or "")))


# ---------------------------------------------------------------------------
# 历史
# ---------------------------------------------------------------------------
class History:
    """持久化命令历史。"""

    def __init__(self, path: str, *, limit: int = 500) -> None:
        self.path = str(path)
        self.limit = max(10, int(limit))
        self.items: list[str] = []
        self.index = 0
        self.stash = ""

    def load(self) -> "History":
        try:
            with open(self.path, "r", encoding="utf-8", errors="replace") as handle:
                for line in handle:
                    line = line.rstrip("\n")
                    if line:
                        self.items.append(line)
        except OSError:
            pass
        self.items = self.items[-self.limit :]
        self.index = len(self.items)
        return self

    def add(self, line: str) -> None:
        line = str(line).strip()
        if not line:
            return
        if self.items and self.items[-1] == line:
            self.index = len(self.items)
            return
        self.items.append(line)
        if len(self.items) > self.limit:
            self.items = self.items[-self.limit :]
        self.index = len(self.items)
        self.save()

    def save(self) -> None:
        try:
            os.makedirs(os.path.dirname(self.path) or ".", exist_ok=True)
            with open(self.path, "w", encoding="utf-8") as handle:
                handle.write("\n".join(self.items) + "\n")
        except OSError:
            pass

    def up(self) -> str:
        if not self.items:
            return ""
        if self.index >= len(self.items):
            self.stash = self.stash if self.stash else ""
        self.index = max(0, self.index - 1)
        return self.items[self.index]

    def down(self) -> str:
        if not self.items:
            return ""
        self.index = min(len(self.items), self.index + 1)
        if self.index >= len(self.items):
            return ""
        return self.items[self.index]


# ---------------------------------------------------------------------------
# 按键读取
# ---------------------------------------------------------------------------
class KeyDecoder:
    """把平台的原始输入变成统一的按键名。"""

    def __init__(self) -> None:
        self._msvcrt = None
        if os.name == "nt":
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
                return {
                    "H": "UP",
                    "P": "DOWN",
                    "K": "LEFT",
                    "M": "RIGHT",
                    "G": "HOME",
                    "O": "END",
                    "S": "DEL",
                    "I": "PGUP",
                    "Q": "PGDN",
                }.get(code, "")
            return self._plain(ch)
        ch = os.read(0, 1).decode("utf-8", "replace")
        if ch == "\x1b":
            seq = os.read(0, 2).decode("utf-8", "replace")
            return {
                "[A": "UP",
                "[B": "DOWN",
                "[C": "RIGHT",
                "[D": "LEFT",
                "[H": "HOME",
                "[F": "END",
            }.get(seq, "ESC")
        return self._plain(ch)

    @staticmethod
    def _plain(ch: str) -> str:
        mapping = {
            "\r": "ENTER",
            "\n": "ENTER",
            "\x08": "BACKSPACE",
            "\x7f": "BACKSPACE",
            "\t": "TAB",
            "\x03": "CTRL_C",
            "\x04": "CTRL_D",
            "\x01": "CTRL_A",
            "\x05": "CTRL_E",
            "\x0b": "CTRL_K",
            "\x0c": "CTRL_L",
            "\x15": "CTRL_U",
            "\x17": "CTRL_W",
            "\x12": "CTRL_R",
        }
        return mapping.get(ch, ch)


# ---------------------------------------------------------------------------
# 编辑框
# ---------------------------------------------------------------------------
class LineEditor:
    """带历史和补全的一行编辑器。"""

    def __init__(
        self,
        *,
        history: History | None = None,
        completer: Callable[[str, int], list[str]] | None = None,
        write: Callable[[str], None] | None = None,
        get_key: Callable[[], str] | None = None,
        prompt: str = "",
    ) -> None:
        self.history = history
        self.completer = completer
        self._write = write or self._default_write
        self._get_key = get_key
        self.prompt = prompt
        self.buffer = ""
        self.cursor = 0
        self._candidates: list[str] = []
        self._candidate_index = 0
        #: 上一次重绘后光标所在的「额外折行数」，用于重绘时先回到首行。
        self._last_row = 0

    @staticmethod
    def _default_write(text: str) -> None:
        import sys

        sys.stdout.write(text)
        sys.stdout.flush()

    # ---------------------------------------------------------------- 显示
    def _redraw(self) -> None:
        """重画当前行：用**显示宽度**定位光标，并处理终端折行。

        旧实现按 ``len(buffer)-cursor`` 回退：中文占两列、长行会折行，这两个
        都会让光标停在错误的列/行，输入看起来像「卡住」或「乱覆盖」。
        """
        prompt = str(self.prompt)
        width = max(20, int(termlib.term_width() or 80))
        prompt_w = visible_width(prompt)
        total = prompt_w + visible_width(self.buffer)
        cursor_cols = prompt_w + visible_width(self.buffer[: self.cursor])
        row_total = total // width
        row_cur = cursor_cols // width
        col_cur = cursor_cols % width
        chunks: list[str] = []
        if self._last_row:
            chunks.append("\x1b[%dA" % self._last_row)
        chunks.append("\r\x1b[J")
        chunks.append(prompt + self.buffer)
        if row_cur < row_total:
            chunks.append("\x1b[%dB" % (row_total - row_cur))
        chunks.append("\r")
        if col_cur:
            chunks.append("\x1b[%dC" % col_cur)
        self._write("".join(chunks))
        self._last_row = row_total

    def _key(self) -> str:
        if self._get_key is not None:
            return self._get_key()
        return KeyDecoder().get()

    # ---------------------------------------------------------------- 逻辑
    def _insert(self, text: str) -> None:
        self.buffer = self.buffer[: self.cursor] + text + self.buffer[self.cursor :]
        self.cursor += len(text)

    def _backspace(self) -> None:
        if self.cursor == 0:
            return
        self.buffer = self.buffer[: self.cursor - 1] + self.buffer[self.cursor :]
        self.cursor -= 1

    def _delete(self) -> None:
        if self.cursor >= len(self.buffer):
            return
        self.buffer = self.buffer[: self.cursor] + self.buffer[self.cursor + 1 :]

    def _kill_word(self) -> None:
        start = self.cursor
        while start > 0 and self.buffer[start - 1] == " ":
            start -= 1
        while start > 0 and self.buffer[start - 1] != " ":
            start -= 1
        self.buffer = self.buffer[:start] + self.buffer[self.cursor :]
        self.cursor = start

    def _reverse_search(self) -> bool:
        """Ctrl-R 增量历史搜索：输入过滤，Ctrl-R 跳下一条，回车选中。"""
        if self.history is None or not self.history.items:
            return False
        original = self.buffer
        query = ""
        index = 0
        while True:
            lowered = query.lower()
            matches = [item for item in reversed(self.history.items) if lowered in item.lower()]
            candidate = matches[index % len(matches)] if matches else ""
            self._write("\r(reverse-i-search)`%s': %s\x1b[K" % (query, candidate or original))
            key = self._key()
            if key == "ENTER":
                if candidate:
                    self.buffer = candidate
                    self.cursor = len(candidate)
                return True
            if key in ("ESC", "CTRL_C"):
                self.buffer = original
                self.cursor = len(original)
                return False
            if key == "CTRL_R":
                if matches:
                    index = (index + 1) % len(matches)
            elif key == "BACKSPACE":
                query = query[:-1]
                index = 0
            elif key == "CTRL_U":
                query = ""
                index = 0
            elif len(key) == 1 and key.isprintable():
                query += key
                index = 0

    def _complete(self) -> None:
        if self.completer is None:
            return
        tries = self.completer(self.buffer, self.cursor)
        if not tries:
            return
        if len(tries) == 1:
            self.buffer = tries[0]
            self.cursor = len(self.buffer)
            return
        # 多次 Tab 循环候选
        if self._candidates != tries:
            self._candidates = list(tries)
            self._candidate_index = 0
        else:
            self._candidate_index = (self._candidate_index + 1) % len(tries)
        self.buffer = tries[self._candidate_index]
        self.cursor = len(self.buffer)

    # ---------------------------------------------------------------- 循环
    def read(self, prompt: str = "") -> str | None:
        self.prompt = prompt or self.prompt
        self.buffer = ""
        self.cursor = 0
        self._candidates = []
        self._last_row = 0
        self._redraw()
        while True:
            key = self._key()
            if key == "ENTER":
                self._write("\n")
                line = self.buffer
                if self.history is not None:
                    self.history.add(line)
                return line
            if key == "CTRL_C":
                self._write("^C\n")
                self.buffer = ""
                self.cursor = 0
                raise KeyboardInterrupt
            if key == "CTRL_D":
                if not self.buffer:
                    self._write("\n")
                    return None
                self._delete()
            elif key == "BACKSPACE":
                self._backspace()
            elif key == "DEL":
                self._delete()
            elif key == "LEFT":
                self.cursor = max(0, self.cursor - 1)
            elif key == "RIGHT":
                self.cursor = min(len(self.buffer), self.cursor + 1)
            elif key == "HOME" or key == "CTRL_A":
                self.cursor = 0
            elif key == "END" or key == "CTRL_E":
                self.cursor = len(self.buffer)
            elif key == "CTRL_U":
                self.buffer = self.buffer[self.cursor :]
                self.cursor = 0
            elif key == "CTRL_K":
                self.buffer = self.buffer[: self.cursor]
            elif key == "CTRL_W":
                self._kill_word()
            elif key == "CTRL_L":
                self._write("\x1b[2J\x1b[H")
            elif key == "TAB":
                self._complete()
            elif key == "CTRL_R":
                self._last_row = 0
                self._reverse_search()
                self._redraw()
            elif key == "UP":
                if self.history is not None:
                    self.buffer = self.history.up()
                    self.cursor = len(self.buffer)
            elif key == "DOWN":
                if self.history is not None:
                    self.buffer = self.history.down()
                    self.cursor = len(self.buffer)
            elif key == "ESC":
                self.buffer = ""
                self.cursor = 0
            elif len(key) == 1 and key.isprintable():
                self._insert(key)
            self._redraw()


# ---------------------------------------------------------------------------
# 补全实现
# ---------------------------------------------------------------------------
def command_completer(commands: list[str], extras: dict[str, list[str]] | None = None) -> Callable[[str, int], list[str]]:
    """按命令名和子参数补全。"""

    extras = extras or {}

    def complete(buffer: str, cursor: int) -> list[str]:
        head = buffer[:cursor]
        word_start = head.rfind(" ") + 1
        word = head[word_start:]
        prefix = head[:word_start]
        parts = prefix.split()
        if not parts:
            return [prefix + name for name in sorted(commands) if name.startswith(word)]
        first = parts[0]
        pool = extras.get(first)
        if pool:
            return [prefix + name for name in sorted(pool) if name.startswith(word)]
        return []

    return complete


__all__ = ["History", "KeyDecoder", "LineEditor", "command_completer"]