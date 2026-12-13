"""轻量 vt 屏幕模拟:把交互式 shell 的原始输出流渲染成「当前屏幕」。

对应 Go 版 ``norma/tool/shell_session.go`` 里的 ``vt10x`` 终端仿真
(``s.screen()``):``shell_read(view="screen")`` 返回的应当是**整屏快照**
(光标定位、清屏之后的可视区域),而不是完整输出流。

## 为什么不是完整 vt100

不是要替代 ``pyte``/``vt10x``。这里只需要覆盖交互式 shell 的常见场景:

- 提示符刷新(``\\r`` 回车重绘、``\\033[K`` 清行);
- 清屏(``\\033[2J`` / Windows ``cls`` 在管道模式下输出的 ``\\f``);
- 光标定位(``\\033[H`` / ``\\033[1;1H``);
- 简单 ncurses 程序的光标移动 / 增删行;
- SGR 彩色码 —— **吃掉忽略**,不做渲染(只关心可见字符)。

未识别的序列一律「吃掉并忽略」,解析器**永不因为输入抛异常**;跨 ``feed()``
调用被截断的转义序列会暂存到下一次继续解析。

## 语义对齐

- 光标行列与 ``render()`` 的输出形状对齐 Go 的 ``vt10x``:
  每行按 ``cols`` 补齐后 ``rstrip(" ")``,行尾统一补 ``\\n``;
- ``Screen(rows, cols)`` 默认 24x80,与 Go 的 ``sessDefRows/sessDefCols`` 一致;
- ``LF`` 只下移一行(列不变),``CR`` 回到行首 —— 与真实终端一致。
"""

from __future__ import annotations

from typing import Any

#: 默认行数。对应 Go 的 ``sessDefRows``。
DEFAULT_ROWS = 24
#: 默认列数。对应 Go 的 ``sessDefCols``。
DEFAULT_COLS = 80

_ESC = "\x1b"
#: CSI 参数字节里允许出现的字符(数字 / 分隔符 / 私有模式前缀)。
_CSI_PARAM_CHARS = frozenset("0123456789;:?><!=")
#: 暂存残缺转义序列的上限,防止畸形流吃光内存。
_MAX_PENDING = 4096


class Screen:
    """一个固定尺寸的字符屏幕 + 光标。线程安全由调用方保证(会话持锁调用)。"""

    def __init__(self, rows: int = DEFAULT_ROWS, cols: int = DEFAULT_COLS) -> None:
        self.rows = max(1, int(rows or 0))
        self.cols = max(1, int(cols or 0))
        self.cursor_row = 0
        self.cursor_col = 0
        self._cells: list[list[str]] = [
            [" "] * self.cols for _ in range(self.rows)
        ]
        #: 写到最后一列后,下一个可打印字符要换行(真实终端的「待换行」状态)。
        self._wrap_pending = False
        #: 上一次 ``feed`` 结尾被截断的转义序列。
        self._pending = ""
        self._saved_cursor: tuple[int, int] | None = None

    # ------------------------------------------------------------ 读取
    @property
    def cursor(self) -> tuple[int, int]:
        """当前光标 ``(row, col)``,0 基。"""
        return self.cursor_row, self.cursor_col

    def line(self, row: int) -> str:
        """第 ``row`` 行的可见文本(去掉行尾空格)。"""
        if not 0 <= row < self.rows:
            raise IndexError(f"row out of range: {row}")
        return "".join(self._cells[row]).rstrip(" ")

    def lines(self) -> list[str]:
        """全部行的可见文本(行尾空格已去掉)。"""
        return [self.line(row) for row in range(self.rows)]

    def render(self) -> str:
        """渲染成整屏文本。形状对齐 Go:每行一个 ``\\n``,含末尾空行。"""
        return "\n".join(self.lines()) + "\n"

    # ------------------------------------------------------------ 写入
    def feed(self, data: Any) -> None:
        """喂一段输出(``str`` 或 ``bytes``)。永不抛异常。"""
        if isinstance(data, (bytes, bytearray)):
            text = bytes(data).decode("utf-8", "replace")
        elif isinstance(data, str):
            text = data
        else:
            return
        if not text:
            return
        buf = self._pending + text
        self._pending = ""
        index = 0
        length = len(buf)
        while index < length:
            char = buf[index]
            if char == _ESC:
                consumed = self._consume_escape(buf, index)
                if consumed is None:
                    # 序列没写完:留到下一次 feed 继续,别当普通字符吃掉。
                    pending = buf[index:]
                    self._pending = pending[-_MAX_PENDING:]
                    return
                index = consumed
                continue
            if char == "\r":
                self.cursor_col = 0
                self._wrap_pending = False
            elif char == "\n":
                self._line_feed()
            elif char == "\f":
                # Windows 的 cls 在管道模式下只吐一个换页符(0x0c)。
                self.clear()
            elif char == "\b":
                if self.cursor_col > 0:
                    self.cursor_col -= 1
                self._wrap_pending = False
            elif char == "\t":
                self.cursor_col = min(
                    self.cols - 1, (self.cursor_col // 8 + 1) * 8
                )
                self._wrap_pending = False
            elif char == "\x07" or ord(char) < 0x20:
                # 响铃 / 其它控制字符:忽略。
                pass
            else:
                self._put(char)
            index += 1

    def clear(self) -> None:
        """清屏并把光标移到左上角。"""
        self._erase_all()
        self.cursor_row = 0
        self.cursor_col = 0
        self._wrap_pending = False

    # ------------------------------------------------------------ 基础动作
    def _put(self, char: str) -> None:
        if self._wrap_pending:
            self._line_feed()
            self.cursor_col = 0
            self._wrap_pending = False
        self._cells[self.cursor_row][self.cursor_col] = char
        if self.cursor_col >= self.cols - 1:
            self._wrap_pending = True
        else:
            self.cursor_col += 1

    def _line_feed(self) -> None:
        self._wrap_pending = False
        if self.cursor_row >= self.rows - 1:
            self._scroll_up(1)
            self.cursor_row = self.rows - 1
        else:
            self.cursor_row += 1

    def _scroll_up(self, count: int) -> None:
        count = max(1, min(int(count), self.rows))
        del self._cells[:count]
        for _ in range(count):
            self._cells.append([" "] * self.cols)

    def _scroll_down(self, count: int) -> None:
        count = max(1, min(int(count), self.rows))
        for _ in range(count):
            self._cells.insert(0, [" "] * self.cols)
        del self._cells[self.rows:]

    def _erase_all(self) -> None:
        for row in self._cells:
            row[:] = [" "] * self.cols
        self._wrap_pending = False

    def _erase_line(self, mode: int) -> None:
        row = self._cells[self.cursor_row]
        if mode == 1:
            start, end = 0, self.cursor_col + 1
        elif mode == 2:
            start, end = 0, self.cols
        else:  # 0 / 默认
            start, end = self.cursor_col, self.cols
        for col in range(start, min(end, self.cols)):
            row[col] = " "
        self._wrap_pending = False

    def _clamp_row(self, row: int) -> int:
        return max(0, min(self.rows - 1, int(row)))

    def _clamp_col(self, col: int) -> int:
        return max(0, min(self.cols - 1, int(col)))

    def _insert_lines(self, count: int) -> None:
        count = max(1, min(count, self.rows))
        row = self.cursor_row
        self._cells[row:row] = [[" "] * self.cols for _ in range(count)]
        del self._cells[self.rows:]

    def _delete_lines(self, count: int) -> None:
        count = max(1, min(count, self.rows))
        row = self.cursor_row
        del self._cells[row : row + count]
        while len(self._cells) < self.rows:
            self._cells.append([" "] * self.cols)

    # ------------------------------------------------------------ 转义序列
    def _consume_escape(self, buf: str, index: int) -> int | None:
        """解析从 ``index`` 处的 ESC 开始的序列;返回下一个待处理位置。

        返回 ``None`` 表示序列还没收完(留到下次 feed)。
        """
        length = len(buf)
        if index + 1 >= length:
            return None
        marker = buf[index + 1]

        if marker == "[":
            # CSI: ESC [ 参数字节 中间字节 终止字节
            position = index + 2
            while position < length and buf[position] in _CSI_PARAM_CHARS:
                position += 1
            params_end = position
            while position < length and 0x20 <= ord(buf[position]) <= 0x2F:
                position += 1
            if position >= length:
                return None
            final = buf[position]
            if 0x40 <= ord(final) <= 0x7E:
                self._csi(buf[index + 2 : params_end], final)
                return position + 1
            # 参数里出现怪字符:只吃掉 ESC [,其余当普通文本继续
            return index + 2

        if marker == "]":
            # OSC(窗口标题等):吃到 BEL 或 ST(ESC \) 为止
            return self._consume_string(buf, index + 2, allow_bel=True)

        if marker in "PX^_":
            # DCS / SOS / PM / APC:吃到 ST(ESC \) 为止
            return self._consume_string(buf, index + 2, allow_bel=False)

        if marker in "()*+#%":
            # 字符集选择:再吃掉一个字符
            if index + 2 >= length:
                return None
            return index + 3

        if marker == "7":
            self._saved_cursor = (self.cursor_row, self.cursor_col)
            return index + 2
        if marker == "8":
            if self._saved_cursor is not None:
                self.cursor_row, self.cursor_col = self._saved_cursor
            return index + 2
        if marker == "M":
            # Reverse index:光标上移一行,到顶则整屏下滚。
            if self.cursor_row <= 0:
                self._scroll_down(1)
            else:
                self.cursor_row -= 1
            return index + 2
        if marker == "c":
            self.clear()
            return index + 2

        # 其余单字符 ESC 序列(键区模式 / 保存恢复等):吃掉两个字符。
        return index + 2

    def _consume_string(self, buf: str, start: int, *, allow_bel: bool) -> int | None:
        """跳过 OSC/DCS 这类字符串控制序列,直到 BEL 或 ST。"""
        position = start
        length = len(buf)
        while position < length:
            char = buf[position]
            if allow_bel and char == "\x07":
                return position + 1
            if char == _ESC:
                if position + 1 >= length:
                    return None
                if buf[position + 1] == "\\":
                    return position + 2
            position += 1
        return None

    def _csi(self, raw_params: str, final: str) -> None:
        """处理一条 CSI 序列。不认识的终止字节直接忽略。"""
        params = self._parse_params(raw_params)
        first = self._param(params, 0, 1)
        mode = params[0] if params else 0

        if final == "H" or final == "f":
            row = self._param(params, 0, 1)
            col = self._param(params, 1, 1)
            self.cursor_row = self._clamp_row(row - 1)
            self.cursor_col = self._clamp_col(col - 1)
            self._wrap_pending = False
        elif final == "A":
            self.cursor_row = self._clamp_row(self.cursor_row - max(1, first))
            self._wrap_pending = False
        elif final == "B":
            self.cursor_row = self._clamp_row(self.cursor_row + max(1, first))
            self._wrap_pending = False
        elif final == "C":
            self.cursor_col = self._clamp_col(self.cursor_col + max(1, first))
            self._wrap_pending = False
        elif final == "D":
            self.cursor_col = self._clamp_col(self.cursor_col - max(1, first))
            self._wrap_pending = False
        elif final == "E":
            self.cursor_row = self._clamp_row(self.cursor_row + max(1, first))
            self.cursor_col = 0
            self._wrap_pending = False
        elif final == "F":
            self.cursor_row = self._clamp_row(self.cursor_row - max(1, first))
            self.cursor_col = 0
            self._wrap_pending = False
        elif final == "G":
            self.cursor_col = self._clamp_col(max(1, first) - 1)
            self._wrap_pending = False
        elif final == "d":
            self.cursor_row = self._clamp_row(max(1, first) - 1)
            self._wrap_pending = False
        elif final == "J":
            self._erase_display(mode)
        elif final == "K":
            self._erase_line(mode)
        elif final == "P":
            self._delete_chars(max(1, first))
        elif final == "@":
            self._insert_chars(max(1, first))
        elif final == "X":
            self._erase_chars(max(1, first))
        elif final == "L":
            self._insert_lines(max(1, first))
        elif final == "M":
            self._delete_lines(max(1, first))
        elif final == "s":
            self._saved_cursor = (self.cursor_row, self.cursor_col)
        elif final == "u":
            if self._saved_cursor is not None:
                self.cursor_row, self.cursor_col = self._saved_cursor
        # m(SGR 颜色)、h/l(模式)、r(滚动区域)、n/t 等:吃掉忽略。
        return

    def _erase_display(self, mode: int) -> None:
        if mode == 1:
            for row in range(0, self.cursor_row):
                self._cells[row][:] = [" "] * self.cols
            self._erase_line(1)
            return
        if mode in (2, 3):
            # 按 VT 语义:只清屏,不移动光标(光标归位由 \033[H / \f 负责)。
            self._erase_all()
            return
        self._erase_line(0)
        for row in range(self.cursor_row + 1, self.rows):
            self._cells[row][:] = [" "] * self.cols
        self._wrap_pending = False

    def _delete_chars(self, count: int) -> None:
        row = self._cells[self.cursor_row]
        start = self.cursor_col
        del row[start : start + count]
        row.extend([" "] * (self.cols - len(row)))

    def _insert_chars(self, count: int) -> None:
        row = self._cells[self.cursor_row]
        start = self.cursor_col
        row[start:start] = [" "] * count
        del row[self.cols:]

    def _erase_chars(self, count: int) -> None:
        row = self._cells[self.cursor_row]
        start = self.cursor_col
        for col in range(start, min(start + count, self.cols)):
            row[col] = " "

    @staticmethod
    def _parse_params(raw: str) -> list[int]:
        clean = raw.lstrip("?><!=")
        if not clean:
            return []
        parsed: list[int] = []
        for part in clean.replace(":", ";").split(";"):
            try:
                parsed.append(int(part) if part else 0)
            except ValueError:
                parsed.append(0)
        return parsed

    @staticmethod
    def _param(params: list[int], index: int, default: int) -> int:
        if index >= len(params):
            return default
        value = params[index]
        return value if value > 0 else default


__all__ = ["DEFAULT_COLS", "DEFAULT_ROWS", "Screen"]