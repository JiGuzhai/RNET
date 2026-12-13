"""终端外壳：不依赖 Textual，直接 ANSI 重画。

为什么不用 Textual：它每帧都会用主题色铺满整屏背景，无法露出终端原生的
底色；而且它的 Input 在一些 Windows 终端里收不到输入法按键。这里改成
「清屏 + 重新打印 + 原生 input()」，背景天然是终端自己的。

配色：
    提示符 rnet>  白色
    机器输出        黄色
    顶栏/底栏       白（粗）/ 暗灰
"""

from __future__ import annotations

import os
import sys
from typing import Callable

#: 进备用屏幕（退出时恢复原样），可选
ALT_ON = "\x1b[?1049h"
ALT_OFF = "\x1b[?1049l"
CLEAR = "\x1b[2J\x1b[H"
HIDE_CURSOR = "\x1b[?25l"
SHOW_CURSOR = "\x1b[?25h"
RESET = "\x1b[0m"
BOLD = "\x1b[1m"
DIM = "\x1b[90m"
WHITE = "\x1b[97m"
YELLOW = "\x1b[93m"


#: 启动横幅（纯 ASCII，宽 60 以内）
BANNER = r"""
   ____  _   _ _____ _____
  |  _ \| \ | | ____|_   _|
  | |_) |  \| |  _|   | |
  |  _ <| . ` | |___  | |
  |_| \_\_|\_|_____| |_|

  rnet  0.1         authorized penetration testing console
"""


class Startup:
    """启动过程打印：每一步一行，形状固定，方便一眼看出卡在哪。

    **缓冲模式**：``step()`` 只把行存进 buffer，``done()`` 时一次性写出。
    这样启动失败时可以 ``abort()`` 丢掉所有已成功的步骤，只留一行错误 ——
    「失败只输出一行」和「成功保留完整步骤」两个要求同时满足。
    """

    def __init__(self, tty: bool | None = None) -> None:
        self.color = _supports_color() if tty is None else tty
        self.t0 = None
        self._buffer: list[str] = []

    def _c(self, code: str, text: str) -> str:
        return (code + text + RESET) if self.color else text

    def step(self, name: str, detail: str, *, ok: bool = True) -> None:
        import time

        if self.t0 is None:
            self.t0 = time.time()
        mark = "[ ok ]" if ok else "[fail]"
        self._buffer.append(
            self._c(WHITE if ok else "\x1b[91m", mark)
            + " "
            + self._c(DIM, "%-10s" % name)
            + " "
            + self._c(YELLOW, str(detail))
        )

    def notice(self, text: str) -> None:
        """启动期的普通提示行（例如端口自动切换）；和步骤一起缓冲。"""
        if self.t0 is None:
            import time

            self.t0 = time.time()
        self._buffer.append("  " + str(text))

    def done(self, detail: str = "") -> None:
        import time

        spent = (time.time() - self.t0) if self.t0 else 0.0
        for line in self._buffer:
            sys.stdout.write(line + "\n")
        self._buffer.clear()
        sys.stdout.write(
            self._c(WHITE, "[ ok ]")
            + " "
            + self._c(DIM, "%-10s" % "ready")
            + " "
            + self._c(YELLOW, (detail + "  " if detail else "") + "%.1fs" % spent)
            + "\n\n"
        )
        sys.stdout.flush()

    def abort(self, message: str) -> None:
        """启动失败：丢弃缓冲的全部步骤，只输出一行错误。"""
        self._buffer.clear()
        sys.stderr.write("错误: " + str(message) + "\n")
        sys.stderr.flush()


def _supports_color() -> bool:
    if os.environ.get("NO_COLOR"):
        return False
    try:
        return sys.stdout.isatty()
    except Exception:  # noqa: BLE001
        return False


class Terminal:
    """一个极简终端界面：顶栏 + 内容 + 命令提示符 + 底栏。"""

    def __init__(
        self,
        *,
        header: Callable[[], str],
        body: Callable[[], str],
        footer: Callable[[], str] | None = None,
        prompt: str = "rnet> ",
        clear: bool = True,
        alt_screen: bool = False,
        banner: str = "",
        editor: Any = None,
        page_long: bool = True,
    ) -> None:
        self.header = header
        self.body = body
        self.footer = footer
        self.prompt = prompt
        self.clear = clear
        self.alt_screen = alt_screen
        self.color = _supports_color()
        self.banner = banner
        self._banner_shown = False
        self.editor = editor
        self._notice = ""
        self._override = None
        self.page_long = bool(page_long)

    # ---------------------------------------------------------------- 绘制
    def _c(self, code: str, text: str) -> str:
        if not self.color:
            return text
        return code + text + RESET

    def draw(self, *, show_banner: bool = False) -> None:
        if self.clear:
            sys.stdout.write(CLEAR)
        head = ""
        try:
            head = str(self.header() or "")
        except Exception:  # noqa: BLE001
            pass
        if head:
            sys.stdout.write(self._c(BOLD + WHITE, head) + "\n")
        if show_banner and self.banner and not self._banner_shown:
            sys.stdout.write("\n" + self._c(WHITE, self.banner.strip("\n")) + "\n\n")
            self._banner_shown = True
        try:
            if self._override is not None:
                content = str(self._override)
            else:
                content = str(self.body() or "")
        except Exception as exc:  # noqa: BLE001
            content = "view error: %s: %s" % (type(exc).__name__, str(exc)[:200])
        if content:
            sys.stdout.write(self._c(YELLOW, content) + "\n")
        if self.footer is not None:
            try:
                foot = str(self.footer() or "")
            except Exception:  # noqa: BLE001
                foot = ""
            if foot:
                sys.stdout.write(self._c(DIM, foot) + "\n")
        sys.stdout.flush()

    def print_lines(self, text: str) -> None:
        """直接吐一段黄色输出（不重画）。"""
        if text:
            sys.stdout.write(self._c(YELLOW, text) + "\n")
            sys.stdout.flush()



    # ------------------------------------------------------------ 交互增强
    def notice(self, text: str, *, level: str = "info") -> None:
        """把一条短消息挂到底栏右侧，下一次重画时清掉。"""
        marks = {"info": "*", "ok": "+", "warn": "!", "error": "x"}
        mark = marks.get(level, "*")
        self._notice = "%s %s" % (mark, str(text)[:110])
        if self.footer is not None:
            try:
                base = str(self.footer() or "")
            except Exception:  # noqa: BLE001
                base = ""
            line = (base + "   " + self._notice) if base else self._notice
            sys.stdout.write("\r" + self._c(DIM, line[:200]) + "\x1b[K\n")
            sys.stdout.flush()

    def confirm(self, question: str, *, default: bool = False) -> bool:
        """y/N 确认。非交互环境一律按默认值。"""
        hint = " [Y/n] " if default else " [y/N] "
        try:
            if not sys.stdin.isatty():
                return default
        except Exception:  # noqa: BLE001
            return default
        sys.stdout.write(self._c(WHITE, str(question) + hint))
        sys.stdout.flush()
        try:
            answer = input().strip().lower()
        except (EOFError, KeyboardInterrupt):
            sys.stdout.write("\n")
            return False
        if not answer:
            return default
        return answer in ("y", "yes")

    def busy(self, label: str, work, *args, **kwargs):
        """跑一段可能慢的活，期间转圈。返回 work 的返回值。"""
        import threading
        import time

        if not self.color:
            sys.stdout.write(str(label) + " ... ")
            sys.stdout.flush()
            result = work(*args, **kwargs)
            sys.stdout.write("done\n")
            sys.stdout.flush()
            return result

        frames = "|/-\\"
        done = threading.Event()
        box: dict = {}

        def runner() -> None:
            try:
                box["value"] = work(*args, **kwargs)
            except BaseException as exc:  # noqa: BLE001
                box["error"] = exc
            finally:
                done.set()

        thread = threading.Thread(target=runner, daemon=True)
        thread.start()
        index = 0
        while not done.is_set():
            sys.stdout.write("\r" + self._c(YELLOW, " %s %s" % (frames[index % 4], label)))
            sys.stdout.flush()
            index += 1
            time.sleep(0.12)
        sys.stdout.write("\r" + " " * (len(label) + 6) + "\r")
        sys.stdout.flush()
        if "error" in box:
            raise box["error"]
        return box.get("value")

    def progress(self, label: str, items: list, work, *args, **kwargs) -> list:
        """对列表逐项执行，显示 [###-----] 进度。"""
        total = len(items) or 1
        results = []
        for index, item in enumerate(items, 1):
            filled = int(24 * index / total)
            bar = "#" * filled + "-" * (24 - filled)
            sys.stdout.write(
                "\r" + self._c(YELLOW, " %s [%s] %d/%d" % (label, bar, index, total))
            )
            sys.stdout.flush()
            results.append(work(item, *args, **kwargs))
        sys.stdout.write("\r" + " " * (len(label) + 34) + "\r")
        sys.stdout.flush()
        return results

    # ---------------------------------------------------------------- 输入
    def ask(self) -> str | None:
        """读一行命令；EOF 返回 None。"""
        if self.editor is not None:
            try:
                line = self.editor.read(self._c(WHITE, self.prompt))
            except KeyboardInterrupt:
                sys.stdout.write("\n")
                raise SystemExit(0)
            if line is None:
                return None
            return line
        try:
            return input(self._c(WHITE, self.prompt))
        except EOFError:
            sys.stdout.write("\n")
            return None
        except KeyboardInterrupt:
            # Ctrl-C 直接退出（Windows 终端没有 Ctrl-Q）
            sys.stdout.write("\n")
            raise SystemExit(0)


    # ------------------------------------------------------------ 选择
    def pick(self, title: str, items: list[tuple[str, str]], *, default: int = 0) -> str | None:
        """交互式选一项：``items`` 是 ``[(值, 说明)]``，返回选中的值。

        非交互环境直接返回 ``default`` 那一项。输入序号或 ``q`` 取消。
        """
        if not items:
            return None
        default = max(0, min(int(default), len(items) - 1))
        lines = [self._c(DIM, "  " + title)]
        for index, (value, label) in enumerate(items, 1):
            mark = "*" if index - 1 == default else " "
            lines.append("   %s %2d) %-14s %s" % (mark, index, str(value)[:14], label[:60]))
        sys.stdout.write("\n".join(lines) + "\n")
        try:
            interactive = sys.stdout.isatty() and sys.stdin.isatty()
        except Exception:  # noqa: BLE001
            interactive = False
        if not interactive:
            return items[default][0]
        sys.stdout.write(self._c(WHITE, "序号 [%d]: " % (default + 1)))
        sys.stdout.flush()
        try:
            answer = input().replace("\ufeff", "").strip()
        except (EOFError, KeyboardInterrupt):
            sys.stdout.write("\n")
            return None
        if answer.lower() in ("q", "quit", ""):
            return items[default][0] if answer == "" else None
        try:
            index = int(answer) - 1
        except ValueError:
            return None
        if 0 <= index < len(items):
            return items[index][0]
        return None

    def ask_text(self, prompt: str = "") -> str:
        """读一行自由文本（TUI 用，例如要求输入 DELETE 的二次确认）。

        ``prompt`` 先原样写出（可含换行），随后走 ``input()`` —— TUI 在命令执行
        期间并不处于 raw mode，输入框和表单用的也是同一机制。
        """
        if prompt:
            sys.stdout.write(str(prompt))
            sys.stdout.flush()
        try:
            return input()
        except (EOFError, KeyboardInterrupt):
            sys.stdout.write("\n")
            sys.stdout.flush()
            return ""

    # ------------------------------------------------------------ 分页
    def _rows(self) -> int:
        try:
            import shutil

            return max(6, shutil.get_terminal_size().lines)
        except Exception:  # noqa: BLE001
            return 24

    def _should_page(self, text: str) -> bool:
        try:
            interactive = sys.stdout.isatty() and sys.stdin.isatty()
        except Exception:  # noqa: BLE001
            interactive = False
        return interactive and len(str(text).splitlines()) > (self._rows() - 4)

    def _page(self, text: str) -> None:
        from .pager import Pager

        Pager(text, title="output", height=self._rows()).run()


    # ---------------------------------------------------------------- 循环
    def loop(
        self,
        handle: Callable[[str], None],
        *,
        clear_first: bool = True,
        shell: bool = False,
        first_command: str = "",
    ) -> None:
        """命令循环。

        ``shell=True``：**行式 shell 模式**——顶栏/横幅只在启动时画一次，
        之后每条命令的输出就往下滚，不再整屏重画。这才是正常命令行的手感；
        以前默认每执行一条命令就 ``CLEAR`` 重画顶栏+body+底栏，看起来像第一行
        被「锁」住了。
        """
        if self.alt_screen:
            sys.stdout.write(ALT_ON)
        try:
            if shell:
                self._shell_draw(first_command)
            else:
                self.draw(show_banner=True)
            while True:
                line = self.ask()
                if line is None:
                    return
                line = line.replace("\ufeff", "").strip()
                if not line:
                    if not shell:
                        self.draw()
                    continue
                if line.lower() in ("quit", "exit", "q"):
                    return
                result = handle(line)
                text = result if isinstance(result, str) and result else ""
                if text and self.page_long and self._should_page(text):
                    self._page(text)
                    text = ""
                if shell:
                    # 不重画：只把本条命令的输出追加到屏幕，然后回到提示符。
                    if text:
                        sys.stdout.write(self._c(YELLOW, text) + "\n")
                        sys.stdout.flush()
                    continue
                self._override = text or None
                self.draw()
        finally:
            if self.alt_screen:
                sys.stdout.write(ALT_OFF)
                sys.stdout.flush()

    def _shell_draw(self, first_command: str = "") -> None:
        """行式 shell 的首次画面：顶栏/横幅只画一次，随后自动执行首条命令。"""
        if self.clear:
            sys.stdout.write(CLEAR)
        head = ""
        try:
            head = str(self.header() or "")
        except Exception:  # noqa: BLE001
            pass
        if head:
            sys.stdout.write(self._c(BOLD + WHITE, head) + "\n")
        if self.banner and not self._banner_shown:
            sys.stdout.write("\n" + self._c(WHITE, self.banner.strip("\n")) + "\n\n")
            self._banner_shown = True
        if first_command:
            sys.stdout.write(self._c(WHITE, self.prompt + first_command) + "\n")
        try:
            content = str(self.body() or "")
        except Exception as exc:  # noqa: BLE001
            content = "view error: %s: %s" % (type(exc).__name__, str(exc)[:200])
        if content:
            sys.stdout.write(self._c(YELLOW, content) + "\n")
        if self.footer is not None:
            try:
                foot = str(self.footer() or "")
            except Exception:  # noqa: BLE001
                foot = ""
            if foot:
                sys.stdout.write(self._c(DIM, foot) + "\n")
        sys.stdout.flush()

    def live(self, body: Callable[[], str], seconds: float = 1.0, until: int = 0) -> None:
        """实时重画内容区，直到 Ctrl-C（或达到 until 次）。"""
        import time

        ticks = 0
        try:
            while True:
                if self.clear:
                    sys.stdout.write(CLEAR)
                sys.stdout.write(self._c(BOLD + WHITE, str(self.header() or "")) + "\n")
                sys.stdout.write(self._c(YELLOW, str(body() or "")) + "\n")
                if self.footer is not None:
                    sys.stdout.write(self._c(DIM, str(self.footer() or "")) + "\n")
                sys.stdout.write(self._c(DIM, "[Ctrl-C 返回命令]") + "\n")
                sys.stdout.flush()
                ticks += 1
                if until and ticks >= until:
                    return
                time.sleep(max(0.3, seconds))
        except KeyboardInterrupt:
            sys.stdout.write("\n")
            sys.stdout.flush()