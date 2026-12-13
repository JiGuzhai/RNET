"""交互式 shell 会话工具:``shell_open`` / ``shell_send`` / ``shell_close``。

对应 norma ``tool/shell_tools.go`` + ``tool/shell_session.go``。ARTEX 在 agent 的
``interactive_shell`` 开启时把 5 个 ``shell_*`` 工具注入,并把这段能力提示追加到
Bash 描述;本文件实现全部 5 个:``shell_open`` / ``shell_send`` / ``shell_read`` /
``shell_close`` / ``shell_list``。

## 终端后端(PTY 优先,管道回退)

``pty_supported()`` 为真时优先真 PTY:

- **Windows**:``pywinpty``(ConPTY 后端)起 ``cmd.exe /c <临时 bat>``,读写在
  ConPTY 主端上;窗口大小由 spawn 的 ``dimensions=(rows, cols)`` 决定;
- **POSIX**:标准库 ``pty.fork()``,slave 端给子进程,父进程读写 master,
  ``TIOCSWINSZ`` 设置行列;
- 真 PTY 让 ``vim`` / ``htop`` / curses 等全屏程序正常工作,输出里的 ANSI
  序列由 ``vt_screen.Screen`` 渲染成 ``view="screen"`` 的整屏快照。

PTY 不可用(依赖缺失/旧系统/``AGENT_CORE_DISABLE_SHELL_PTY=1``)时**自动回退**
到原来的 ``subprocess.Popen`` 管道模式:``cmd.exe`` / ``python -i`` / 简单 REPL
仍可用(交互程序能看到 stdin,不会像 Bash 一样卡住),但不是真 TTY,全屏 TUI
无法正常工作;``view="screen"`` 同样由 vt 模拟渲染。``shell_open``/``shell_list``
返回 ``tty`` 字段标明本次会话实际使用的后端。

## 进程管理

每个会话是一个常驻 ``subprocess.Popen``:

- reader 线程用 ``stream.read(32768)`` 持续读 stdout+stderr,写入 256 KiB 环形
  滚动缓冲(只保留尾部,避免长跑会话吃内存);
- 首次 ``view="screen"`` 读取时按 Go 的 vt10x 语义**惰性**创建 ``Screen``
  (行/列取自 ``shell_open`` 的 ``rows``/``cols``,默认 24x80)并回放当前缓冲;
  之后由 reader 线程增量喂入,与 Go 的 ``ptySession.screen()`` 一致;
- 关闭时复用 ``kernel.tools.shell._kill_process_tree``:Windows ``taskkill /F /T``,
  POSIX ``killpg`` —— 保证子进程/孙进程整棵树死掉,不留孤儿;
- 会话按 ``(server, task_id)`` 存在模块级 Manager 里;``shell_close`` 精确删除。
"""

from __future__ import annotations

import codecs
import json
import logging
import os
import re
import subprocess
import tempfile
import threading
import time
import uuid
from typing import Any

from ..kernel.tools.custom import CustomTool
from ..kernel.tools.shell import _IS_WINDOWS, _kill_process_tree
from ..kernel.types import ToolResult
from .vt_screen import DEFAULT_COLS, DEFAULT_ROWS, Screen

log = logging.getLogger(__name__)

#: 每个会话保留的滚动输出上限(字节)。对应 Go 的 sessRingCap。
SESSION_BUFFER_BYTES = 256 << 10
#: 默认静默判定阈值(毫秒)。对应 sessDefQuietMs。
DEFAULT_QUIET_MS = 8000
#: 默认启动宽限(毫秒)。
DEFAULT_STARTUP_GRACE_MS = 15000
#: shell_send 默认硬超时(毫秒)。
DEFAULT_WAIT_TIMEOUT_MS = 120000
#: 读块大小(字节)。
READ_CHUNK_BYTES = 32768

_VALID_MODES = ("interactive", "hands-free", "dispatch", "monitor")

#: 具名键 -> 原始字节(对应 norma 的 keyToBytes)。
_KEY_BYTES: dict[str, bytes] = {
    "enter": b"\r",
    "return": b"\r",
    "tab": b"\t",
    "esc": b"\x1b",
    "escape": b"\x1b",
    "backspace": b"\x08",
    "delete": b"\x1b[3~",
    "up": b"\x1b[A",
    "down": b"\x1b[B",
    "right": b"\x1b[C",
    "left": b"\x1b[D",
    "home": b"\x1b[H",
    "end": b"\x1b[F",
    "pageup": b"\x1b[5~",
    "pagedown": b"\x1b[6~",
    "ctrl+a": b"\x01",
    "ctrl+b": b"\x02",
    "ctrl+c": b"\x03",
    "ctrl+d": b"\x04",
    "ctrl+e": b"\x05",
    "ctrl+f": b"\x06",
    "ctrl+g": b"\x07",
    "ctrl+h": b"\x08",
    "ctrl+k": b"\x0b",
    "ctrl+l": b"\x0c",
    "ctrl+n": b"\x0e",
    "ctrl+o": b"\x0f",
    "ctrl+p": b"\x10",
    "ctrl+q": b"\x11",
    "ctrl+r": b"\x12",
    "ctrl+s": b"\x13",
    "ctrl+t": b"\x14",
    "ctrl+u": b"\x15",
    "ctrl+v": b"\x16",
    "ctrl+w": b"\x17",
    "ctrl+x": b"\x18",
    "ctrl+y": b"\x19",
    "ctrl+z": b"\x1a",
}


# ---------------------------------------------------------------- PTY 支持
#: ``pty_supported()`` 的探测结果缓存(探测一次,进程内复用)。
_PTY_CACHE: dict[str, bool] = {}

#: 关掉 PTY 的 kill-switch(测试/排障用):设 ``1/true/yes/on`` 强制走管道。
_PTY_DISABLE_ENV = "AGENT_CORE_DISABLE_SHELL_PTY"


def _pty_disabled_by_env() -> bool:
    value = str(os.environ.get(_PTY_DISABLE_ENV) or "").strip().lower()
    return value in ("1", "true", "yes", "on")


def pty_supported() -> bool:
    """当前平台是否有可用的真 PTY(Windows: ConPTY/pywinpty;POSIX: pty.fork)。

    结果缓存;``AGENT_CORE_DISABLE_SHELL_PTY=1`` 可强制禁用(用于回归管道模式)。
    Windows 不只是 ``import winpty`` —— 真的 spawn 一个 ``cmd.exe /c exit 0``
    探针,失败(旧系统/依赖缺失/权限)就返回 False,由调用方回退管道。
    """
    if _pty_disabled_by_env():
        return False
    cached = _PTY_CACHE.get("value")
    if cached is not None:
        return cached
    supported = False
    try:
        if _IS_WINDOWS:
            import winpty  # type: ignore[import-not-found]

            probe = winpty.PtyProcess.spawn(
                ["cmd.exe", "/c", "exit", "0"], dimensions=(10, 40)
            )
            deadline = time.monotonic() + 5.0
            while probe.isalive() and time.monotonic() < deadline:
                time.sleep(0.02)
            supported = True
            try:
                probe.terminate(force=True)
                probe.close()
            except Exception:  # noqa: BLE001
                pass
        else:
            import pty

            supported = hasattr(pty, "fork")
    except Exception as exc:  # noqa: BLE001 - 平台/依赖不满足:回退管道
        log.info("[shell] PTY 不可用，回退管道模式: %s", exc)
        supported = False
    _PTY_CACHE["value"] = supported
    return supported


def _set_window_size(fd: int, rows: int, cols: int) -> None:
    """设置 PTY 窗口大小(``TIOCSWINSZ``)。POSIX 专用;Windows 下调用会抛错。"""
    import fcntl
    import struct
    import termios

    packed = struct.pack(
        "HHHH", max(1, int(rows)), max(1, int(cols)), 0, 0
    )
    fcntl.ioctl(fd, termios.TIOCSWINSZ, packed)


class _PipeIO:
    """现有管道后端(stdin/stdout)。``tty`` 为 False。"""

    tty = False

    def __init__(self, proc: subprocess.Popen[bytes]) -> None:
        self.proc = proc

    def read(self) -> bytes:
        stream = self.proc.stdout
        if stream is None:
            raise EOFError
        chunk = stream.read(READ_CHUNK_BYTES)
        if not chunk:
            raise EOFError
        return chunk

    def write(self, data: bytes) -> None:
        if self.proc.stdin is None:
            raise OSError("stdin 已关闭")
        self.proc.stdin.write(data)
        self.proc.stdin.flush()

    def running(self) -> bool:
        return self.proc.poll() is None

    def exit_code(self) -> int | None:
        if self.proc.poll() is None:
            return None
        return int(self.proc.returncode or 0)

    def kill(self) -> None:
        _kill_process_tree(self.proc)

    def close(self) -> None:
        for stream in (self.proc.stdin, self.proc.stdout, self.proc.stderr):
            try:
                if stream is not None:
                    stream.close()
            except Exception:  # noqa: BLE001
                pass


class _WinPtyProcess:
    """把 pywinpty 的进程对象包成 ``Popen`` 形状(``poll``/``pid``)。"""

    def __init__(self, process: Any) -> None:
        self._process = process
        self._returncode: int | None = None

    @property
    def pid(self) -> int:
        try:
            return int(self._process.pid)
        except Exception:  # noqa: BLE001
            return 0

    def poll(self) -> int | None:
        if self._returncode is not None:
            return self._returncode
        try:
            alive = bool(self._process.isalive())
        except Exception:  # noqa: BLE001
            alive = False
        if alive:
            return None
        self._returncode = int(getattr(self._process, "exitstatus", 0) or 0)
        return self._returncode


class _WinPtyIO:
    """Windows ConPTY 后端(pywinpty)。``tty=True``。"""

    tty = True

    def __init__(self, process: Any) -> None:
        self.process = process

    def read(self) -> bytes:
        try:
            chunk = self.process.read(READ_CHUNK_BYTES)
        except EOFError:
            raise
        if chunk is None:
            raise EOFError
        if isinstance(chunk, (bytes, bytearray)):
            return bytes(chunk)
        return str(chunk).encode("utf-8", "replace")

    def write(self, data: bytes) -> None:
        self.process.write(data.decode("utf-8", "replace"))

    def running(self) -> bool:
        try:
            return bool(self.process.isalive())
        except Exception:  # noqa: BLE001
            return False

    def exit_code(self) -> int | None:
        if self.running():
            return None
        try:
            return int(getattr(self.process, "exitstatus", 0) or 0)
        except Exception:  # noqa: BLE001
            return None

    def kill(self) -> None:
        pid = 0
        try:
            pid = int(self.process.pid)
        except Exception:  # noqa: BLE001
            pid = 0
        if pid:
            try:
                subprocess.run(
                    ["taskkill", "/F", "/T", "/PID", str(pid)],
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                    timeout=10,
                    check=False,
                )
            except Exception:  # noqa: BLE001
                pass
        try:
            self.process.terminate(force=True)
        except Exception:  # noqa: BLE001
            pass

    def close(self) -> None:
        try:
            self.process.close()
        except Exception:  # noqa: BLE001
            pass


class _PosixPtyProcess:
    """``pty.fork`` 子进程的 Popen 形状适配(``poll`` 用 ``waitpid(WNOHANG)``)。"""

    def __init__(self, pid: int) -> None:
        self.pid = int(pid)
        self.returncode: int | None = None

    def poll(self) -> int | None:
        if self.returncode is not None:
            return self.returncode
        try:
            pid, status = os.waitpid(self.pid, os.WNOHANG)
        except ChildProcessError:
            self.returncode = 0
            return self.returncode
        if pid == 0:
            return None
        if hasattr(os, "waitstatus_to_exitcode"):
            self.returncode = int(os.waitstatus_to_exitcode(status))
        else:  # pragma: no cover - 老 Python 兜底
            self.returncode = int(status >> 8)
        return self.returncode


class _PosixPtyIO:
    """POSIX 真 PTY 后端(``pty.fork`` + master fd 读写)。``tty=True``。"""

    tty = True

    def __init__(self, proc: _PosixPtyProcess, master_fd: int) -> None:
        self.proc = proc
        self.master_fd = int(master_fd)

    def read(self) -> bytes:
        try:
            chunk = os.read(self.master_fd, READ_CHUNK_BYTES)
        except OSError as exc:
            raise EOFError() from exc
        if not chunk:
            raise EOFError
        return chunk

    def write(self, data: bytes) -> None:
        os.write(self.master_fd, data)

    def running(self) -> bool:
        return self.proc.poll() is None

    def exit_code(self) -> int | None:
        return self.proc.poll()

    def kill(self) -> None:
        import signal

        try:
            os.killpg(os.getpgid(self.proc.pid), signal.SIGKILL)
        except OSError:
            try:
                os.kill(self.proc.pid, signal.SIGKILL)
            except OSError:
                pass

    def close(self) -> None:
        try:
            os.close(self.master_fd)
        except OSError:
            pass


def _spawn_windows_pty(
    command: str,
    *,
    workdir: str,
    env: dict[str, str],
    rows: int,
    cols: int,
) -> tuple[_WinPtyProcess, _WinPtyIO, str]:
    """用 pywinpty/ConPTY 起一个真终端进程,返回 (proc, io, 临时 bat 路径)。"""
    import winpty  # type: ignore[import-not-found]

    temp_dir = tempfile.gettempdir()
    bat_path = ""
    try:
        handle, bat_path = tempfile.mkstemp(
            prefix="rnet-shell-", suffix=".bat", dir=temp_dir
        )
        os.close(handle)
        with open(bat_path, "w", encoding="utf-8", newline="\r\n") as sink:
            sink.write("@echo off\r\n")
            sink.write(command)
            sink.write("\r\n")
    except OSError:
        bat_path = ""
    comspec = os.environ.get("COMSPEC", "cmd.exe")
    if bat_path:
        argv = [comspec, "/c", bat_path]
    else:
        argv = [comspec, "/c", command]
    process = winpty.PtyProcess.spawn(
        argv,
        cwd=workdir or None,
        env=dict(env),
        dimensions=(max(1, int(rows)), max(1, int(cols))),
    )
    return _WinPtyProcess(process), _WinPtyIO(process), bat_path


def _spawn_posix_pty(
    command: str,
    *,
    workdir: str,
    env: dict[str, str],
    rows: int,
    cols: int,
) -> tuple[_PosixPtyProcess, _PosixPtyIO]:
    """用标准库 ``pty.fork`` 起一个真终端进程(master fd 归父进程)。"""
    if _IS_WINDOWS:  # pragma: no cover - Windows 分支由调用方排除
        raise RuntimeError("PTY 仅 POSIX 支持")
    import pty

    pid, master_fd = pty.fork()
    if pid == 0:  # pragma: no cover - 子进程里执行
        try:
            if workdir:
                os.chdir(workdir)
            shell = "/bin/sh"
            os.execvpe(shell, [shell, "-c", command], dict(env))
        except Exception:  # noqa: BLE001
            os._exit(127)
    proc = _PosixPtyProcess(pid)
    try:
        _set_window_size(master_fd, rows, cols)
    except Exception:  # noqa: BLE001
        pass
    return proc, _PosixPtyIO(proc, master_fd)

def interactive_shell_disabled() -> bool:
    """全局 kill-switch。对应 Go ``InteractiveShellDisabled``。"""
    value = str(os.environ.get("AGENT_CORE_DISABLE_INTERACTIVE_SHELL") or "").strip().lower()
    return value in ("1", "true", "yes", "on")


def _decode(data: bytes) -> str:
    return data.decode("utf-8", "replace")


def _json_result(payload: dict[str, Any]) -> ToolResult:
    return ToolResult.ok(json.dumps(payload, ensure_ascii=False))


class ShellSession:
    """一个持久交互式进程 + 滚动输出缓冲。"""

    def __init__(
        self,
        session_id: str,
        proc: subprocess.Popen[bytes],
        *,
        command: str,
        mode: str,
        prompt: re.Pattern[str] | None,
        rows: int = DEFAULT_ROWS,
        cols: int = DEFAULT_COLS,
        io: Any | None = None,
        tmp_path: str = "",
    ) -> None:
        self.id = session_id
        self.proc = proc
        self._io = io if io is not None else _PipeIO(proc)
        #: 是否真 PTY(False=管道回退);shell_open/shell_list 会带上。
        self.tty = bool(getattr(self._io, "tty", False))
        #: Windows ConPTY 的临时 bat 路径(关闭时删除)。
        self._tmp_path = str(tmp_path or "")
        self.command = command
        self.mode = mode
        self.prompt = prompt
        rows_value = int(rows or 0)
        cols_value = int(cols or 0)
        #: vt 屏幕尺寸:``shell_open`` 的 rows/cols,默认 24x80(Go 的 sessDefRows/Cols)。
        self.rows = rows_value if rows_value > 0 else DEFAULT_ROWS
        self.cols = cols_value if cols_value > 0 else DEFAULT_COLS
        self._lock = threading.Lock()
        #: 惰性创建的 vt 屏幕(首次 view=screen 时创建并回放缓冲)。
        self._screen: Screen | None = None
        self._screen_decoder = codecs.getincrementaldecoder("utf-8")("replace")
        self._buffer = bytearray()
        self._total = 0
        self._last_output = time.monotonic()
        self._closed = False
        #: shell_read 的会话内已读游标(绝对字节位置)。
        self._read_cursor = 0
        self._reader = threading.Thread(
            target=self._read_loop, name=f"shell-reader-{session_id}", daemon=True
        )
        self._reader.start()

    # ------------------------------------------------------------ 输出缓冲
    def _append(self, chunk: bytes) -> None:
        if not chunk:
            return
        with self._lock:
            self._buffer.extend(chunk)
            self._total += len(chunk)
            if len(self._buffer) > SESSION_BUFFER_BYTES:
                del self._buffer[: len(self._buffer) - SESSION_BUFFER_BYTES]
            self._last_output = time.monotonic()
            if self._screen is not None:
                try:
                    self._screen.feed(self._screen_decoder.decode(chunk))
                except Exception:  # noqa: BLE001 - 屏幕只是辅助视图,不能拖垮 reader
                    pass

    def _read_loop(self) -> None:
        while not self._closed:
            try:
                chunk = self._io.read()
            except EOFError:
                break
            except (OSError, ValueError):
                break
            except Exception:  # noqa: BLE001 - 进程被杀/句柄关闭
                break
            if not chunk:
                if not self._io.running():
                    break
                time.sleep(0.01)
                continue
            self._append(chunk)

    def snapshot(self) -> tuple[int, int, float]:
        with self._lock:
            return self._total, len(self._buffer), self._last_output

    def screen_snapshot(self) -> tuple[str, int, int, int, int]:
        """渲染整屏 vt 快照,返回 ``(grid, rows, cols, cursor_row, cursor_col)``。

        首次调用按 Go 的 ``ptySession.screen()`` 语义惰性创建模拟器并把当前
        滚动缓冲整体回放进去;之后由 reader 线程增量喂入。
        """
        with self._lock:
            if self._screen is None:
                self._screen = Screen(rows=self.rows, cols=self.cols)
                self._screen.feed(bytes(self._buffer))
            grid = self._screen.render()
            return (
                grid,
                self._screen.rows,
                self._screen.cols,
                self._screen.cursor_row,
                self._screen.cursor_col,
            )

    def read_since(self, cursor: int, max_bytes: int = 0) -> tuple[str, int]:
        """返回 ``cursor`` 之后新增的输出;游标按实际返回推进(前向截断)。"""
        with self._lock:
            start = self._total - len(self._buffer)
            if cursor >= self._total:
                return "", self._total
            from_pos = max(int(cursor), start)
            offset = from_pos - start
            data = bytes(self._buffer[offset:])
            if max_bytes and len(data) > max_bytes:
                data = data[:max_bytes]
                from_pos += len(data)
            else:
                from_pos = self._total
            return _decode(data), from_pos

    def read_cursor(self) -> int:
        with self._lock:
            return self._read_cursor

    def set_read_cursor(self, cursor: int) -> None:
        with self._lock:
            self._read_cursor = max(0, int(cursor))

    def read_page(
        self,
        *,
        since_cursor: int | None = None,
        max_lines: int = 200,
        max_bytes: int = 8192,
        drain: bool = False,
    ) -> tuple[str, int, bool]:
        """从 ``since_cursor``(缺省用会话内游标)增量读,并推进游标。

        返回 ``(output, cursor, omitted)``;``omitted`` 表示还有更多输出
        (被 ``max_lines`` / ``max_bytes`` 截断,或旧数据已滚出环形缓冲)。
        """
        with self._lock:
            cursor = self._read_cursor if since_cursor is None else max(0, int(since_cursor))
            start = self._total - len(self._buffer)
            if cursor >= self._total:
                self._read_cursor = self._total
                return "", self._total, False
            from_pos = max(cursor, start)
            offset = from_pos - start
            data = bytes(self._buffer[offset:])
            if not drain and max_bytes > 0 and len(data) > max_bytes:
                data = data[:max_bytes]
            text = _decode(data)
            if not drain and max_lines > 0:
                lines = text.splitlines(keepends=True)
                if len(lines) > max_lines:
                    text = "".join(lines[:max_lines])
                    data = text.encode("utf-8")
            new_cursor = from_pos + len(data)
            omitted = new_cursor < self._total or from_pos > cursor
            self._read_cursor = new_cursor
            return text, new_cursor, omitted

    def running(self) -> bool:
        return not self._closed and bool(self._io.running())

    def exit_code(self) -> int | None:
        code = self._io.exit_code()
        return int(code) if code is not None else None

    def write(self, data: bytes) -> None:
        """向会话写输入(管道 / PTY master 统一入口)。"""
        self._io.write(data)

    def kill(self) -> None:
        if self._closed:
            return
        self._closed = True
        try:
            self._io.kill()
        except Exception:  # noqa: BLE001
            pass
        try:
            self._reader.join(timeout=2.0)
        except Exception:  # noqa: BLE001
            pass
        try:
            self._io.close()
        except Exception:  # noqa: BLE001
            pass
        if self._tmp_path:
            try:
                os.remove(self._tmp_path)
            except OSError:
                pass
            self._tmp_path = ""


class ShellManager:
    """某次 server/task 会话下的 shell 会话集合。"""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._sessions: dict[str, ShellSession] = {}
        self._seq = 0

    def open(
        self,
        command: str,
        *,
        workdir: str,
        mode: str,
        prompt: re.Pattern[str] | None,
        env: dict[str, str] | None = None,
        rows: int = 0,
        cols: int = 0,
    ) -> ShellSession:
        popen_env = dict(os.environ)
        if env:
            popen_env.update(env)
        popen_env.setdefault("PYTHONIOENCODING", "utf-8")
        rows_value = int(rows or 0) or DEFAULT_ROWS
        cols_value = int(cols or 0) or DEFAULT_COLS
        io: Any | None = None
        proc: Any = None
        tmp_path = ""
        if pty_supported():
            try:
                if _IS_WINDOWS:
                    proc, io, tmp_path = _spawn_windows_pty(
                        command,
                        workdir=workdir,
                        env=popen_env,
                        rows=rows_value,
                        cols=cols_value,
                    )
                else:
                    proc, io = _spawn_posix_pty(
                        command,
                        workdir=workdir,
                        env=popen_env,
                        rows=rows_value,
                        cols=cols_value,
                    )
            except Exception as exc:  # noqa: BLE001 - PTY 失败回退管道,不打断会话
                log.warning("[shell] PTY 启动失败，回退管道模式: %s", exc)
                io = None
                proc = None
                tmp_path = ""
        if io is None:
            creationflags = 0
            if _IS_WINDOWS:
                creationflags = getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0)
            proc = subprocess.Popen(  # noqa: S602 - 交互式命令由 agent 明确提供
                command,
                shell=True,
                cwd=workdir or None,
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                bufsize=0,
                env=popen_env,
                creationflags=creationflags,
            )
            io = _PipeIO(proc)
        with self._lock:
            self._seq += 1
            session_id = f"sh_{self._seq}_{uuid.uuid4().hex[:6]}"
        session = ShellSession(
            session_id,
            proc,
            command=command,
            mode=mode,
            prompt=prompt,
            rows=rows_value,
            cols=cols_value,
            io=io,
            tmp_path=tmp_path,
        )
        with self._lock:
            self._sessions[session_id] = session
        return session

    def get(self, session_id: str) -> ShellSession | None:
        with self._lock:
            return self._sessions.get(str(session_id or ""))

    def remove(self, session_id: str) -> ShellSession | None:
        with self._lock:
            return self._sessions.pop(str(session_id or ""), None)

    def snapshots(self) -> list[dict[str, Any]]:
        """shell_list 的返回:所有会话的 id/state/command/mode/idle_ms。"""
        with self._lock:
            sessions = list(self._sessions.values())
        out: list[dict[str, Any]] = []
        for session in sessions:
            _total, _size, last_output = session.snapshot()
            out.append(
                {
                    "session_id": session.id,
                    "command": session.command,
                    "state": "running" if session.running() else "exited",
                    "mode": session.mode,
                    "tty": session.tty,
                    "idle_ms": int(max(0.0, time.monotonic() - last_output) * 1000),
                }
            )
        return out

    def close_all(self) -> None:
        with self._lock:
            sessions = list(self._sessions.values())
            self._sessions.clear()
        for session in sessions:
            session.kill()


_MANAGERS: dict[tuple[int, int], ShellManager] = {}
_MANAGERS_LOCK = threading.Lock()


def _manager_for(server: Any, task_id: int) -> ShellManager:
    key = (id(server) if server is not None else 0, int(task_id or 0))
    with _MANAGERS_LOCK:
        manager = _MANAGERS.get(key)
        if manager is None:
            manager = ShellManager()
            _MANAGERS[key] = manager
        return manager


def close_shell_sessions(server: Any, task_id: int) -> None:
    """任务结束/测试清理时调用:关掉该 server/task 的全部会话。"""
    key = (id(server) if server is not None else 0, int(task_id or 0))
    with _MANAGERS_LOCK:
        manager = _MANAGERS.pop(key, None)
    if manager is not None:
        manager.close_all()


# ---------------------------------------------------------------- 等待完成
def _wait_complete(
    session: ShellSession,
    *,
    start_cursor: int,
    quiet_ms: int,
    grace_ms: int,
    timeout_ms: int,
    prompt: re.Pattern[str] | None,
) -> str:
    """等待输出静默 / 提示符命中 / 进程退出 / 超时,返回原因。"""
    started = time.monotonic()
    quiet = max(0, int(quiet_ms)) / 1000.0
    grace = max(0, int(grace_ms)) / 1000.0
    timeout = max(1, int(timeout_ms)) / 1000.0
    first_limit = max(quiet, grace)
    while True:
        now = time.monotonic()
        total, _size, last_output = session.snapshot()
        if total > start_cursor:
            tail, _ = session.read_since(max(0, total - 4096))
            if prompt is not None and prompt.search(tail):
                return "prompt"
            if now - last_output >= first_limit:
                return "quiet"
        if not session.running():
            return "exit"
        elapsed = now - started
        if elapsed >= timeout:
            return "timeout"
        first_limit = quiet if elapsed >= grace else first_limit
        time.sleep(0.05)


def _parse_int(value: Any, default: int) -> int:
    try:
        parsed = int(value)
    except (TypeError, ValueError):
        return default
    return parsed if parsed > 0 else default


def _key_bytes(name: str) -> bytes | None:
    return _KEY_BYTES.get(str(name or "").strip().lower())


def _hex_bytes(values: Any) -> bytes:
    out = bytearray()
    for raw in values or []:
        text = str(raw or "").strip().lower()
        if text.startswith("0x"):
            text = text[2:]
        try:
            out.extend(bytes.fromhex(text))
        except ValueError:
            continue
    return bytes(out)


# ---------------------------------------------------------------- 工具
def shell_session_tools(server: Any, task_id: int) -> list[CustomTool]:
    """构造 ``shell_open`` / ``shell_send`` / ``shell_close`` 三个工具。"""
    manager = _manager_for(server, task_id)

    def _open(payload: dict[str, Any], workdir: str) -> ToolResult:
        if interactive_shell_disabled():
            return ToolResult.fail(
                "交互式 shell 已被全局停用(AGENT_CORE_DISABLE_INTERACTIVE_SHELL)"
            )
        command = str(payload.get("command") or "").strip()
        if not command:
            return ToolResult.fail("command 必填")
        mode = str(payload.get("mode") or "").strip() or "hands-free"
        if mode not in _VALID_MODES:
            return ToolResult.fail("mode 需为 interactive | hands-free | dispatch | monitor")
        prompt: re.Pattern[str] | None = None
        raw_prompt = str(payload.get("prompt_regex") or "").strip()
        if raw_prompt:
            try:
                prompt = re.compile(raw_prompt)
            except re.error as exc:
                return ToolResult.fail(f"prompt_regex 无效: {exc}")
        if mode == "monitor" and not payload.get("watch"):
            return ToolResult.fail("monitor 模式必须给 watch(要盯的关键词/正则)")
        rows = _parse_int(payload.get("rows"), DEFAULT_ROWS)
        cols = _parse_int(payload.get("cols"), DEFAULT_COLS)
        try:
            session = manager.open(
                command,
                workdir=workdir,
                mode=mode,
                prompt=prompt,
                rows=rows,
                cols=cols,
            )
        except Exception as exc:  # noqa: BLE001
            return ToolResult.fail(f"开启会话失败: {exc}")
        result: dict[str, Any] = {
            "session_id": session.id,
            "state": "running",
            "mode": mode,
            "tty": session.tty,
        }
        quiet_ms = _parse_int(payload.get("quiet_ms"), DEFAULT_QUIET_MS)
        grace_ms = _parse_int(payload.get("startup_grace_ms"), DEFAULT_STARTUP_GRACE_MS)
        if mode == "interactive":
            done_by = _wait_complete(
                session,
                start_cursor=0,
                quiet_ms=quiet_ms,
                grace_ms=grace_ms,
                timeout_ms=DEFAULT_WAIT_TIMEOUT_MS,
                prompt=prompt,
            )
            output, cursor = session.read_since(0, 64 << 10)
            result.update(
                done_by=done_by,
                output=output,
                cursor=cursor,
                running=session.running(),
            )
        elif mode == "dispatch":
            result["dispatched"] = True
        elif mode == "monitor":
            result["monitoring"] = len(payload.get("watch") or [])
        return _json_result(result)

    def _send(payload: dict[str, Any], workdir: str) -> ToolResult:
        session = manager.get(str(payload.get("session_id") or ""))
        if session is None:
            return ToolResult.fail("会话不存在: " + str(payload.get("session_id") or ""))
        if not session.running():
            return ToolResult.fail("会话已结束，用 shell_close 或重新 shell_open")
        before, _size, _last = session.snapshot()
        chunks: list[bytes] = []
        text = str(payload.get("text") or "")
        if text:
            chunks.append(text.encode("utf-8"))
        if payload.get("submit"):
            chunks.append(b"\r\n")
        for name in payload.get("keys") or []:
            key = _key_bytes(str(name))
            if key is None:
                return ToolResult.fail("未知按键: " + str(name))
            chunks.append(key)
        if payload.get("hex"):
            chunks.append(_hex_bytes(payload.get("hex")))
        paste = str(payload.get("paste") or "")
        if paste:
            chunks.append(b"\x1b[200~" + paste.encode("utf-8") + b"\x1b[201~")
        data = b"".join(chunks)
        if not data:
            return ToolResult.fail("没有可发送的输入(text/submit/keys/hex/paste 至少给一个)")
        try:
            session.write(data)
        except Exception as exc:  # noqa: BLE001
            return ToolResult.fail(f"写入失败: {exc}")
        wait = payload.get("wait")
        if wait is False:
            return _json_result(
                {"session_id": session.id, "sent": len(data), "running": session.running()}
            )
        prompt = session.prompt
        raw_prompt = str(payload.get("prompt_regex") or "").strip()
        if raw_prompt:
            try:
                prompt = re.compile(raw_prompt)
            except re.error:
                pass
        quiet_ms = _parse_int(payload.get("quiet_ms"), DEFAULT_QUIET_MS)
        timeout_ms = _parse_int(payload.get("timeout_ms"), DEFAULT_WAIT_TIMEOUT_MS)
        done_by = _wait_complete(
            session,
            start_cursor=before,
            quiet_ms=quiet_ms,
            grace_ms=0,
            timeout_ms=timeout_ms,
            prompt=prompt,
        )
        output, cursor = session.read_since(before, 64 << 10)
        result: dict[str, Any] = {
            "session_id": session.id,
            "output": output,
            "done_by": done_by,
            "cursor": cursor,
            "running": session.running(),
        }
        exit_code = session.exit_code()
        if exit_code is not None:
            result["exit_code"] = exit_code
        return _json_result(result)

    def _close(payload: dict[str, Any], workdir: str) -> ToolResult:
        session = manager.remove(str(payload.get("session_id") or ""))
        if session is None:
            return ToolResult.fail("会话不存在: " + str(payload.get("session_id") or ""))
        exit_code = session.exit_code()
        session.kill()
        return _json_result(
            {"closed": session.id, "exit_code": exit_code if exit_code is not None else None}
        )

    def _read(payload: dict[str, Any], workdir: str) -> ToolResult:
        session = manager.get(str(payload.get("session_id") or ""))
        if session is None:
            return ToolResult.fail("会话不存在: " + str(payload.get("session_id") or ""))
        view = str(payload.get("view") or "").strip() or "stream"
        if view == "screen":
            grid, rows, cols, cur_row, cur_col = session.screen_snapshot()
            return _json_result(
                {
                    "view": "screen",
                    "screen": grid,
                    "rows": rows,
                    "cols": cols,
                    "cursor": {"row": cur_row, "col": cur_col},
                    "running": session.running(),
                }
            )
        since = payload.get("since_cursor")
        since_cursor = None
        if since is not None and not isinstance(since, bool):
            try:
                since_cursor = int(since)
            except (TypeError, ValueError):
                since_cursor = None
        max_lines = _parse_int(payload.get("max_lines"), 200)
        max_bytes = _parse_int(payload.get("max_bytes"), 8192)
        output, cursor, omitted = session.read_page(
            since_cursor=since_cursor,
            max_lines=max_lines,
            max_bytes=max_bytes,
            drain=bool(payload.get("drain")),
        )
        result: dict[str, Any] = {
            "view": "stream",
            "output": output,
            "cursor": cursor,
            "running": session.running(),
            "omitted": omitted,
        }
        exit_code = session.exit_code()
        if exit_code is not None:
            result["exit_code"] = exit_code
        return _json_result(result)

    def _list(payload: dict[str, Any], workdir: str) -> ToolResult:
        return _json_result({"sessions": manager.snapshots()})

    return [
        CustomTool(
            name="shell_open",
            description=(
                "开一个持久 PTY 交互会话运行【交互式/需真 TTY 的程序】(msfconsole/ssh 交互/mysql、python 等 REPL/密码提示/nc 会话)，返回 session_id。**一次性、非交互命令用 Bash**。mode: interactive=阻塞到首个提示符/静默再返回启动输出; hands-free(默认)=立即返回, 之后用 shell_read 轮询; dispatch=立即返回, 完成时发通知; monitor=立即返回, 后台盯 watch 关键词命中即发通知(会话不结束, 仅本次运行内存活)。可设 prompt_regex(如 'msf6? >\\s*$')精确判定完成。用完务必 shell_close。"
            ),
            input_schema={
                "type": "object",
                "properties": {
                    "command": {
                        "type": "string",
                        "description": "要运行的交互程序，如 'msfconsole -q' / 'ssh user@host' / 'python3'",
                    },
                    "mode": {
                        "type": "string",
                        "description": "interactive | hands-free(默认) | dispatch | monitor",
                    },
                    "watch": {
                        "type": "array",
                        "items": {"type": "string"},
                        "description": "monitor 模式必填：要盯的关键词/正则数组",
                    },
                    "prompt_regex": {
                        "type": "string",
                        "description": "可选：命令完成判定的提示符正则(匹配输出末尾)",
                    },
                    "rows": {"type": "integer", "description": "可选：PTY 行数(默认 24)"},
                    "cols": {"type": "integer", "description": "可选：PTY 列数(默认 80)"},
                    "quiet_ms": {
                        "type": "integer",
                        "description": "可选：静默多少毫秒算完成(默认 8000)",
                    },
                    "startup_grace_ms": {
                        "type": "integer",
                        "description": "可选：启动宽限毫秒，此期间不触发静默判定(默认 15000)",
                    },
                },
                "required": ["command"],
            },
            fn=_open,
        ),
        CustomTool(
            name="shell_send",
            description=(
                "向一个交互会话发送输入：text/submit/keys/hex/paste 可组合，按出现顺序发送"
                "(各参数含义见字段)。wait=true(默认)等命令完成并带回增量输出。"
            ),
            input_schema={
                "type": "object",
                "properties": {
                    "session_id": {"type": "string", "description": "会话 id(shell_open 返回)"},
                    "text": {"type": "string", "description": "要输入的文本(不自动回车)"},
                    "submit": {"type": "boolean", "description": "是否在文本后追加回车执行"},
                    "keys": {
                        "type": "array",
                        "items": {"type": "string"},
                        "description": "具名键: ctrl+c/ctrl+d/tab/enter/esc/up/down/left/right/...",
                    },
                    "hex": {
                        "type": "array",
                        "items": {"type": "string"},
                        "description": "原始字节的十六进制, 如 ['0x1b','0x5b','0x41']",
                    },
                    "paste": {
                        "type": "string",
                        "description": "多行粘贴(bracketed paste, 不触发逐行执行)",
                    },
                    "wait": {"type": "boolean", "description": "是否同步等到命令完成(默认 true)"},
                    "prompt_regex": {
                        "type": "string",
                        "description": "可选：覆盖会话默认的完成判定提示符",
                    },
                    "quiet_ms": {
                        "type": "integer",
                        "description": "可选：静默判定阈值毫秒(默认 8000)",
                    },
                    "timeout_ms": {
                        "type": "integer",
                        "description": "可选：wait 的硬超时毫秒(默认 120000)",
                    },
                },
                "required": ["session_id"],
            },
            fn=_send,
        ),
        CustomTool(
            name="shell_read",
            description="读一个交互会话的输出(不发输入)。view=stream(默认)增量原始流(流式首选,续读/可 drain 取全量); view=screen 整屏 vt 快照(适合 vim/htop 等全屏程序)。",
            input_schema={
                "type": "object",
                "properties": {
                    "session_id": {"type": "string", "description": "会话 id"},
                    "view": {"type": "string", "description": "stream(默认) | screen"},
                    "since_cursor": {
                        "type": "integer",
                        "description": "stream: 从该游标之后读; 不传则用会话内部游标续读",
                    },
                    "max_lines": {
                        "type": "integer",
                        "description": "stream: 最多返回行数(默认 200)",
                    },
                    "max_bytes": {
                        "type": "integer",
                        "description": "stream: 最多返回字节(默认 8192)",
                    },
                    "drain": {
                        "type": "boolean",
                        "description": "stream: true=返回自上次以来全部原始流(忽略上限)",
                    },
                },
                "required": ["session_id"],
            },
            fn=_read,
        ),
        CustomTool(
            name="shell_close",
            description="关闭一个交互会话(杀掉进程、释放 PTY)。",
            input_schema={
                "type": "object",
                "properties": {
                    "session_id": {"type": "string", "description": "会话 id"},
                },
                "required": ["session_id"],
            },
            fn=_close,
        ),
        CustomTool(
            name="shell_list",
            description="列出当前所有交互会话及状态。",
            input_schema={"type": "object", "properties": {}},
            fn=_list,
        ),
    ]


__all__ = [
    "DEFAULT_QUIET_MS",
    "DEFAULT_STARTUP_GRACE_MS",
    "DEFAULT_WAIT_TIMEOUT_MS",
    "SESSION_BUFFER_BYTES",
    "ShellManager",
    "ShellSession",
    "close_shell_sessions",
    "interactive_shell_disabled",
    "pty_supported",
    "shell_session_tools",
]