"""Bash 工具:在工作目录里执行一条 shell 命令。

替代 norma 的 ``tool.NewBash()``(Go 版见
``norma/tool/bash.go``;Python 内核只保留同步执行路径,后台任务由上层负责)。

## 三个必须守住的边界

**① 超时 + 进程树**:``shell=True`` 在 Windows 上会先起 ``cmd.exe``,真正的
命令是它的子进程(可能还有孙进程)。只 ``proc.kill()`` 父进程会留下孤儿
``python.exe`` 继续跑,所以超时后走 ``taskkill /F /T /PID`` 杀整棵树;POSIX
用 ``start_new_session=True`` + ``os.killpg`` 杀整个进程组。

**② 输出截断**:命令输出先经过 ``_BoundedOutput`` 流式采集,内存里只保留
头部 + 尾部各 15000 字符,中间直接丢弃并计数。不能先 ``communicate()`` 收完
再截 —— 那样一个 ``find /`` 就能把内核进程内存吃光。超过 30000 字符时返回
``头部 + "\\n... [truncated N bytes] ...\\n" + 尾部``。

**③ 绝不抛异常**:启动失败、目录不存在、等待异常、编码错误一律转成
``ToolResult.fail(...)``;工具协议要求 ``call`` 不向 agent 循环抛异常。

**④ 收尾取消**:宿主(engine)在调用内核的线程里用 ``cancel_scope(event)`` 绑定
任务级取消信号。settle/pause/stop 置位后:还没启动的命令直接拒绝;Bash 在前台
执行期间每 0.2s 轮询一次,命中就杀子进程树(先 SIGTERM/taskkill 不带 /F,
最多等 2s,再 SIGKILL/taskkill /F /T)并立即返回。这样收尾 drain 不必等一条
``timeout 280 ...`` 跑完前台 300s 上限。

非 0 退出码也是 ``fail``(agent 仍能读到完整输出),与任务约定一致。
"""

from __future__ import annotations

import contextvars
import os
import re
import shutil
import signal
import subprocess
import sys
import threading
import time
from collections import deque
from contextlib import contextmanager
from typing import Any, Callable

from ..types import ToolResult

#: 默认超时(秒)。对应 norma ``runBash`` 的 120s。
DEFAULT_TIMEOUT_SECONDS = 120
#: 超时上限(秒)。显式 timeout 参数最多提升到 300s。
MAX_TIMEOUT_SECONDS = 300
#: 返回给模型的文本上限(字符)。对应 norma ``defaultMaxOutput`` = 30000。
MAX_OUTPUT_CHARS = 30000
#: 读管道的块大小(字符)。只影响采集粒度,不影响内存上限。
_READ_CHUNK_CHARS = 8192
#: 超时后等待 reader 线程收尾的时间(秒)。
_READER_JOIN_SECONDS = 5.0
#: 前台命令执行期间轮询取消信号的间隔(秒)。足够小,收尾 drain 能及时看到。
_CANCEL_POLL_SECONDS = 0.2
#: 取消时先 SIGTERM(Windows: taskkill 不带 /F)后等这么久,再 SIGKILL。
_TERM_WAIT_SECONDS = 2.0

#: 武器开关闸门(由宿主 Runtime 注入:命令 -> 拒绝文案/空串)。
#: 空表示未安装闸门(旧调用方/单测),行为与之前完全一致。
_WEAPON_GUARD: Callable[[str], str] | None = None


def set_weapon_guard(guard: Callable[[str], str] | None) -> None:
    """安装/卸载 Bash 的武器开关闸门。"""
    global _WEAPON_GUARD
    _WEAPON_GUARD = guard


def weapon_guard_error(command: str) -> str:
    """执行前检查命令是否调用了被关闭的武器；返回拒绝文案或空串。"""
    guard = _WEAPON_GUARD
    try:
        if guard is not None:
            return str(guard(command) or "")
        # 没有显式 guard 时回落到进程级注册表（DB 打开即注册），
        # 保证任何拿到了 DB 的进程都拦得住，不依赖 Runtime 启动顺序。
        from ...weapon_switch import guard_error as default_guard_error

        return str(default_guard_error(command) or "")
    except Exception:  # noqa: BLE001 - 闸门异常不能把 Bash 打死
        return ""

_IS_WINDOWS = os.name == "nt"

#: 宿主(engine)在调用内核的线程里绑定任务取消事件(settle/pause/stop)。
#: Bash 在前台执行期间轮询它:命中就杀子进程树并立即返回,让收尾 drain
#: 能在 grace 内完成,而不是一直等到前台 300s 上限。
#:
#: 用 ContextVar 而不是全局变量:并发任务的工具调用各在自己的线程里,
#: 互不干扰;generator 在同一线程里继续 yield 时上下文保持。
_CANCEL_EVENT_VAR: contextvars.ContextVar[Any] = contextvars.ContextVar(
    "rnet_bash_cancel_event", default=None
)


@contextmanager
def cancel_scope(event: Any):
    """在 ``with`` 作用域内把 ``event`` 绑定为当前线程的取消信号。"""
    token = _CANCEL_EVENT_VAR.set(event)
    try:
        yield
    finally:
        try:
            _CANCEL_EVENT_VAR.reset(token)
        except (ValueError, RuntimeError):  # noqa: BLE001 - 上下文销毁竞态
            pass


def _current_cancel_event() -> Any:
    try:
        return _CANCEL_EVENT_VAR.get()
    except Exception:  # noqa: BLE001 - 事件缺失按"不取消"处理
        return None


def _cancel_requested(event: Any) -> bool:
    """``event.is_set()`` 的防呆版:没有事件/实现异常都当未取消。"""
    if event is None:
        return False
    try:
        return bool(event.is_set())
    except Exception:  # noqa: BLE001
        return False


def _project_root() -> str:
    """shell.py -> tools -> kernel -> rnet -> project 根。"""
    return os.path.dirname(
        os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    )


def _windows_to_msys(path: str) -> str:
    """把 ``C:\\a\\b`` 转成 Git Bash 的 ``/c/a/b``；非 Windows 路径原样归一化。"""
    text = str(path or "").strip().strip('"')
    if not text:
        return ""
    if re.match(r"^[A-Za-z]:[\\/]", text):
        drive = text[0].lower()
        rest = text[3:].replace("\\", "/").lstrip("/")
        return "/" + drive + ("/" + rest if rest else "")
    return text.replace("\\", "/")


def _inject_weapon_env(env: dict[str, str], *, use_bash: bool) -> None:
    """把项目 ``weap/bin`` 前置到 PATH，并设置 WORDLIST_DIR。

    Windows 原生进程使用分号 PATH + ``E:\\...``；Git Bash 使用冒号 PATH +
    ``/e/...``。两套目录同时保留，避免 exe 只在其中一种解释下可见。
    """
    root = _project_root()
    bin_dir = os.path.join(root, "weap", "bin")
    word_dir = os.path.join(root, "weap", "wordlists")
    path_dirs = [
        bin_dir,
        os.path.join(bin_dir, "nmap"),
        os.path.join(bin_dir, "impacket"),
        os.path.join(root, ".venv", "Scripts"),
        os.path.join(os.path.dirname(os.path.abspath(sys.executable)), "Scripts"),
    ]
    path_dirs = [path for path in path_dirs if os.path.isdir(path)]
    try:
        os.makedirs(bin_dir, exist_ok=True)
        os.makedirs(word_dir, exist_ok=True)
    except OSError:
        pass
    env["WORDLIST_DIR_WIN"] = word_dir
    env["WORDLIST_DIR_POSIX"] = _windows_to_msys(word_dir)
    env["WORDLIST_DIR"] = _windows_to_msys(word_dir) if use_bash else word_dir

    old_path = str(env.get("PATH") or "")
    if use_bash:
        parts = old_path.split(";") if ";" in old_path else old_path.split(":")
        converted = [_windows_to_msys(part) for part in parts if part.strip()]
        env["PATH"] = ":".join([_windows_to_msys(path) for path in path_dirs] + converted)
    else:
        parts = [part for part in old_path.split(os.pathsep) if part.strip()]
        env["PATH"] = os.pathsep.join(path_dirs + parts)

#: Windows 绝对路径（反斜杠/正斜杠两种写法）。只归一化盘符开头的绝对路径，
#: 不动普通命令里的转义字符。
_WIN_DRIVE_BACKSLASH_RE = re.compile(
    r"(?i)(?<![A-Za-z0-9_])([A-Za-z]):\\([^\s\"'<>|&;]*)"
)
_WIN_DRIVE_SLASH_RE = re.compile(
    r"(?i)(?<![A-Za-z0-9_])([A-Za-z]):/([^\s\"'<>|&;]*)"
)
#: ``2>nul`` / ``>nul``（大小写不敏感）→ ``/dev/null``。
_NUL_REDIRECT_RE = re.compile(r"(?i)(?<![A-Za-z0-9_])(2)?>\s*nul\b")
#: curl/wget 常见的 ``-o nul`` 输出重定向 → ``/dev/null``。
_NUL_OUTPUT_RE = re.compile(r"(?i)(\s-o\s+)nul\b")
#: Windows cmd 的 ``cd /d <path>``；Git Bash 的 cd 不接受 /d。
_CD_D_RE = re.compile(r"(?i)\bcd\s+/d\s+")


def _normalize_windows_command(command: str) -> str:
    """把模型常写的 Windows 风格命令片段换成 Git Bash 可执行的形式。

    只做低风险、可逆的转换：
    - ``E:\\a\\b`` / ``E:/a/b`` → ``/e/a/b``
    - ``2>nul`` / ``>nul`` → ``2>/dev/null`` / ``>/dev/null``
    - ``-o nul`` → ``-o /dev/null``（避免真的建出名为 nul 的文件）
    - ``cd /d <path>`` → ``cd <path>``

    不处理相对路径、引号内带空格的路径或任意反斜杠转义；无法安全判断的
    输入保持原样，命令自身仍会报错而不是被悄悄改坏。
    """

    def drive_repl(match: re.Match[str]) -> str:
        drive = match.group(1).lower()
        rest = match.group(2).replace("\\", "/")
        return "/%s/%s" % (drive, rest)

    text = _WIN_DRIVE_BACKSLASH_RE.sub(drive_repl, command)
    text = _WIN_DRIVE_SLASH_RE.sub(drive_repl, text)
    text = _NUL_REDIRECT_RE.sub(
        lambda match: (match.group(1) or "") + ">/dev/null", text
    )
    text = _NUL_OUTPUT_RE.sub(lambda match: match.group(1) + "/dev/null", text)
    text = _CD_D_RE.sub("cd ", text)
    return text

def _clamp_timeout(value: Any) -> int:
    """把 payload 里的 ``timeout`` 夹到合法区间。非法值用默认值。

    约定:``<=0`` / 缺省 / 非数字 → 120 秒;超过上限 → 300 秒。
    """
    if value is None or isinstance(value, bool):
        return DEFAULT_TIMEOUT_SECONDS
    try:
        seconds = int(float(value))
    except (TypeError, ValueError):
        return DEFAULT_TIMEOUT_SECONDS
    if seconds <= 0:
        return DEFAULT_TIMEOUT_SECONDS
    return min(seconds, MAX_TIMEOUT_SECONDS)


def _requested_timeout(payload: dict[str, Any]) -> float:
    """读取调用方**原始请求**的超时（不夹到 300，用于决定是否转后台）。"""
    raw_ms = payload.get("timeout_ms")
    if raw_ms is not None and not isinstance(raw_ms, bool):
        try:
            milliseconds = float(raw_ms)
        except (TypeError, ValueError):
            milliseconds = 0.0
        if milliseconds > 0:
            seconds = milliseconds / 1000.0
            return int(seconds) if seconds.is_integer() else seconds
    raw = payload.get("timeout")
    if raw is None or isinstance(raw, bool):
        return float(DEFAULT_TIMEOUT_SECONDS)
    try:
        seconds = float(raw)
    except (TypeError, ValueError):
        return float(DEFAULT_TIMEOUT_SECONDS)
    if seconds <= 0:
        return float(DEFAULT_TIMEOUT_SECONDS)
    return int(seconds) if seconds.is_integer() else seconds


def _timeout_seconds(payload: dict[str, Any]) -> float:
    """解析超时(秒)。``timeout_ms``(Go 的参数名)优先于 ``timeout``(旧别名)。

    ``timeout_ms`` 按毫秒换算;非正数/非数字回退到 ``timeout``;两者都缺省时
    用默认 120s。上限统一夹到 300s。整秒返回 int，便于错误文案保持 "1s"
    而不是 "1.0s"。
    """
    raw_ms = payload.get("timeout_ms")
    if raw_ms is not None and not isinstance(raw_ms, bool):
        try:
            milliseconds = float(raw_ms)
        except (TypeError, ValueError):
            milliseconds = 0.0
        if milliseconds > 0:
            seconds = min(milliseconds / 1000.0, float(MAX_TIMEOUT_SECONDS))
            return int(seconds) if seconds.is_integer() else seconds
    return _clamp_timeout(payload.get("timeout"))

def _taskkill_path() -> str:
    """taskkill 的绝对路径。不依赖 PATH(可能被 agent 自己的命令改掉)。"""
    system_root = os.environ.get("SystemRoot") or r"C:\Windows"
    candidate = os.path.join(system_root, "System32", "taskkill.exe")
    return candidate if os.path.exists(candidate) else "taskkill"

def _resolve_bash() -> str:
    """找一个**真的** bash；找不到返回空串。

    Windows 的 ``C:\\Windows\\System32\\bash.exe`` 是 WSL 启动器桩：
    WSL 没装时它什么都不干（零输出），装了也进的是另一个文件系统。
    Git Bash 才是模型预期的那种 bash，优先用它。
    """
    if not _IS_WINDOWS:
        return shutil.which("bash") or ""
    candidates = [
        r"C:\Program Files\Git\bin\bash.exe",
        r"C:\Program Files (x86)\Git\bin\bash.exe",
        os.path.join(os.environ.get("LOCALAPPDATA", ""), "Programs", "Git", "bin", "bash.exe"),
        os.path.join(os.environ.get("ProgramFiles", ""), "Git", "usr", "bin", "bash.exe"),
    ]
    for path in candidates:
        if path and os.path.isfile(path):
            return path
    found = shutil.which("bash") or ""
    if found and "system32" in found.lower():
        return ""  # WSL 启动器桩，别用
    return found


_WINDOWS_BASH = _resolve_bash()


def _terminate_process_tree(proc: subprocess.Popen[Any]) -> None:
    """尽力先发一次"温和终止":Windows ``taskkill /T``(不带 /F)、POSIX SIGTERM。

    控制台进程经常不响应温和终止,所以调用方随后还会走强制路径;这里失败
    一律吞掉。
    """
    if proc is None:
        return
    try:
        if proc.poll() is not None:
            return
    except Exception:  # noqa: BLE001
        pass
    if _IS_WINDOWS:
        try:
            subprocess.run(
                [_taskkill_path(), "/T", "/PID", str(proc.pid)],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=10,
                check=False,
            )
        except Exception:  # noqa: BLE001
            pass
    else:
        try:
            os.killpg(os.getpgid(proc.pid), signal.SIGTERM)
        except (ProcessLookupError, PermissionError, OSError):
            pass


def _kill_process_tree(proc: subprocess.Popen[Any], *, graceful: bool = False) -> None:
    """杀掉进程及其所有子进程。调用方通常在超时/取消分支调用。

    ``graceful=True`` 时先 SIGTERM(Windows 为不带 /F 的 taskkill /T)并最多等
    ``_TERM_WAIT_SECONDS`` 秒,再走强制清理;超时路径仍用一次性强制清理。

    先尝试整棵树(Windows ``taskkill /F /T`` / POSIX ``killpg``),再补一刀
    ``proc.kill()`` 兜底;最后 ``wait`` 回收父进程,避免僵尸。任何一步失败都
    不抛异常 —— 调用方已经在清理路径上,不能因为清理失败再炸一次。
    """
    if proc is None:
        return
    try:
        already_dead = proc.poll() is not None
    except Exception:  # noqa: BLE001
        already_dead = False
    if already_dead:
        return

    if graceful:
        _terminate_process_tree(proc)
        try:
            proc.wait(timeout=_TERM_WAIT_SECONDS)
            return
        except subprocess.TimeoutExpired:
            pass
        except Exception:  # noqa: BLE001
            pass

    if _IS_WINDOWS:
        try:
            subprocess.run(
                [_taskkill_path(), "/F", "/T", "/PID", str(proc.pid)],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=10,
                check=False,
            )
        except Exception:  # noqa: BLE001
            pass
    else:
        try:
            os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
        except (ProcessLookupError, PermissionError, OSError):
            pass

    # 父进程兜底:taskkill /killpg 可能因权限或竞态没覆盖到它。
    try:
        if proc.poll() is None:
            proc.kill()
    except Exception:  # noqa: BLE001
        pass
    try:
        proc.wait(timeout=5)
    except subprocess.TimeoutExpired:
        try:
            proc.kill()
        except Exception:  # noqa: BLE001
            pass
        try:
            proc.wait(timeout=5)
        except Exception:  # noqa: BLE001
            pass
    except Exception:  # noqa: BLE001
        pass

class _BoundedOutput:
    """流式采集命令输出,只保留头尾,内存占用与输出总量无关。

    截断格式按任务约定:头部 + ``"\\n... [truncated N bytes] ...\\n"`` + 尾部,
    其中 ``N`` 是**被丢弃部分的 UTF-8 字节数**。
    """

    def __init__(self, limit: int = MAX_OUTPUT_CHARS) -> None:
        self._limit = max(1, int(limit))
        self._head_limit = self._limit // 2
        self._tail_limit = self._limit - self._head_limit
        self._head: list[str] = []
        self._head_len = 0
        self._tail: deque[str] = deque()
        self._tail_len = 0
        self._dropped_bytes = 0
        self._total_chars = 0

    @property
    def total_chars(self) -> int:
        """命令产生的总字符数(含被丢弃的)。"""
        return self._total_chars

    @property
    def truncated(self) -> bool:
        return self._dropped_bytes > 0

    def feed(self, chunk: str) -> None:
        """喂一段输出。只保留前 ``head_limit`` 与后 ``tail_limit`` 个字符。"""
        if not chunk:
            return
        self._total_chars += len(chunk)

        if self._head_len < self._head_limit:
            take = min(self._head_limit - self._head_len, len(chunk))
            self._head.append(chunk[:take])
            self._head_len += take
            chunk = chunk[take:]
            if not chunk:
                return

        self._tail.append(chunk)
        self._tail_len += len(chunk)
        # 从尾部缓冲的**头部**丢,丢弃的正是"中间"部分
        while self._tail_len > self._tail_limit:
            first = self._tail[0]
            excess = self._tail_len - self._tail_limit
            if len(first) <= excess:
                self._tail.popleft()
                self._tail_len -= len(first)
                self._dropped_bytes += len(first.encode("utf-8"))
            else:
                self._tail[0] = first[excess:]
                self._tail_len -= excess
                self._dropped_bytes += len(first[:excess].encode("utf-8"))

    def render(self) -> str:
        """拼出最终文本。未截断时原样返回。"""
        head = "".join(self._head)
        tail = "".join(self._tail)
        if not self.truncated:
            return head + tail
        return head + f"\n... [truncated {self._dropped_bytes} bytes] ...\n" + tail

def _read_stream(stream: Any, sink: _BoundedOutput) -> None:
    """后台线程:把管道内容喂给 sink,直到 EOF。

    ``stream.read(n)`` 可能阻塞到攒够 n 个字符或 EOF;这没问题 —— 超时路径会
    杀掉进程让管道关闭,reader 随即退出。这里吞掉所有异常:读失败不能把
    已经拿到的输出一起丢掉。
    """
    try:
        while True:
            chunk = stream.read(_READ_CHUNK_CHARS)
            if not chunk:
                break
            sink.feed(chunk)
    except Exception:  # noqa: BLE001
        pass
    finally:
        try:
            stream.close()
        except Exception:  # noqa: BLE001
            pass

class BashTool:
    """执行 shell 命令的工具。契约见 ``rnet.kernel.types.Tool``。"""

    name = "Bash"
    description = (
        "Executes a shell command in the working directory and returns the combined "
        "stdout and stderr plus the exit code. Use it for running tests, builds, "
        "package managers, and git. The command goes through the system shell, so "
        "pipes, &&/; chains, and multi-line scripts are supported. Timeout rules: "
        "default 120s; foreground maximum 300s. If timeout is greater than 300s "
        "(or run_in_background=true), the command runs as a background task and "
        "returns immediately; use TaskOutput/TaskList/TaskStop. Background mode "
        "has no foreground 300s limit. On a foreground timeout the process tree is "
        "killed. If a result contains timed_out=true, only this command timed out; "
        "it is not a task/agent budget exhaustion. Use the partial output and retry/"
        "shorten the command or raise timeout instead of treating the whole task as "
        "out of budget."
    )
    input_schema: dict[str, Any] = {
        "type": "object",
        "properties": {
            "command": {
                "type": "string",
                "description": "要执行的 shell 命令",
            },
            "timeout_ms": {
                "type": "integer",
                "description": (
                    "毫秒；默认 120000，前台显式设置上限 300000；"
                    "超过 300000 自动转后台（Go 参数名，优先于 timeout）"
                ),
            },
            "timeout": {
                "type": "integer",
                "description": (
                    "秒；默认 120，前台显式设置上限 300；"
                    "超过 300 自动转后台执行"
                ),
            },
            "run_in_background": {
                "type": "boolean",
                "description": (
                    "后台执行；立即返回 task_id，用 TaskOutput 读输出、"
                    "Monitor 看最近几行、TaskStop 停止"
                ),
            },
        },
        "required": ["command"],
    }

    def call(self, payload: dict[str, Any], *, workdir: str) -> ToolResult:
        """执行一次命令。**从不抛异常**,所有失败都转成 ``ToolResult.fail``。"""
        try:
            return self._call(payload or {}, workdir=workdir)
        except Exception as exc:  # noqa: BLE001 —— 工具协议的最后兜底
            return ToolResult.fail(f"Bash tool failed: {exc}")

    # ------------------------------------------------------------------ 内部
    def _call(self, payload: dict[str, Any], *, workdir: str) -> ToolResult:
        command = str(payload.get("command") or "").strip()
        if not command:
            return ToolResult.fail("Error: command is required")
        # 收尾/暂停已经开始:禁止再启动任何新命令(含后台),否则收尾 drain
        # 会被一条新命令拖到 grace 之外。参数校验放在前面,这里只做拒绝。
        cancel_event = _current_cancel_event()
        if _cancel_requested(cancel_event):
            return ToolResult.fail(
                "cancelled=true\n"
                "cancel_scope=task_settle_or_pause\n"
                "command rejected: 任务已进入收尾/取消时序，不再启动新命令"
            )
        # 模型经常直接写 Windows cmd 风格；先归一化，避免 cd 失败/生成 nul 文件。
        if _IS_WINDOWS:
            command = _normalize_windows_command(command)
        blocked = weapon_guard_error(command)
        if blocked:
            return ToolResult.fail(blocked)
        env = dict(os.environ)
        # 子进程(尤其是 Python 脚本)统一按 UTF-8 输出,避免 Windows 控制台
        # 默认代码页在我们的 utf-8 解码里变成乱码。
        env["PYTHONIOENCODING"] = "utf-8"

        use_bash = bool(_WINDOWS_BASH) and _IS_WINDOWS
        _inject_weapon_env(env, use_bash=use_bash)
        requested_timeout = _requested_timeout(payload)
        explicit_background = bool(payload.get("run_in_background"))
        auto_background = (
            not explicit_background and requested_timeout > MAX_TIMEOUT_SECONDS
        )

        if explicit_background or auto_background:
            # 后台:交给进程级 TaskManager 启动,立即返回 task_id。
            # Windows 上必须用 Git Bash argv；否则 TaskManager 默认的 shell=True
            # 会交给 cmd.exe，sleep/head 等 POSIX 命令无法执行。
            try:
                from .tasks import task_manager

                task = task_manager().start(
                    command,
                    cwd=workdir or None,
                    env=env,
                    argv=([_WINDOWS_BASH, "-c", command] if use_bash else None),
                )
            except Exception as exc:  # noqa: BLE001
                return ToolResult.fail(f"failed to start background task: {exc}")
            requested_text = (
                int(requested_timeout)
                if float(requested_timeout).is_integer()
                else requested_timeout
            )
            if auto_background:
                lines = [
                    "请求的 timeout=%s 超过上限 %s，已自动转后台执行（task %s）。"
                    % (requested_text, MAX_TIMEOUT_SECONDS, task.id),
                    "进度用 TaskOutput %s 查看，停止用 TaskStop %s。" % (task.id, task.id),
                ]
                capped = MAX_TIMEOUT_SECONDS
            else:
                lines = [
                    "后台任务已启动: task_id=%s(状态 running)" % task.id,
                    "用 TaskOutput 读输出、Monitor 看最近几行、TaskStop 停止。",
                ]
                capped = 0
            lines.extend(
                [
                    "background=true",
                    "task_id=%s" % task.id,
                    "requested_timeout=%s" % requested_text,
                    "capped_timeout=%s" % capped,
                ]
            )
            return ToolResult(
                text="\n".join(lines),
                is_error=False,
                background=True,
                task_id=task.id,
                requested_timeout=int(requested_timeout),
                capped_timeout=capped,
            )

        timeout = _timeout_seconds(payload)
        popen_kwargs: dict[str, Any] = {
            # Windows 上用 Git Bash 执行：模型写的是 POSIX 命令
            # （timeout/head//dev/null），交给 cmd.exe 会整条失败。
            "shell": not use_bash,
            "cwd": workdir or None,
            "stdin": subprocess.DEVNULL,
            "stdout": subprocess.PIPE,
            "stderr": subprocess.STDOUT,
            "text": True,
            "encoding": "utf-8",
            "errors": "replace",
            "env": env,
            "bufsize": 1,
        }
        if _IS_WINDOWS:
            # 新进程组:让 taskkill /T 的整树语义稳定,也避免继承了宿主的
            # Ctrl+C 处理。CREATE_NEW_PROCESS_GROUP 只在 Windows 上存在。
            flags = getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0)
            if flags:
                popen_kwargs["creationflags"] = flags
        else:
            # 新会话 = 新进程组,超时时可以 killpg 整组。
            popen_kwargs["start_new_session"] = True

        try:
            # 不用 -l：登录 shell 会执行 profile/.bash_profile，外部环境里可能
            # 等待输入或做与命令无关的初始化；一条非交互命令不需要 login shell。
            argv = [_WINDOWS_BASH, "-c", command] if use_bash else command
            proc = subprocess.Popen(argv, **popen_kwargs)
        except Exception as exc:  # noqa: BLE001
            return ToolResult.fail(f"failed to run command: {exc}")

        sink = _BoundedOutput(MAX_OUTPUT_CHARS)
        reader = threading.Thread(
            target=_read_stream,
            args=(proc.stdout, sink),
            name=f"bash-output-{proc.pid}",
            daemon=True,
        )
        reader.start()

        timed_out = False
        cancelled = False
        # 不用裸 ``proc.wait(timeout=...)``:那样在 280s 的命令上无法响应
        # settle/pause 的取消信号。改成 0.2s 粒度轮询,命中即杀整棵树。
        deadline = time.monotonic() + float(timeout)
        try:
            while True:
                if _cancel_requested(cancel_event):
                    cancelled = True
                    _kill_process_tree(proc, graceful=True)
                    break
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    timed_out = True
                    _kill_process_tree(proc)
                    break
                try:
                    proc.wait(timeout=min(_CANCEL_POLL_SECONDS, remaining))
                    break
                except subprocess.TimeoutExpired:
                    continue
        except Exception as exc:  # noqa: BLE001
            _kill_process_tree(proc)
            _join_reader(reader)
            return ToolResult.fail(f"failed while waiting for command: {exc}")

        _join_reader(reader)
        if cancelled:
            partial = sink.render()
            lines = [
                "cancelled=true",
                "cancel_scope=task_settle_or_pause",
                "not_budget=true",
                "command killed because the task entered settle/pause/cancel",
            ]
            if partial:
                lines.extend(["partial output:", partial])
            else:
                lines.append("partial output: (empty)")
            return ToolResult(text="\n".join(lines), is_error=True)
        if timed_out:
            partial = sink.render()
            lines = [
                "timed_out=true",
                "timeout_scope=tool_command",
                "not_budget=true",
                "timeout_seconds=%s" % timeout,
                "command timed out after %ss" % timeout,
                "hint=可用 timeout 参数提高上限（最大 %ss）" % MAX_TIMEOUT_SECONDS,
            ]
            if partial:
                lines.extend(["partial output:", partial])
            else:
                lines.append("partial output: (empty)")
            return ToolResult(
                text="\n".join(lines),
                is_error=True,
                timed_out=True,
            )

        exit_code = proc.poll()
        if exit_code is None:
            # 极端情况:wait 正常返回但 poll 还拿不到返回码。不要静默成功。
            return ToolResult.fail("command finished but exit code is unavailable")
        output = sink.render()
        if exit_code != 0:
            return ToolResult.fail(f"exit {exit_code}\n{output}")
        return ToolResult.ok(output)

def _join_reader(reader: threading.Thread) -> None:
    """等 reader 把管道读干净(超时就算了,daemon 线程会自己退出)。"""
    try:
        reader.join(timeout=_READER_JOIN_SECONDS)
    except Exception:  # noqa: BLE001
        pass

def bash_tool() -> BashTool:
    """构造 Bash 工具。对应 Go 的 ``tool.NewBash()``。"""
    return BashTool()

__all__ = [
    "BashTool",
    "DEFAULT_TIMEOUT_SECONDS",
    "MAX_OUTPUT_CHARS",
    "MAX_TIMEOUT_SECONDS",
    "bash_tool",
    "cancel_scope",
    "set_weapon_guard",
    "weapon_guard_error",
]