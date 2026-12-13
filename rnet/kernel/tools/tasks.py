"""后台任务管理 + 四个后台任务工具。

对应 norma ``tool/task.go``(任务管理器)、``tasklist.go`` / ``taskoutput.go`` /
``taskstop.go`` / ``monitor.go``。目标:让 ``Bash(run_in_background=True)`` 真的
能起一个长命令,并且 agent 能**边跑边看输出**、随时停掉它(跑 nmap、起监听、
看日志、shell session 这些抓渗透最常用的能力)。

## 与 Go 版的对应关系

============================  ==========================================
norma                         本文件
============================  ==========================================
``Task`` / 状态常量(``running`` / ``completed`` /
                              ``failed`` / ``killed``)
进程级单例 ``TaskManager`` + ``task_manager``
``TaskManager.start`` + 流式读取线程 + 退出收敛
``TaskManager.stop``(杀进程树,幂等)
环形输出缓冲 + ``TaskOutput`` 的分页读取
tasklist.go                   ``TaskListTool``
taskoutput.go                 ``TaskOutputTool``
taskstop.go                   ``TaskStopTool``
monitor.go                    ``MonitorTool``(本任务按约定改成"看最近 N 行")
============================  ==========================================

## 两个不能退让的工程点

**① 输出必须流式采集**:每条后台任务一个 daemon 读线程,直接读
``proc.stdout.buffer.read1()`` 并按 UTF-8 增量解码,边到边塞进环形缓冲。
**绝不能用 ``communicate()``** —— 那是"等进程结束再一起拿",后台任务的意义就没了。
行缓冲上限 ``DEFAULT_MAX_LINES=2000`` 行 / ``DEFAULT_MAX_BYTES=200KB``,超出从
**最旧**的行开始丢并计数;无换行的超长尾行也会被截断,内存严格有界。

**② 停止必须杀整棵进程树**:``shell=True`` 起的是 ``cmd.exe``,真正的命令是
子进程 / 孙进程。复用 ``shell._kill_process_tree``(Windows ``taskkill /F /T`` /
POSIX ``killpg``),只 kill 父进程会留下孤儿 nmap。

## 管理器是进程级单例

``Tool.call(payload, workdir)`` 没有会话上下文参数,所以管理器只能做成进程级
单例(``task_manager()``)。同一进程里的所有 agent 会话共享任务表 —— 与
"后台任务要跨 agent 轮次存活"的要求一致。``reset_task_manager()`` 仅供测试。
进程退出时 ``atexit`` 会清掉仍在跑的后台任务,避免留下孤儿。
"""

from __future__ import annotations

import atexit
import codecs
import os
import subprocess
import threading
import time
from collections import deque
from dataclasses import dataclass
from typing import Any, Iterator

from ..types import ToolResult

#: 每个任务保留的最大行数(环形缓冲,超出丢最旧)。
DEFAULT_MAX_LINES = 2000
#: 每个任务保留的最大字节数(按 UTF-8 字节计)。
DEFAULT_MAX_BYTES = 200 * 1024
#: ``TaskOutput`` 默认返回多少行。
DEFAULT_OUTPUT_LIMIT = 200
#: ``Monitor`` 默认返回最近多少行。
DEFAULT_MONITOR_LINES = 50
#: 单次从管道读取的字节数。
_READ_CHUNK_BYTES = 8192
#: 列表/命令摘要的最大长度。
_COMMAND_SUMMARY_CHARS = 80

#: 任务状态。
TASK_RUNNING = "running"
TASK_COMPLETED = "completed"
TASK_FAILED = "failed"
TASK_KILLED = "killed"

#: 终态集合。
TERMINAL_STATUSES: frozenset[str] = frozenset(
    {TASK_COMPLETED, TASK_FAILED, TASK_KILLED}
)

_IS_WINDOWS = os.name == "nt"

# ================================================================ 输出缓冲
class OutputBuffer:
    """流式输出环形缓冲:最多 ``max_lines`` 行 / ``max_bytes`` 字节。

    - 完整行进 ``deque``;最后一截**没有换行**的内容留在 ``partial`` 里,
      由 ``Monitor`` 标记"输出未完成"。
    - 超过行数/字节上限时从最旧的行开始丢,``dropped_lines`` 记录丢了多少行,
      这样 ``TaskOutput`` 能告诉模型"前面被截掉了"。
    - 所有读写都在锁里,读线程与工具线程并发安全。
    """

    def __init__(
        self,
        max_lines: int = DEFAULT_MAX_LINES,
        max_bytes: int = DEFAULT_MAX_BYTES,
    ) -> None:
        self._max_lines = max(1, int(max_lines))
        self._max_bytes = max(1, int(max_bytes))
        self._lock = threading.Lock()
        self._lines: deque[str] = deque()
        self._bytes = 0
        self._partial = ""
        self._partial_truncated = False
        self._first_index = 0     # 缓冲区里第一行的绝对行号
        self._next_index = 0      # 已收到的完整行总数(绝对行号上界)
        self._dropped_lines = 0
        self._ended = False
        self._ended_unterminated = False

    # ------------------------------------------------------------ 写入
    def feed(self, chunk: str) -> None:
        """喂一段流式输出(可能带/不带换行)。"""
        if not chunk:
            return
        with self._lock:
            data = self._partial + chunk
            parts = data.split("\n")
            self._partial = parts.pop()          # 最后一段没有换行符
            for line in parts:
                self._append_locked(line)
            # 无换行的巨行(例如 `yes | tr -d '\n'`)也不能把内存吃光
            if len(self._partial) > self._max_bytes:
                self._partial = self._partial[-self._max_bytes :]
                self._partial_truncated = True

    def finish(self) -> None:
        """输入流结束:把最后一截未换行的内容也作为一行保留。"""
        with self._lock:
            if self._partial:
                self._ended_unterminated = True
                self._append_locked(self._partial)
                self._partial = ""
            self._ended = True

    def _append_locked(self, line: str) -> None:
        line = line.rstrip("\r")                 # Windows CRLF
        if len(line.encode("utf-8")) > self._max_bytes:
            line = line[-self._max_bytes :]      # 单行超上限:保留尾部
        self._lines.append(line)
        self._bytes += len(line.encode("utf-8")) + 1
        self._next_index += 1
        while self._lines and (
            len(self._lines) > self._max_lines or self._bytes > self._max_bytes
        ):
            dropped = self._lines.popleft()
            self._bytes -= len(dropped.encode("utf-8")) + 1
            self._first_index += 1
            self._dropped_lines += 1

    # ------------------------------------------------------------ 读取
    def slice(self, offset: int, limit: int) -> tuple[list[str], int, int, int]:
        """分页取行。返回 ``(lines, first_index, total_lines, dropped_lines)``。

        ``offset`` 是**绝对行号**(从 0 开始)。缓冲区已经丢掉的行读不到,调用方
        用 ``first_index`` 判断并提示。
        """
        with self._lock:
            first = self._first_index
            total = self._next_index
            start = max(int(offset), first)
            rel = start - first
            lines = list(self._lines)[rel : rel + max(1, int(limit))]
            return lines, first, total, self._dropped_lines

    def tail(self, count: int) -> tuple[list[str], str, bool]:
        """取最近 ``count`` 行。返回 ``(lines, partial, partial_truncated)``。"""
        with self._lock:
            size = max(1, int(count))
            lines = list(self._lines)[-size:]
            return lines, self._partial, self._partial_truncated

    def stats(self) -> tuple[int, int, int, bool]:
        """返回 ``(retained_lines, total_lines, dropped_lines, ended)``。"""
        with self._lock:
            return len(self._lines), self._next_index, self._dropped_lines, self._ended

    @property
    def ended_unterminated(self) -> bool:
        with self._lock:
            return self._ended_unterminated

# ================================================================ 任务对象
@dataclass(slots=True)
class TaskInfo:
    """任务快照(锁外安全读取)。"""

    id: str = ""
    kind: str = "bash"
    command: str = ""
    status: str = TASK_RUNNING
    exit_code: int | None = None
    started_at: float = 0.0
    end_time: float | None = None
    pid: int = 0
    output_lines: int = 0
    dropped_lines: int = 0

    @property
    def terminal(self) -> bool:
        return self.status in TERMINAL_STATUSES

    @property
    def elapsed(self) -> float:
        end = self.end_time if self.end_time is not None else time.time()
        return max(0.0, end - self.started_at)

class Task:
    """一个后台任务:进程 + 状态 + 环形输出缓冲。"""

    def __init__(self, task_id: str, command: str, proc: Any, *, kind: str = "bash") -> None:
        self.id = str(task_id)
        self.kind = str(kind or "bash")
        self.command = str(command or "")
        self.proc = proc
        self.started_at = time.time()
        self.end_time: float | None = None
        self.status = TASK_RUNNING
        self.exit_code: int | None = None
        self.lock = threading.Lock()
        self.output = OutputBuffer()

    # ------------------------------------------------------------ 状态
    def snapshot(self) -> TaskInfo:
        with self.lock:
            retained, total, dropped, _ended = self.output.stats()
            return TaskInfo(
                id=self.id,
                kind=self.kind,
                command=self.command,
                status=self.status,
                exit_code=self.exit_code,
                started_at=self.started_at,
                end_time=self.end_time,
                pid=int(getattr(self.proc, "pid", 0) or 0),
                output_lines=retained,
                dropped_lines=dropped,
            )

    def mark_killed(self) -> bool:
        """标记为 killed。返回 True 表示本次是从 running 抢到的。"""
        with self.lock:
            if self.status != TASK_RUNNING:
                return False
            self.status = TASK_KILLED
            self.end_time = time.time()
            return True

    def finalize(self) -> None:
        """等待进程退出并落终态(读线程在 EOF 后调用)。"""
        try:
            code = self.proc.wait()
        except Exception:  # noqa: BLE001
            code = getattr(self.proc, "returncode", None)
        with self.lock:
            if self.status == TASK_RUNNING:
                self.status = TASK_COMPLETED if code == 0 else TASK_FAILED
            if self.exit_code is None:
                self.exit_code = int(code) if code is not None else None
            if self.end_time is None:
                self.end_time = time.time()

# ================================================================ 输出采集
def _iter_output_chunks(stream: Any) -> Iterator[str]:
    """把子进程输出变成文本块(边到边产出)。

    真实 ``Popen(text=True)`` 的 ``stream`` 是 ``TextIOWrapper``;直接
    ``read(8192)`` 会阻塞到攒满 8192 字符 —— 后台任务必须立刻能看到输出,所以走
    底层 ``buffer.read1()``(有多少拿多少)再做 UTF-8 增量解码。拿不到 ``buffer``
    的假流(测试/替换实现)退回按行读。
    """
    raw = getattr(stream, "buffer", None)
    if raw is not None and hasattr(raw, "read1"):
        decoder = codecs.getincrementaldecoder("utf-8")("replace")
        while True:
            try:
                data = raw.read1(_READ_CHUNK_BYTES)
            except (ValueError, OSError):
                break
            if not data:
                tail = decoder.decode(b"", final=True)
                if tail:
                    yield tail
                break
            text = decoder.decode(data)
            if text:
                yield text
        return

    while True:
        try:
            chunk = stream.readline()
        except (ValueError, OSError):
            break
        if not chunk:
            break
        yield chunk

def _pump_output(task: Task) -> None:
    """后台读线程:持续把输出喂进环形缓冲,EOF 后收敛进程状态。"""
    stream = getattr(task.proc, "stdout", None)
    try:
        if stream is not None:
            for chunk in _iter_output_chunks(stream):
                task.output.feed(chunk)
    except Exception:  # noqa: BLE001 - 读失败不能把任务状态一起丢掉
        pass
    finally:
        task.output.finish()
        try:
            if stream is not None:
                stream.close()
        except Exception:  # noqa: BLE001
            pass
        task.finalize()

# ================================================================ 管理器
class TaskManager:
    """进程级后台任务注册表(线程安全)。"""

    def __init__(self) -> None:
        self._lock = threading.RLock()
        self._tasks: dict[str, Task] = {}
        self._order: list[str] = []
        self._seq = 0

    # ------------------------------------------------------------ 生命周期
    def start(
        self,
        command: str,
        cwd: str | None = None,
        env: dict[str, str] | None = None,
        *,
        kind: str = "bash",
        argv: list[str] | None = None,
    ) -> Task:
        """启动一个后台任务并立即返回。进程失败时抛 ``RuntimeError``。

        ``argv`` 显式给出时按 argv 直接执行（例如 Windows 上强制走 Git Bash）；
        否则保持既有 ``shell=True`` 行为。
        """
        command = str(command or "").strip()
        if not command:
            raise ValueError("command is required")

        child_env = dict(os.environ)
        child_env.update({str(k): str(v) for k, v in (env or {}).items()})
        child_env.setdefault("PYTHONIOENCODING", "utf-8")

        popen_kwargs: dict[str, Any] = {
            "shell": argv is None,
            "cwd": cwd or None,
            "stdin": subprocess.DEVNULL,
            "stdout": subprocess.PIPE,
            "stderr": subprocess.STDOUT,
            "text": True,
            "encoding": "utf-8",
            "errors": "replace",
            "env": child_env,
            "bufsize": 1,
        }
        if _IS_WINDOWS:
            flags = getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0)
            if flags:
                popen_kwargs["creationflags"] = flags
        else:
            popen_kwargs["start_new_session"] = True

        try:
            proc = subprocess.Popen(argv if argv is not None else command, **popen_kwargs)
        except Exception as exc:  # noqa: BLE001
            raise RuntimeError(f"failed to start background command: {exc}") from exc

        with self._lock:
            self._seq += 1
            task_id = f"task_{self._seq}"
            task = Task(task_id, command, proc, kind=kind)
            self._tasks[task_id] = task
            self._order.append(task_id)

        reader = threading.Thread(
            target=_pump_output,
            args=(task,),
            name=f"bg-task-{task_id}",
            daemon=True,
        )
        reader.start()
        return task

    def get(self, task_id: str) -> Task | None:
        with self._lock:
            return self._tasks.get(str(task_id))

    def list(self) -> list[Task]:
        with self._lock:
            return [self._tasks[tid] for tid in self._order if tid in self._tasks]

    def snapshots(self) -> list[TaskInfo]:
        return [task.snapshot() for task in self.list()]

    def stop(self, task_id: str) -> bool:
        """停止运行中的任务(杀进程树)。返回 True = 本次真的杀了它。"""
        task = self.get(task_id)
        if task is None:
            return False
        if not task.mark_killed():
            return False
        self._kill(task)
        return True

    def kill_all(self) -> int:
        """停止所有运行中的任务,返回停掉的数量。"""
        stopped = 0
        for task in self.list():
            if task.mark_killed():
                self._kill(task)
                stopped += 1
        return stopped

    def cleanup_finished(self, max_age_seconds: float = 3600.0) -> int:
        """移除结束超过 ``max_age_seconds`` 的任务,返回移除数量。"""
        now = time.time()
        removed: list[str] = []
        with self._lock:
            for task_id in self._order:
                task = self._tasks.get(task_id)
                if task is None:
                    continue
                with task.lock:
                    finished = task.status in TERMINAL_STATUSES
                    end = task.end_time
                if finished and end is not None and now - end >= float(max_age_seconds):
                    removed.append(task_id)
            for task_id in removed:
                self._tasks.pop(task_id, None)
                try:
                    self._order.remove(task_id)
                except ValueError:
                    pass
        return len(removed)

    # ------------------------------------------------------------ 内部
    @staticmethod
    def _kill(task: Task) -> None:
        """杀整棵进程树(复用 K4 ``shell._kill_process_tree``)。"""
        proc = getattr(task, "proc", None)
        if proc is None:
            return
        try:
            from .shell import _kill_process_tree

            _kill_process_tree(proc)
        except Exception:  # noqa: BLE001
            try:
                proc.kill()
            except Exception:  # noqa: BLE001
                pass

# ================================================================ 单例
_MANAGER: TaskManager | None = None
_MANAGER_LOCK = threading.Lock()

def task_manager() -> TaskManager:
    """进程级任务管理器(懒创建,线程安全)。"""
    global _MANAGER
    with _MANAGER_LOCK:
        if _MANAGER is None:
            _MANAGER = TaskManager()
        return _MANAGER

def reset_task_manager(*, kill: bool = True) -> None:
    """清空单例(测试用)。默认先杀掉仍在跑的任务,避免污染后续用例。"""
    global _MANAGER
    with _MANAGER_LOCK:
        manager = _MANAGER
        _MANAGER = None
    if manager is not None and kill:
        try:
            manager.kill_all()
        except Exception:  # noqa: BLE001
            pass

def _shutdown_tasks() -> None:  # pragma: no cover - 进程退出钩子
    global _MANAGER
    with _MANAGER_LOCK:
        manager = _MANAGER
        _MANAGER = None
    if manager is not None:
        try:
            manager.kill_all()
        except Exception:  # noqa: BLE001
            pass

atexit.register(_shutdown_tasks)

# ================================================================ 工具
def _int_param(payload: dict[str, Any], key: str, default: int) -> int:
    """宽容地读一个可选整数参数。"""
    raw = payload.get(key)
    if raw is None or isinstance(raw, bool):
        return default
    try:
        return int(raw)
    except (TypeError, ValueError):
        return default

def _summary(command: str) -> str:
    text = " ".join(str(command or "").split())
    if len(text) > _COMMAND_SUMMARY_CHARS:
        return text[: _COMMAND_SUMMARY_CHARS - 3] + "..."
    return text

def _status_line(info: TaskInfo) -> str:
    line = f"{info.id} [{info.kind}] {info.status}"
    if info.status in (TASK_COMPLETED, TASK_FAILED):
        line += f" exit={info.exit_code}"
    return line

class TaskListTool:
    """``TaskList``:列出本进程启动过的后台任务。"""

    name = "TaskList"
    description = (
        """Lists the background tasks started in this session with their status, exit code, and command."""
    )
    input_schema: dict[str, Any] = {"type": "object", "properties": {}}

    def call(self, payload: dict[str, Any], *, workdir: str) -> ToolResult:
        try:
            infos = task_manager().snapshots()
            if not infos:
                return ToolResult.ok("No background tasks.")
            lines: list[str] = []
            for info in infos:
                line = _status_line(info)
                line += f"  {info.elapsed:.1f}s  lines={info.output_lines}"
                if info.dropped_lines:
                    line += f"(dropped={info.dropped_lines})"
                line += f"  {_summary(info.command)}"
                lines.append(line)
            return ToolResult.ok("\n".join(lines))
        except Exception as exc:  # noqa: BLE001
            return ToolResult.fail(f"TaskList failed: {exc}")

class TaskOutputTool:
    """``TaskOutput``:分页读取某个后台任务的输出。"""

    name = "TaskOutput"
    description = (
        """Reads the captured output of a background task started by Bash(run_in_background=True). Page with offset/limit; use Monitor for just the latest lines. The task keeps running while you read."""
    )
    input_schema: dict[str, Any] = {
        "type": "object",
        "properties": {
            "task_id": {"type": "string", "description": "后台任务 id,例如 task_1"},
            "offset": {
                "type": "integer",
                "description": "从第几行开始(0 开始,默认 0)",
            },
            "limit": {
                "type": "integer",
                "description": f"最多返回多少行(默认 {DEFAULT_OUTPUT_LIMIT})",
            },
        },
        "required": ["task_id"],
    }

    def call(self, payload: dict[str, Any], *, workdir: str) -> ToolResult:
        try:
            task_id = str(payload.get("task_id") or "").strip()
            if not task_id:
                return ToolResult.fail("Error: task_id is required")
            task = task_manager().get(task_id)
            if task is None:
                return ToolResult.fail(f'Error: unknown task "{task_id}"')
            offset = max(0, _int_param(payload, "offset", 0))
            limit = _int_param(payload, "limit", DEFAULT_OUTPUT_LIMIT)
            if limit <= 0:
                limit = DEFAULT_OUTPUT_LIMIT

            lines, first, total, dropped = task.output.slice(offset, limit)
            info = task.snapshot()
            header = f"[task {info.id} | {info.status}"
            if info.status in (TASK_COMPLETED, TASK_FAILED):
                header += f" | exit {info.exit_code}"
            header += "]"

            body: list[str] = []
            if dropped:
                body.append(f"[前面 {dropped} 行已被环形缓冲丢弃]")
            if lines:
                body.extend(lines)
            elif total == 0:
                body.append("(no output yet)")
            else:
                body.append(
                    f"[offset={offset} 超出范围:当前共 {total} 行,缓冲区从第 {first} 行开始]"
                )
            end = (offset if offset >= first else first) + len(lines)
            if lines and end < total:
                body.append(f"[还有 {total - end} 行,用 offset={end} 继续]")
            return ToolResult.ok(header + "\n" + "\n".join(body))
        except Exception as exc:  # noqa: BLE001
            return ToolResult.fail(f"TaskOutput failed: {exc}")

class TaskStopTool:
    """``TaskStop``:停止后台任务(杀进程树);已结束的任务幂等返回 ok。"""

    name = "TaskStop"
    description = (
        """Stops a running background task, killing its process tree. Pass a task_id, or omit it to stop all running tasks."""
    )
    input_schema: dict[str, Any] = {
        "type": "object",
        "properties": {
            "task_id": {
                "type": "string",
                "description": "要停止的任务 id;留空表示停止所有运行中的任务",
            }
        },
    }

    def call(self, payload: dict[str, Any], *, workdir: str) -> ToolResult:
        try:
            task_id = str(payload.get("task_id") or "").strip()
            manager = task_manager()
            if not task_id:
                stopped = manager.kill_all()
                if stopped:
                    return ToolResult.ok(f"已停止 {stopped} 个运行中的后台任务。")
                return ToolResult.ok("当前没有运行中的后台任务。")

            task = manager.get(task_id)
            if task is None:
                return ToolResult.fail(f'Error: unknown task "{task_id}"')
            if manager.stop(task_id):
                return ToolResult.ok(f"已停止后台任务 {task_id}(进程树已清理)。")
            info = task.snapshot()
            return ToolResult.ok(
                f"任务 {task_id} 已结束({info.status},exit={info.exit_code})。"
            )
        except Exception as exc:  # noqa: BLE001
            return ToolResult.fail(f"TaskStop failed: {exc}")

class MonitorTool:
    """``Monitor``:看后台任务最近 N 行输出。"""

    name = "Monitor"
    description = (
        """Shows the most recent lines of a background task's captured output (tail, unlike TaskOutput's paging). Marks an unterminated last line while the output is still being written."""
    )
    input_schema: dict[str, Any] = {
        "type": "object",
        "properties": {
            "task_id": {"type": "string", "description": "后台任务 id"},
            "lines": {
                "type": "integer",
                "description": f"最近多少行(默认 {DEFAULT_MONITOR_LINES})",
            },
        },
        "required": ["task_id"],
    }

    def call(self, payload: dict[str, Any], *, workdir: str) -> ToolResult:
        try:
            task_id = str(payload.get("task_id") or "").strip()
            if not task_id:
                return ToolResult.fail("Error: task_id is required")
            task = task_manager().get(task_id)
            if task is None:
                return ToolResult.fail(f'Error: unknown task "{task_id}"')
            count = _int_param(payload, "lines", DEFAULT_MONITOR_LINES)
            if count <= 0:
                count = DEFAULT_MONITOR_LINES
            lines, partial, partial_truncated = task.output.tail(min(count, 1000))
            info = task.snapshot()
            header = f"[monitor {info.id} | {info.status}]"
            body: list[str] = []
            if lines:
                body.extend(lines)
            if partial:
                note = "(最后一行尚未换行,输出可能仍在进行)"
                if partial_truncated:
                    note = "(最后一行尚未换行且过长,已截断;输出可能仍在进行)"
                body.append(note + ": " + partial[-1000:])
            if not lines and not partial:
                body.append("(no output yet)")
            return ToolResult.ok(header + "\n" + "\n".join(body))
        except Exception as exc:  # noqa: BLE001
            return ToolResult.fail(f"Monitor failed: {exc}")

def builtin_task_tools() -> dict[str, Any]:
    """构造 4 个后台任务工具。对应 Go 的 ``NewTaskOutput/TaskStop/TaskList/Monitor``。"""
    return {
        "TaskOutput": TaskOutputTool(),
        "TaskStop": TaskStopTool(),
        "TaskList": TaskListTool(),
        "Monitor": MonitorTool(),
    }

__all__ = [
    "DEFAULT_MAX_BYTES",
    "DEFAULT_MAX_LINES",
    "DEFAULT_MONITOR_LINES",
    "DEFAULT_OUTPUT_LIMIT",
    "OutputBuffer",
    "TASK_COMPLETED",
    "TASK_FAILED",
    "TASK_KILLED",
    "TASK_RUNNING",
    "TERMINAL_STATUSES",
    "Task",
    "TaskInfo",
    "TaskListTool",
    "TaskManager",
    "TaskOutputTool",
    "TaskStopTool",
    "MonitorTool",
    "builtin_task_tools",
    "reset_task_manager",
    "task_manager",
]