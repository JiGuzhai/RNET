"""内核装配层:通过**后端注册表**选择实现,默认同进程跑 Python 内核。

必须同进程的原因:自定义工具通道是**进程级注册表**,子进程(``python -m
rnet.kernel.main`` 或 Go ``rnet-kernel.exe``)看不到宿主注册的工具,复测等闭包工具
就调不动。

后端选择交给 :mod:`rnet.agent.kernel_registry`(热插拔):``norma_python``(同进程
Python,默认)/ ``norma_go``(子进程 JSON lines)/ ``rnet``(RNET 原生内核:六角色
提示词 + 复用本模块的薄执行层)。解析顺序:请求上的 ``kernel_backend`` > ``RNET_KERNEL_BACKEND``
环境变量(兼容旧 ``python``/``go`` 取值) > 任务级 > 全局 ``settings.kernel_backend``
> 默认。每次 ``run_events`` 都重新解析并新建后端实例,切换后下一次 run 就生效。

**线程模型**:``run_events`` 是同步生成器,在**调用线程**里跑 LLM 与工具。绝不能在
asyncio 事件循环线程里直接消费,否则一轮对话期间整个 HTTP 服务被冻住;现有调用方
(chat / engine / task_chat)都已放进工作线程。

**取消/超时**:``cancel_event`` 传给 ``loop.Session.prompt()``,循环在每轮开始、模型
返回后、每个工具执行前检查;超时用 ``threading.Timer`` 置位同一标记,并把终态改写成
``reason="aborted_streaming", error="timeout"``。

**异常语义**:任何异常(含 LLM 客户端/工具/权限装配失败)都转成
``KernelEvent.result_event(reason="error", ...)``,绝不抛给宿主循环。字段与
``kernel/main.go`` 对齐,调用方看到的事件种类与终态 reason 不变。"""

from __future__ import annotations

import json
import logging
import os
import queue
import subprocess
import threading
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Iterator

from . import kernel_registry

log = logging.getLogger(__name__)

#: 默认 kernel 可执行文件路径(相对仓库根,仅 Go 回退用)。
DEFAULT_KERNEL_RELATIVE = Path("kernel") / "rnet-kernel.exe"
#: Go 内核可执行文件覆盖(仅 Go 回退用)。
KERNEL_BIN_ENV = "RNET_KERNEL_BIN"
#: 后端选择环境变量:取值见 :mod:`rnet.agent.kernel_registry`
#: (``norma_python`` / ``norma_go`` / ``rnet``,旧 ``python``/``go`` 仍映射)。
KERNEL_BACKEND_ENV = "RNET_KERNEL_BACKEND"
#: 旧后端取值(兼容保留;新代码请用 :data:`rnet.agent.kernel_registry.BACKEND_NAMES`)。
BACKEND_PYTHON = "python"
BACKEND_GO = "go"
#: 单次运行的事件上限(防止内核失控时无限刷屏)。
MAX_EVENTS = 100_000
#: Python 内核的 LLM 默认超时(秒);``request.timeout_seconds`` 为 0 时用它。
DEFAULT_LLM_TIMEOUT_SECONDS = 600.0

#: 工具白名单:只读集与完整集。
READ_TOOLS = ["Read", "LS", "Glob", "Grep"]
FULL_TOOLS = ["Read", "LS", "Glob", "Grep", "Write", "Edit", "MultiEdit", "Bash"]


class KernelError(Exception):
    """内核不可用或运行失败。"""


@dataclass(slots=True)
class KernelRequest:
    """一次内核运行请求。"""

    prompt: str = ""
    system: list[str] = field(default_factory=list)
    format: str = "openai"
    base_url: str = ""
    api_key: str = ""
    model: str = ""
    proxy: str = ""
    max_turns: int = 40
    workdir: str = ""
    tools: list[str] = field(default_factory=list)
    permission_mode: str = "default"
    timeout_seconds: int = 0
    #: 本次运行使用的内核后端名(空 = 按请求外层的解析结果/环境变量/默认)。
    #: 由调用方在**每次 run 前**解析后填进来(见 kernel_registry.resolve_for),
    #: 这样切换后端不需要重启进程。
    kernel_backend: str = ""
    #: 角色键(earer/planner/reminder/worker-recon/worker-exploit/worker-report)。
    #: 只有原生 ``rnet`` 内核读取；其它后端忽略。空 = 默认角色。
    agent_key: str = ""
    #: 逻辑层:``agent`` / ``worker``。宿主用于活动/事件归类,内核可忽略。
    layer: str = ""

    def to_payload(self) -> dict[str, Any]:
        """Go 回退路径的线上载荷(字段名与 ``kernel/main.go`` 对齐)。"""
        return {
            "prompt": self.prompt,
            "system": list(self.system),
            "format": self.format,
            "base_url": self.base_url,
            "api_key": self.api_key,
            "model": self.model,
            "proxy": self.proxy,
            "max_turns": self.max_turns,
            "workdir": self.workdir,
            "tools": list(self.tools),
            "permission_mode": self.permission_mode,
            "timeout_seconds": self.timeout_seconds,
        }


@dataclass(slots=True)
class KernelEvent:
    """内核输出的一个事件(kernel/main.go 的 OutEvent)。"""

    kind: str = ""
    text: str = ""
    id: str = ""
    name: str = ""
    input: Any = None
    tool_use_id: str = ""
    is_error: bool = False
    reason: str = ""
    turns: int = 0
    error: str = ""
    input_tokens: int = 0
    output_tokens: int = 0
    cache_read_tokens: int = 0
    #: 事件所属层:``agent`` / ``worker``（原生内核按角色盖；其它后端为空）。
    layer: str = ""
    cache_write_tokens: int = 0

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "KernelEvent":
        return cls(
            kind=str(data.get("kind") or ""),
            text=str(data.get("text") or ""),
            id=str(data.get("id") or ""),
            name=str(data.get("name") or ""),
            input=data.get("input"),
            tool_use_id=str(data.get("tool_use_id") or ""),
            is_error=bool(data.get("is_error")),
            reason=str(data.get("reason") or ""),
            turns=int(data.get("turns") or 0),
            error=str(data.get("error") or ""),
            input_tokens=int(data.get("input_tokens") or 0),
            output_tokens=int(data.get("output_tokens") or 0),
            cache_read_tokens=int(data.get("cache_read_tokens") or 0),
            cache_write_tokens=int(data.get("cache_write_tokens") or 0),
        )

    @property
    def total_tokens(self) -> int:
        return self.input_tokens + self.output_tokens

    @classmethod
    def result_event(
        cls, *, reason: str, turns: int = 0, text: str = "", error: str = ""
    ) -> "KernelEvent":
        """构造终态事件(与 ``rnet.kernel.types.KernelEvent.result_event`` 一致)。"""
        return cls(kind="result", reason=reason, turns=turns, text=text, error=error)


def kernel_path() -> Path:
    """解析 Go 内核可执行文件路径(仅 Go 回退路径使用)。

    优先级:``RNET_KERNEL_BIN`` 环境变量 > 仓库根的 ``kernel/rnet-kernel.exe``。
    """
    override = os.environ.get(KERNEL_BIN_ENV, "").strip()
    if override:
        return Path(override)
    # rnet/agent/kernel.py → 仓库根 = parents[2]
    repo_root = Path(__file__).resolve().parents[2]
    return repo_root / DEFAULT_KERNEL_RELATIVE


def kernel_backend() -> str:
    """当前默认后端名(``norma_python`` / ``norma_go`` / ``rnet``)。

    兼容说明:旧取值 ``python``/``go`` 仍可通过 ``RNET_KERNEL_BACKEND`` 设置,
    由 :mod:`rnet.agent.kernel_registry` 映射到新名字。
    """
    return kernel_registry.default_name()


def kernel_available(name: str | None = None) -> tuple[bool, str]:
    """报告某个后端是否可用。返回 (可用, 说明)。

    ``name`` 为空时检查默认后端。可用性由后端自己判断:
    ``norma_python`` 看 ``llm``/``loop`` 能否导入;``norma_go`` 看 Go 可执行
    文件是否存在/可执行(缺失时返回 ``(False, "not available: ...")``,
    **不抛异常**)。未知后端同样返回 ``(False, 原因)``。
    """
    backend_name = str(name or "").strip() or kernel_registry.default_name()
    return kernel_registry.backend_available(backend_name)


# ================================================================ 同进程路径
class _RunGuard:
    """取消 + 超时的公共标记。

    ``event`` 交给 ``loop.Session.prompt()``;``timed_out`` 让装配层把"因超时被
    取消"的终态改写成 ``reason="aborted_streaming", error="timeout"``
    (与 Go 内核的 context 超时终态一致)。
    """

    def __init__(self, cancel_event: Any = None) -> None:
        self.event = cancel_event if cancel_event is not None else threading.Event()
        self.timed_out = False

    def trigger_timeout(self) -> None:
        self.timed_out = True
        self.event.set()


def _coerce_event(raw: Any) -> KernelEvent:
    """把内核产出的任意事件对象归一化成宿主自己的 ``KernelEvent``。"""
    if isinstance(raw, KernelEvent):
        return raw
    if isinstance(raw, dict):
        return KernelEvent.from_dict(raw)
    to_dict = getattr(raw, "to_dict", None)
    if callable(to_dict):
        try:
            data = to_dict()
        except Exception:  # noqa: BLE001 - 归一化失败再退回属性读取
            data = None
        if isinstance(data, dict):
            return KernelEvent.from_dict(data)
    return KernelEvent(
        kind=str(getattr(raw, "kind", "") or ""),
        text=str(getattr(raw, "text", "") or ""),
        id=str(getattr(raw, "id", "") or ""),
        name=str(getattr(raw, "name", "") or ""),
        input=getattr(raw, "input", None),
        tool_use_id=str(getattr(raw, "tool_use_id", "") or ""),
        is_error=bool(getattr(raw, "is_error", False)),
        reason=str(getattr(raw, "reason", "") or ""),
        turns=int(getattr(raw, "turns", 0) or 0),
        error=str(getattr(raw, "error", "") or ""),
        input_tokens=int(getattr(raw, "input_tokens", 0) or 0),
        output_tokens=int(getattr(raw, "output_tokens", 0) or 0),
        cache_read_tokens=int(getattr(raw, "cache_read_tokens", 0) or 0),
        cache_write_tokens=int(getattr(raw, "cache_write_tokens", 0) or 0),
    )


def _collect_tools(request: KernelRequest) -> dict[str, Any]:
    """按请求的工具名收集内置 + 同进程自定义工具。

    ``tools is None`` 保留 ``rnet.kernel.types`` 的指针语义(= 只读核心集);
    ``tools == []`` 表示**零工具**(planner / goal-split 依赖这个语义)。
    """
    names = request.tools if isinstance(request.tools, list) else None
    try:
        from ..kernel.tools.custom import collect

        return collect(names)
    except Exception as exc:  # noqa: BLE001 - 自定义通道异常时退回内置工具
        log.warning("[kernel] 自定义工具收集失败(%s),退回到内置工具装配", exc)
    wanted = list(READ_TOOLS) if names is None else [str(name) for name in names]
    pool: dict[str, Any] = {}
    try:
        from ..kernel.tools.fs import builtin_fs_tools

        pool.update(builtin_fs_tools())
    except Exception as exc:  # noqa: BLE001
        log.warning("[kernel] 文件工具不可用: %s", exc)
    try:
        from ..kernel.tools.shell import bash_tool

        bash = bash_tool()
        pool[getattr(bash, "name", "Bash")] = bash
    except Exception as exc:  # noqa: BLE001
        log.warning("[kernel] Bash 工具不可用: %s", exc)
    return {name: pool[name] for name in wanted if name in pool}


def _build_permission(request: KernelRequest) -> Any:
    """构造权限层。缺失时返回 ``None``(= 不检查)并记 warning。"""
    try:
        from ..kernel.permission import Permission

        return Permission(
            request.permission_mode,
            workdir=request.workdir or os.getcwd(),
        )
    except Exception as exc:  # noqa: BLE001
        log.warning("[kernel] 权限层不可用: %s(工具调用不做权限检查)", exc)
        return None


def _build_llm_client(kernel_llm: Any, request: KernelRequest) -> Any:
    """构造 Python 内核的 LLM 客户端。"""
    timeout = request.timeout_seconds or DEFAULT_LLM_TIMEOUT_SECONDS
    return kernel_llm.LLMClient(
        format=request.format,
        base_url=request.base_url,
        api_key=request.api_key,
        model=request.model,
        proxy=request.proxy,
        timeout=timeout,
    )


def _finish_side_capture(capture: Any, session: Any) -> None:
    """run 结束(正常/异常)把最后一个快照 Finish 并发布(失败只记日志)。"""
    if capture is None:
        return
    try:
        messages = list(getattr(session, "messages", None) or [])
        capture.finish(messages)
    except Exception as exc:  # noqa: BLE001 - 观测不能影响主 run
        log.warning("[kernel] 侧问快照 Finish 失败: %s", exc)


def _run_events_python(
    request: KernelRequest,
    on_event: Callable[[KernelEvent], None] | None = None,
    cancel_event: Any = None,
) -> Iterator[KernelEvent]:
    """同进程驱动 Python 内核(``rnet.kernel``)。同步执行,见模块 docstring。"""
    try:
        from ..kernel import llm as kernel_llm
        from ..kernel import loop as kernel_loop
    except Exception as exc:  # noqa: BLE001
        yield KernelEvent.result_event(
            reason="error", error=f"python 内核不可用: {exc}"
        )
        return

    guard = _RunGuard(cancel_event)
    timer: threading.Timer | None = None
    timeout_seconds = int(getattr(request, "timeout_seconds", 0) or 0)
    if timeout_seconds > 0:
        timer = threading.Timer(float(timeout_seconds), guard.trigger_timeout)
        timer.daemon = True
        timer.start()

    emitted = 0
    try:
        try:
            client = _build_llm_client(kernel_llm, request)
        except Exception as exc:  # noqa: BLE001
            yield KernelEvent.result_event(
                reason="error", error=f"failed to build LLM client: {exc}"
            )
            return

        # 侧问快照捕获:宿主在 _llm_config 里给本线程装了一次性捕获器;有就把
        # provider 包一层(等价 ARTEX 的 Attach+Bind),run 结束时 Finish 落库。
        capture: Any = None
        try:
            from ..sidequestion import capture as side_capture

            capture = side_capture.take_pending_capture()
            if capture is not None:
                client = side_capture.wrap_client(client, capture)
        except Exception as exc:  # noqa: BLE001 - 捕获初始化失败不影响主 run
            log.warning("[kernel] 侧问快照捕获初始化失败: %s", exc)

        session: Any = None
        try:
            tool_map = _collect_tools(request)
            permission = _build_permission(request)
            session = kernel_loop.Session(
                client=client,
                request=request,
                tools=tool_map,
                permission=permission,
            )
            events = session.prompt(cancel_event=guard.event)
        except Exception as exc:  # noqa: BLE001
            yield KernelEvent.result_event(
                reason="error", error=str(exc) or exc.__class__.__name__
            )
            return

        try:
            for raw_event in events:
                emitted += 1
                if emitted > MAX_EVENTS:
                    yield KernelEvent.result_event(
                        reason="error",
                        error=f"内核事件超过 {MAX_EVENTS} 条,已终止",
                    )
                    return
                event = _coerce_event(raw_event)
                if guard.timed_out and event.kind == "result":
                    # 超时:循环只会给 cancelled,改写为 aborted_streaming/timeout,
                    # 与 Go 的 context 超时终态(ReasonAbortedStreaming)一致。
                    event = KernelEvent.result_event(
                        reason="aborted_streaming",
                        error="timeout",
                        turns=event.turns,
                        text=event.text,
                    )
                if on_event is not None:
                    on_event(event)
                yield event
        except Exception as exc:  # noqa: BLE001 - AuthError/RetryableError/其它
            yield KernelEvent.result_event(
                reason="error", error=str(exc) or exc.__class__.__name__
            )
        finally:
            _finish_side_capture(capture, session)
    finally:
        if timer is not None:
            timer.cancel()


# ================================================================ Go 回退路径
def _run_events_go(
    request: KernelRequest,
    on_event: Callable[[KernelEvent], None] | None = None,
    cancel_event: Any = None,
) -> Iterator[KernelEvent]:
    """旧实现:起 Go 内核子进程,写一行 JSON、逐行读 NDJSON。

    ``RNET_KERNEL_BACKEND=go`` 时才走这里。取消靠 kill 子进程;不能调用同进程
    注册的自定义工具(见模块 docstring)。
    """
    path = kernel_path()
    if not path.exists():
        raise KernelError(f"内核不存在: {path}（先 cd kernel && go build）")

    try:
        process = subprocess.Popen(
            [str(path)],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            encoding="utf-8",
            errors="replace",
            bufsize=1,
        )
    except OSError as exc:
        raise KernelError(f"启动内核失败: {exc}") from exc

    assert process.stdin is not None
    assert process.stdout is not None
    assert process.stderr is not None

    # stderr 在后台线程里读,避免管道写满阻塞子进程
    stderr_lines: list[str] = []

    def _drain_stderr() -> None:
        for line in process.stderr:
            stderr_lines.append(line.rstrip())
            if len(stderr_lines) <= 50:   # 只记前 50 行,防止刷爆内存
                log.debug("[kernel] %s", line.rstrip())

    drainer = threading.Thread(target=_drain_stderr, daemon=True)
    drainer.start()

    try:
        process.stdin.write(json.dumps(request.to_payload(), ensure_ascii=False))
        process.stdin.close()
    except OSError as exc:
        process.kill()
        raise KernelError(f"写入内核请求失败: {exc}") from exc

    # stdout 由一个独立线程搬进队列 —— 直接 ``for line in process.stdout`` 会阻塞，
    # 取消标记要等内核自己吐一行才看得到（内核在等 LLM 时可能几十秒不输出）。
    stdout_queue: queue.Queue[str | None] = queue.Queue()

    def _pump_stdout() -> None:
        try:
            assert process.stdout is not None
            for raw_line in process.stdout:
                stdout_queue.put(raw_line)
        finally:
            stdout_queue.put(None)  # EOF 哨兵

    pumper = threading.Thread(target=_pump_stdout, daemon=True)
    pumper.start()

    emitted = 0
    try:
        while True:
            if cancel_event is not None and cancel_event.is_set():
                log.info("[kernel] 收到取消信号，终止子进程 pid=%s", process.pid)
                process.kill()
                return
            try:
                line = stdout_queue.get(timeout=0.2)
            except queue.Empty:
                continue
            if line is None:
                break
            line = line.strip()
            if not line:
                continue
            emitted += 1
            if emitted > MAX_EVENTS:
                process.kill()
                raise KernelError(f"内核事件超过 {MAX_EVENTS} 条,已终止")
            try:
                payload = json.loads(line)
            except ValueError:
                log.warning("[kernel] 无法解析的行: %s", line[:200])
                continue
            if not isinstance(payload, dict):
                continue
            event = KernelEvent.from_dict(payload)
            if on_event is not None:
                on_event(event)
            yield event
    finally:
        try:
            process.wait(timeout=10)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait(timeout=5)
        drainer.join(timeout=2)
        # 显式关闭管道,否则每次运行都会漏一个文件句柄
        for stream in (process.stdout, process.stderr):
            try:
                if stream is not None:
                    stream.close()
            except OSError:
                pass

    if process.returncode not in (0, None) and emitted == 0:
        detail = " | ".join(stderr_lines[-5:]) or "(无 stderr)"
        raise KernelError(f"内核异常退出 code={process.returncode}: {detail}")


# ================================================================ 公共入口
def run_events(
    request: KernelRequest,
    on_event: Callable[[KernelEvent], None] | None = None,
    cancel_event: Any = None,
) -> Iterator[KernelEvent]:
    """运行内核并把事件逐条产出(生成器)。

    后端由 ``request.kernel_backend`` 指定(空则按环境变量/默认解析),通过
    :mod:`rnet.agent.kernel_registry` 取**新实例**执行 —— 切换后端后下一次
    调用即生效,不需要重启。调用方必须把生成器消费完,并且**必须在线程池/
    工作线程里消费**(同步执行,会阻塞当前线程;见模块 docstring 的线程模型)。

    ``cancel_event``:任何有 ``is_set()`` 的对象(通常 ``threading.Event``)。
    同进程路径把它直接交给 ``loop.Session.prompt()``(协程式取消,不再杀进程);
    Go 回退路径仍然每 0.2 秒轮询并 kill 子进程。

    异常:后端不可用(例如本机没编 ``norma_go``、名字写错)时**不抛异常**,
    而是产出一条 ``result(reason="error", error="... not available ...")``,
    宿主拿到的仍是正常的事件流。实现内部的异常照旧转成 ``result`` 事件;
    只有 ``_run_events_go`` 的直接调用方会看到 ``KernelError``。
    """
    name = (
        str(getattr(request, "kernel_backend", "") or "").strip()
        or kernel_registry.default_name()
    )
    ok, note = kernel_registry.backend_available(name)
    if not ok:
        message = f"内核后端 {name!r} 不可用: {note}"
        log.warning("[kernel] %s", message)
        yield KernelEvent.result_event(reason="error", error=message)
        return
    yield from kernel_registry.run(
        name, request, cancel=cancel_event, on_event=on_event
    )


@dataclass(slots=True)
class KernelResult:
    """一次运行的汇总。"""

    text: str = ""
    reason: str = ""
    turns: int = 0
    error: str = ""
    usage_events: list[KernelEvent] = field(default_factory=list)
    tool_calls: list[KernelEvent] = field(default_factory=list)
    tool_results: list[KernelEvent] = field(default_factory=list)
    events: list[KernelEvent] = field(default_factory=list)

    @property
    def ok(self) -> bool:
        return not self.error and self.reason == "completed"


def run_once(
    request: KernelRequest,
    cancel_event: Any = None,
    on_event: Callable[[KernelEvent], None] | None = None,
) -> KernelResult:
    """跑一次并返回汇总；``on_event`` 非空时逐事件回调（流式显示）。

    ``cancel_event`` 透传给 ``run_events`` —— 置位后同进程循环会提前产出
    ``result(cancelled)``(超时则被改写成 ``result(error/timeout)``),这里返回的
    ``result.reason`` / ``result.error`` 反映实际终态。阻塞当前线程,调用约定与
    ``run_events`` 相同。
    """
    result = KernelResult()
    for event in run_events(request, cancel_event=cancel_event):
        if on_event is not None:
            try:
                on_event(event)
            except Exception:  # noqa: BLE001 - 显示回调不能打断内核
                pass
        result.events.append(event)
        if event.kind == "text":
            result.text += event.text
        elif event.kind == "usage":
            result.usage_events.append(event)
        elif event.kind == "tool_use":
            result.tool_calls.append(event)
        elif event.kind == "tool_result":
            result.tool_results.append(event)
        elif event.kind == "result":
            result.reason = event.reason
            result.turns = event.turns
            if event.error:
                result.error = event.error
            if event.text and not result.text:
                result.text = event.text
    return result


# 导入本模块即注册三个内置后端(注册表为空时 _ensure_defaults 也会自举)。
kernel_registry.register_defaults()


__all__ = [
    "BACKEND_GO",
    "BACKEND_PYTHON",
    "DEFAULT_KERNEL_RELATIVE",
    "DEFAULT_LLM_TIMEOUT_SECONDS",
    "FULL_TOOLS",
    "KERNEL_BACKEND_ENV",
    "KERNEL_BIN_ENV",
    "KernelError",
    "KernelEvent",
    "KernelRequest",
    "KernelResult",
    "MAX_EVENTS",
    "READ_TOOLS",
    "kernel_available",
    "kernel_backend",
    "kernel_path",
    "kernel_registry",
    "run_events",
    "run_once",
]