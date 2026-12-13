"""Python 版内核的协议入口:stdin 一个 JSON 请求 → stdout NDJSON 事件流。

逐行对照 ``kernel/main.go``(256 行,Go + norma SDK)实现,宿主
``rnet/agent/kernel.py`` 不需要改一行:它仍然起子进程、写一行 JSON、逐行读
NDJSON 事件。

## 输入(stdin,读一个 JSON 对象,读完即关闭)

```json
{"prompt":"...","system":["..."],"format":"openai","base_url":"...",
 "api_key":"...","model":"...","proxy":"...","max_turns":40,
 "workdir":"...","tools":["Read","Bash"],"permission_mode":"default",
 "timeout_seconds":600}
```

``tools`` 是**指针语义**:字段缺失 = 只读核心集 ``Read/LS/Glob/Grep``;
显式 ``[]`` = 一个工具都不给(planner 必须零工具,否则模型会去调工具)。

## 输出(stdout,一行一个 JSON,**每条立即 flush**)

```
{"kind":"text","text":"..."}
{"kind":"thinking","text":"..."}
{"kind":"tool_use","id":"...","name":"Bash","input":{...}}
{"kind":"tool_result","tool_use_id":"...","is_error":true,"text":"..."}
{"kind":"usage","input_tokens":1,"output_tokens":2,...}
{"kind":"result","reason":"completed","turns":3,"text":"..."}
```

字段映射与 ``omitempty`` 语义由 ``types.KernelEvent.to_dict()`` 负责。

## 退出码(宿主要靠它判断)

与 ``kernel/main.go`` 完全一致 —— Go 宿主只在三处 ``os.Exit``:``bad_request``
→ 2、``provider_error`` → 1、事件迭代器返回
错误 → 1;**其余终态都是 for-range 自然结束,Go 进程默认
exit 0**发完 ``result`` 就到达函数末尾,没有 ``os.Exit``)。
所以 reason 和退出码不是一一对应的:

| 情况 | reason | exit |
| --- | --- | --- |
| stdin JSON 解析失败 / prompt 空 / model 空 | ``bad_request`` | 2 |
| LLM 客户端构造失败 | ``provider_error`` | 1 |
| 运行中意外抛错 / 循环没有产出 result | ``error`` | 1 |
| 连不上 / 鉴权失败 / provider 报错 | ``model_error`` | **0** |
| 超时 | ``aborted_streaming`` | **0** |
| 正常结束 | ``completed`` / ``max_turns`` | 0 |
| 优雅取消(SIGTERM/SIGINT 置位取消标记) | ``cancelled`` | 0 |

> ``cancelled`` 的依据:norma 的 ``TerminalReason`` 里**没有** ``cancelled``
> (````;取消会变成 ``aborted_streaming`` /
> ``aborted_tools``,照样自然结束 → 0)。Python 的优雅取消是新增终态,按
> 「只有 bad_request 是 2、只有 error 是 1、其余都是 0」处理。宿主真正杀进程时
> 拿到的是信号退出码,根本看不到这条 result。

## 硬约束

1. **stdout 只放 NDJSON**。任何诊断信息(降级警告、信号、marshal 失败)一律写
   **stderr** —— 宿主解析器不认识非 JSON 行。
2. **每条事件写完立即 ``flush()``**。宿主机是边读边处理的,攒缓冲区会让它看起来
   卡住(和 ``RESP_BODY_LIMIT`` 那种「看起来对但没生效」是同一类坑)。
3. **Windows 上 stdout 用 UTF-8 且不翻译换行** —— 否则 ``\\n`` 会变 ``\\r\\n``,
   与 Go 版字节不一致。
4. **依赖模块全部延迟导入**。``llm.py`` / ``loop.py`` / ``tools/fs.py`` /
   ``tools/shell.py`` / ``permission.py`` / ``tools/custom.py`` 由其他工人并行写,
   缺失时降级而不是 ImportError 崩掉:
   - ``llm`` 缺失或构造失败 → ``provider_error`` + exit 1
   - ``loop`` 缺失 → ``result reason=error`` + exit 1
   - 工具模块缺失 → 跳过并写 stderr,继续跑
   - ``permission`` 缺失 → 不做权限检查(写 stderr 警告)

## 取消与超时

``main()`` 注册 SIGTERM / SIGINT → 置位 ``threading.Event`` 传给 ``Session``,
终态是 ``cancelled``(exit 0)。``timeout_seconds > 0`` 时用 ``threading.Timer``
到点置位同一个 Event,并把最终的 result 改写成
``reason=aborted_streaming, error=timeout``(exit 0)—— 与 Go 的
``context.WithTimeout`` 到期后 harness 给 ``ReasonAbortedStreaming`` 一致。
"""

from __future__ import annotations

import importlib
import json
import os
import signal
import sys
import threading
from dataclasses import replace
from typing import Any, TextIO

from .types import KernelEvent, KernelRequest, READONLY_TOOLS

#: 依赖模块的包前缀。``python -m rnet.kernel.main`` 时 ``__package__`` 是
#: ``rnet.kernel``;直接执行本文件时兜底写死。
_MODULE_PREFIX = __package__ or "rnet.kernel"

#: 可执行程序名(``--version`` 输出用)。
PROGRAM_NAME = "rnet-kernel"

#: 没有 ``rnet.__version__`` 时的兜底版本号。
_FALLBACK_VERSION = "dev"

#: 终态 reason → 进程退出码。依据 ``kernel/main.go`` 的全部出口:
#:
#: * ``bad_request`` → ``os.Exit(2)``
#: * ``provider_error`` → ``os.Exit(1)``
#: * 事件迭代器返回错误 → ``os.Exit(1)``;Python 照旧叫 ``error``)
#: * 其余终态(``completed`` / ``max_turns`` / ``model_error`` /
#:   ``aborted_streaming`` / ...)都走完 for-range 自然结束,Go 进程默认 **exit 0**
#:发完 result 之后没有 ``os.Exit``)。
#:
#: ``cancelled``:norma 的 ``TerminalReason`` 里没有这个值,
#: 取消会变成 ``aborted_streaming`` / ``aborted_tools`` → exit 0);Python 的优雅
#: 取消是新加的终态,按「非 bad_request、非 error → 0」同规则处理。
EXIT_CODES: dict[str, int] = {
    "bad_request": 2,
    "provider_error": 1,
    "error": 1,
}
#: 未列出的终态(completed / max_turns / model_error / aborted_streaming /
#: cancelled / ...)的默认退出码,与 Go 的自然结束一致。
DEFAULT_EXIT_CODE = 0

def exit_code_for(reason: str) -> int:
    """终态 reason → 进程退出码。映射依据见 :data:`EXIT_CODES`。"""
    return EXIT_CODES.get(str(reason or ""), DEFAULT_EXIT_CODE)

#: ``--help`` 的文本。写 stdout(不是协议模式,不需要 NDJSON)。
_USAGE = """\
用法: python -m rnet.kernel.main < request.json

从 stdin 读一个 JSON 请求,向 stdout 输出 NDJSON 事件流(一行一个 JSON)。
详细协议见 rnet/kernel/main.py 顶部注释与 kernel/main.go。

选项:
  -h, --help     显示本帮助
  -V, --version  显示版本号
"""

class BadRequest(Exception):
    """请求无法解码/校验失败。对应 Go 的 ``decode request`` 错误。"""

class EventWriter:
    """把 ``KernelEvent`` 写成 NDJSON,一行一条并立即 flush。"""

    def __init__(self, stream: TextIO) -> None:
        self._stream = stream

    def emit(self, event: KernelEvent) -> None:
        try:
            blob = json.dumps(
                event.to_dict(), ensure_ascii=False, separators=(",", ":")
            )
        except (TypeError, ValueError) as exc:  # 不该发生:to_dict 只吐基础类型
            _log(f"marshal event: {exc}")
            return
        self._stream.write(blob + "\n")
        self._stream.flush()

def _log(message: str, *, stderr: TextIO | None = None) -> None:
    """诊断信息只走 stderr —— stdout 是协议通道。"""
    stream = stderr if stderr is not None else sys.stderr
    try:
        stream.write(str(message) + "\n")
        stream.flush()
    except Exception:  # noqa: BLE001 - 日志失败不能影响主流程
        pass

def decode_request(raw: str) -> KernelRequest:
    """解析 stdin 文本。失败抛 ``BadRequest``(消息对齐 Go 的 ``decode request:``)。

    用 ``JSONDecoder.raw_decode`` 而不是 ``json.loads``:Go 的 ``Decoder.Decode``
    只读**第一个** JSON 值,后面跟垃圾也照常成功;``json.loads`` 则会报错。
    """
    text = str(raw or "").lstrip()
    if not text:
        raise BadRequest("decode request: unexpected end of JSON input")
    try:
        data, _end = json.JSONDecoder().raw_decode(text)
    except json.JSONDecodeError as exc:
        raise BadRequest(f"decode request: {exc}") from exc
    if not isinstance(data, dict):
        raise BadRequest("decode request: expected a JSON object")
    try:
        return KernelRequest.from_dict(data)
    except Exception as exc:  # noqa: BLE001 - 字段类型异常统一算 decode 失败
        raise BadRequest(f"decode request: {exc}") from exc

def _import_attr(module_name: str, attr: str) -> Any:
    """延迟导入并取属性。模块缺失/属性缺失都抛 ImportError。"""
    module = importlib.import_module(module_name)
    return getattr(module, attr)

def _load_llm_client(request: KernelRequest) -> Any:
    try:
        client_cls = _import_attr(f"{_MODULE_PREFIX}.llm", "LLMClient")
    except Exception as exc:  # noqa: BLE001
        raise _ProviderError(f"llm module unavailable: {exc}") from exc
    try:
        return client_cls(
            format=request.format,
            base_url=request.base_url,
            api_key=request.api_key,
            model=request.model,
            proxy=request.proxy,
        )
    except Exception as exc:  # noqa: BLE001
        raise _ProviderError(str(exc) or exc.__class__.__name__) from exc

class _ProviderError(Exception):
    """LLM 客户端拿不到(模块缺失或构造失败)。"""

def _fallback_tools(request: KernelRequest, *, stderr: TextIO) -> dict[str, Any]:
    """不依赖 ``tools/custom.py`` 的降级装配。对应 Go 的 ``buildTools``。

    ``request.tools is None`` → 只读核心集;显式列表 → 严格按名单,空数组 = 零工具;
    名单里不存在的名字跳过并写 stderr。
    """
    pool: dict[str, Any] = {}
    try:
        fs_tools = _import_attr(f"{_MODULE_PREFIX}.tools.fs", "builtin_fs_tools")()
        if isinstance(fs_tools, dict):
            pool.update(fs_tools)
        else:
            raise TypeError(f"builtin_fs_tools() 返回了 {type(fs_tools).__name__}")
    except Exception as exc:  # noqa: BLE001
        _log(f"warn: fs tools unavailable: {exc}", stderr=stderr)

    try:
        bash = _import_attr(f"{_MODULE_PREFIX}.tools.shell", "bash_tool")()
        pool[getattr(bash, "name", "Bash")] = bash
    except Exception as exc:  # noqa: BLE001
        _log(f"warn: bash tool unavailable: {exc}", stderr=stderr)

    wanted = list(READONLY_TOOLS) if request.tools is None else list(request.tools)
    selected: dict[str, Any] = {}
    for name in wanted:
        tool = pool.get(name)
        if tool is None:
            _log(f'unknown tool "{name}", skipped', stderr=stderr)
            continue
        selected[name] = tool
    return selected

def build_tools(request: KernelRequest, *, stderr: TextIO) -> dict[str, Any]:
    """装配本次运行的工具集。

    优先用 ``tools/custom.py`` 的 ``collect()`` —— 它负责把内置工具与 Python 侧
    注册的自定义工具(如 ``record_finding_retest_result``)合到同一个 dict 里。
    该模块缺失或 ``collect`` 失败时退回到「只用内置工具」的降级装配。
    """
    try:
        collect = _import_attr(f"{_MODULE_PREFIX}.tools.custom", "collect")
    except Exception:  # noqa: BLE001 - 自定义工具通道没写完属于正常并行状态
        return _fallback_tools(request, stderr=stderr)

    try:
        collected = collect(request.tools)
    except Exception as exc:  # noqa: BLE001
        _log(
            f"warn: custom tool collect() failed: {exc}; falling back to builtin tools",
            stderr=stderr,
        )
        return _fallback_tools(request, stderr=stderr)

    if not isinstance(collected, dict):
        _log(
            "warn: custom tool collect() returned "
            f"{type(collected).__name__}; falling back to builtin tools",
            stderr=stderr,
        )
        return _fallback_tools(request, stderr=stderr)
    return dict(collected)

def _build_permission(request: KernelRequest, *, stderr: TextIO) -> Any:
    """构造权限层。缺失时返回 ``None``(Session 约定 None = 不检查)并写 stderr。"""
    try:
        permission_cls = _import_attr(f"{_MODULE_PREFIX}.permission", "Permission")
        return permission_cls(
            request.permission_mode,
            workdir=request.workdir or os.getcwd(),
        )
    except Exception as exc:  # noqa: BLE001
        _log(
            f"warn: permission layer unavailable: {exc} (tool calls unchecked)",
            stderr=stderr,
        )
        return None

class _RunGuard:
    """取消 + 超时的公共标记。

    ``event`` 交给 ``Session``;``timed_out`` 让入口知道「这是超时结束」,
    从而把最终 result 改写成 ``reason=aborted_streaming, error=timeout``
    (与 Go 的 context 超时终态一致,exit 0)。
    """

    def __init__(self, cancel_event: threading.Event | None = None) -> None:
        self.event = cancel_event if cancel_event is not None else threading.Event()
        self.timed_out = False

    def trigger_timeout(self) -> None:
        self.timed_out = True
        self.event.set()

def _with_current_date(system: list[str]) -> list[str]:
    """往 system 里追加当前日期提醒。对应 Go/norma 的 ``currentDate`` 注入。

    **实现差异**:Go/norma 把它作为一条 ``role=user`` 的 ``<system-reminder>``
    消息插进 messages;Python 的 ``LLMClient.complete(system=...)`` 会把这里传入
    的每段拼进 system prompt,所以追加到 ``system`` 列表里**效果等价** ——
    模型同样能看到今天的日期,又不用改 ``loop.py`` 的 messages 组装。
    """
    from datetime import datetime

    today = datetime.now().strftime("%Y-%m-%d")
    return list(system) + [
        f"<system-reminder>\n# currentDate\nToday's date is {today}.\n</system-reminder>"
    ]

def _run_with_request(
    request: KernelRequest,
    *,
    writer: EventWriter,
    stderr: TextIO,
    cancel_event: threading.Event | None,
) -> int:
    """构造 LLM/Session 并推进事件流,返回退出码。"""
    # R7: 注入当前日期(实现差异见 ``_with_current_date``)。
    request = replace(request, system=_with_current_date(request.system))
    guard = _RunGuard(cancel_event)
    timer: threading.Timer | None = None
    if request.timeout_seconds > 0:
        timer = threading.Timer(
            float(request.timeout_seconds), guard.trigger_timeout
        )
        timer.daemon = True
        timer.start()
    try:
        tools = build_tools(request, stderr=stderr)

        try:
            client = _load_llm_client(request)
        except _ProviderError as exc:
            writer.emit(
                KernelEvent.result_event(
                    reason="provider_error", error=str(exc) or "provider error"
                )
            )
            return 1

        try:
            session_cls = _import_attr(f"{_MODULE_PREFIX}.loop", "Session")
        except Exception as exc:  # noqa: BLE001
            writer.emit(
                KernelEvent.result_event(
                    reason="error", error=f"loop module unavailable: {exc}"
                )
            )
            return 1

        permission = _build_permission(request, stderr=stderr)
        try:
            session = session_cls(
                client=client,
                request=request,
                tools=tools,
                permission=permission,
            )
        except Exception as exc:  # noqa: BLE001
            writer.emit(
                KernelEvent.result_event(reason="error", error=str(exc))
            )
            return 1

        try:
            events = session.prompt(cancel_event=guard.event)
        except Exception as exc:  # noqa: BLE001
            writer.emit(KernelEvent.result_event(reason="error", error=str(exc)))
            return 1

        try:
            for event in events:
                kind = getattr(event, "kind", "")
                if kind == "result":
                    if guard.timed_out:
                        # Go:context 到期 → harness 给 aborted_streaming(exit 0)。
                        writer.emit(
                            KernelEvent.result_event(
                                reason="aborted_streaming",
                                error="timeout",
                                turns=int(getattr(event, "turns", 0) or 0),
                                text=str(getattr(event, "text", "") or ""),
                            )
                        )
                        return exit_code_for("aborted_streaming")
                    writer.emit(event)
                    reason = getattr(event, "reason", "")
                    return exit_code_for(reason)
                writer.emit(event)
        except Exception as exc:  # noqa: BLE001 - 工具/循环的意外异常也要变成协议事件
            if guard.timed_out:
                writer.emit(
                    KernelEvent.result_event(
                        reason="aborted_streaming", error="timeout"
                    )
                )
                return exit_code_for("aborted_streaming")
            writer.emit(
                KernelEvent.result_event(
                    reason="error", error=str(exc) or exc.__class__.__name__
                )
            )
            return 1

        # 事件流正常结束却没有 result —— 循环实现有问题,但不能静默退出。
        if guard.timed_out:
            writer.emit(
                KernelEvent.result_event(
                    reason="aborted_streaming", error="timeout"
                )
            )
            return exit_code_for("aborted_streaming")
        writer.emit(
            KernelEvent.result_event(
                reason="error", error="session ended without result"
            )
        )
        return 1
    finally:
        if timer is not None:
            timer.cancel()

def run_request(
    request: KernelRequest,
    *,
    stdout: TextIO | None = None,
    stderr: TextIO | None = None,
    cancel_event: threading.Event | None = None,
) -> int:
    """跑一个已解析的请求,返回进程退出码。"""
    writer = EventWriter(stdout if stdout is not None else sys.stdout)
    return _run_with_request(
        request,
        writer=writer,
        stderr=stderr if stderr is not None else sys.stderr,
        cancel_event=cancel_event,
    )

def run(
    raw: str,
    *,
    stdout: TextIO | None = None,
    stderr: TextIO | None = None,
    cancel_event: threading.Event | None = None,
) -> int:
    """从 stdin 风格的原始文本跑一次请求,返回进程退出码。

    校验顺序与 Go 版一致:decode → prompt 空 → model 空 → 构造 LLM。
    """
    out = stdout if stdout is not None else sys.stdout
    err = stderr if stderr is not None else sys.stderr
    writer = EventWriter(out)
    try:
        request = decode_request(raw)
    except BadRequest as exc:
        writer.emit(KernelEvent.result_event(reason="bad_request", error=str(exc)))
        return 2

    if not request.prompt:
        writer.emit(
            KernelEvent.result_event(reason="bad_request", error="prompt is empty")
        )
        return 2
    if not request.model:
        writer.emit(
            KernelEvent.result_event(reason="bad_request", error="model is empty")
        )
        return 2

    return _run_with_request(
        request, writer=writer, stderr=err, cancel_event=cancel_event
    )

def _configure_stdio() -> None:
    """把 stdin/stdout/stderr 都切成 UTF-8,且不把 ``\\n`` 翻译成 ``\\r\\n``。

    - **stdin**:宿主 ``rnet/agent/kernel.py`` 用 ``encoding="utf-8"`` 写管道;
      Windows 上 Python 从管道读默认走 locale 编码(cp936 等),中文 prompt 会
      变成乱码。必须显式切 UTF-8。
    - **stdout/stderr**:Windows 文本模式默认 ``newline=None``(写时把 ``\\n``
      翻成 ``\\r\\n``),会让 NDJSON 与 Go 版字节不一致。

    ``reconfigure`` 不支持的流(测试里的 ``StringIO``)静默跳过。
    """
    for stream in (sys.stdout, sys.stderr):
        reconfigure = getattr(stream, "reconfigure", None)
        if reconfigure is None:
            continue
        try:
            reconfigure(encoding="utf-8", errors="replace", newline="\n")
        except (ValueError, OSError, AttributeError):
            pass

    stdin = getattr(sys, "stdin", None)
    stdin_reconfigure = getattr(stdin, "reconfigure", None)
    if stdin_reconfigure is not None:
        try:
            stdin_reconfigure(encoding="utf-8", errors="replace")
        except (ValueError, OSError, AttributeError):
            pass

def _install_signal_handlers(cancel_event: threading.Event) -> None:
    """SIGTERM / SIGINT → 置位取消标记。受限环境(非主线程/无信号)静默跳过。"""

    def _handle(signum: int, _frame: Any) -> None:
        _log(f"warn: signal {signum} received, cancelling")
        cancel_event.set()

    for name in ("SIGTERM", "SIGINT"):
        sig = getattr(signal, name, None)
        if sig is None:
            continue
        try:
            signal.signal(sig, _handle)
        except (ValueError, OSError, RuntimeError):
            # 非主线程 / 平台不支持 → 宿主仍然能靠杀进程取消。
            pass

def version() -> str:
    """读 ``rnet.__version__``,读不到就返回 ``dev``。"""
    try:
        from rnet import __version__

        return str(__version__) or _FALLBACK_VERSION
    except Exception:  # noqa: BLE001
        return _FALLBACK_VERSION

def main(argv: list[str] | None = None) -> int:
    """进程入口。返回退出码(``python -m`` 时由 ``sys.exit`` 采纳)。"""
    args = list(sys.argv[1:] if argv is None else argv)
    if "--version" in args or "-V" in args:
        _configure_stdio()
        sys.stdout.write(f"{PROGRAM_NAME} {version()}\n")
        sys.stdout.flush()
        return 0
    if "--help" in args or "-h" in args:
        _configure_stdio()
        sys.stdout.write(_USAGE)
        sys.stdout.flush()
        return 0

    _configure_stdio()
    cancel_event = threading.Event()
    _install_signal_handlers(cancel_event)
    try:
        raw = sys.stdin.read()
    except Exception as exc:  # noqa: BLE001 - 读 stdin 失败也算 bad_request
        EventWriter(sys.stdout).emit(
            KernelEvent.result_event(
                reason="bad_request", error=f"decode request: {exc}"
            )
        )
        return 2
    return run(raw, stdout=sys.stdout, stderr=sys.stderr, cancel_event=cancel_event)

if __name__ == "__main__":
    sys.exit(main())