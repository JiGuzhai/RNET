"""Agent 循环:多轮 tool_use 驱动。替代 norma 的 ``agentcore.Session``。

对应 Go 侧:

========================  ==========================================
Go                        本文件
========================  ==========================================
``Session.prompt``(流式入口)
``Session._run``(while 轮次主循环)
``_result``(终态事件 ``result``)
``RESULT_*`` 常量(本文件只用任务契约里的四个)
========================  ==========================================

一轮对话:

    user prompt
      │
      ├─► client.complete(system, messages, tools)   ← 第 N 轮
      │      └─ (assistant message, usage)
      │            ├─ 没有 tool_calls ──► result(completed)
      │            └─ 有 tool_calls ──► 逐个 tool_use / tool_result
      │                                  文本结果作为 tool 消息塞回对话
      └─► 直到轮次用完 ──► result(max_turns)

**与 Go 的差异**:

- Go 用 ``context.Context`` 取消;Python 用任何带 ``is_set()`` 的对象
  (通常是 ``threading.Event``),在每轮开始、模型返回后、每个工具执行前检查。
  ``client`` 提供 ``cancel()`` 时,``prompt()`` 还会起一个 watcher 线程,
  取消标记一置位就打断**阻塞中**的 LLM 调用(``llm.py`` 会关掉活跃 HTTP
  连接),这样超时/停止不用等 HTTP 自己返回。
- Go 的 ``harness.Query`` 边流式边发 text/thinking 增量;本文件拿到的
  ``client.complete()`` 是**非流式聚合结果**,所以同一轮的 text/thinking 在整轮
  返回后一次性发出。事件种类、字段、终态原因与宿主解析器完全一致。
- ``tool_calls`` 里的调用既支持 ``{"id","name","input"}`` 中间形状(``types``
  约定的形状),也兼容 ``{"id","function":{"name","arguments"}}`` 的 OpenAI 原始形状。
- ``usage`` 事件的位置与 Go 一致:**每轮内容/工具之后**再发,即
  ``text → [tool_use → tool_result] → usage``(usage 是"这一轮消耗了多少",
  不能先报账)。数值仍是**本轮的**用量,不是 Go harness 的累计值 —— 宿主当前
  不消费 usage 数值,K8 对拍也忽略数值,这里只对齐位置。

**错误语义**(任务契约,宿主 ``rnet/agent/kernel.py`` 依赖):

终端 reason 与 Go 的 ``harness.TerminalReason`` 对齐:

=====================  ==============================================
情况                   产出
=====================  ==============================================
模型正常结束           ``result(completed)`` + 最终文本
轮次用完               ``result(max_turns)``
取消                   ``result(cancelled)``(不重试、不继续)
``AuthError``          ``result(model_error)``(不重试)
``RetryableError``     重试 1 次(退避);仍失败时按消息分类 ——
                       超时类 → ``aborted_streaming``,
                       其余(网络/429/5xx)→ ``model_error``
其他 ``KernelError``   ``result(model_error)``(Go 的 ``ReasonModelError``)
非 ``KernelError``     ``result(error)``(绝不让异常从生成器里冒出来)
=====================  ==============================================

**为什么不是「所有 KernelError 都 error」**:宿主要按 reason 分支 ——
``model_error`` 提示「检查 LLM 配置」、``aborted_streaming`` 提示「可重试」,
统一成 ``error`` 就分不清了(这是 K8 对拍发现的 D3)。
"""

from __future__ import annotations

import json
import logging
import threading
import time
from typing import Any

from .types import (
    DEFAULT_MAX_TURNS,
    AuthError,
    EventIterator,
    KernelError,
    KernelEvent,
    KernelRequest,
    Message,
    RetryableError,
    Tool,
    ToolResult,
)

log = logging.getLogger(__name__)

#: ``RetryableError`` 的重试次数(任务契约:1 次)。
MAX_RETRIES = 1
#: 重试退避秒数。测试用 ``mock.patch.object`` 改成 0 避免真等。
RETRY_BACKOFF_SECONDS = 1.0
#: 退避期间检查取消的粒度(秒)。取消不用等满整个退避。
_CANCEL_POLL_SECONDS = 0.05
#: 取消 watcher 的轮询间隔(秒)。置位后最迟这么久打断进行中的 LLM 调用。
CANCEL_POLL_SECONDS = 0.05

#: 工具身份信息缺失时的兜底 schema。
_EMPTY_SCHEMA: dict[str, Any] = {"type": "object", "properties": {}}

class _Cancelled(Exception):
    """内部信号:重试退避期间收到取消。"""

#: 哪些错误消息算「超时/中断」。Go 的 harness 用 ``ctx.Err()`` 区分
#: (````):上下文结束 → ``aborted_streaming``,其余 provider
#: 失败 → ``model_error``。Python 的 LLM 适配层把「网络 / 429 / 5xx / 超时」
#: 都包成 ``RetryableError``,类型上分不开,只能看消息 —— 超时消息里一定带这些词。
_TIMEOUT_MARKERS = ("timeout", "timed out", "deadline", "超时")

def _is_timeout_error(exc: BaseException) -> bool:
    text = str(exc).lower()
    return any(marker in text for marker in _TIMEOUT_MARKERS)

def _reason_for_error(exc: BaseException) -> str:
    """模型调用异常 → 终态 reason(对齐 Go 的 terminal reason)。

    - ``AuthError`` / 其他 ``KernelError``(网络、429、5xx…)→ ``model_error``
 (Go: ```` 的 ``ReasonModelError``)
    - 消息里带超时/中断标记的 ``KernelError`` → ``aborted_streaming``
 (Go: ````,context 到期时流式调用被中止)
    - 非 ``KernelError`` 的意外异常 → ``error``(协议兜底)
    """
    if isinstance(exc, AuthError):
        return "model_error"
    if isinstance(exc, KernelError):
        return "aborted_streaming" if _is_timeout_error(exc) else "model_error"
    return "error"

# ---------------------------------------------------------------- 小工具
def _cancel_requested(cancel_event: Any) -> bool:
    """``cancel_event.is_set()`` 的防呆版:没有事件 / 实现异常都当"未取消"。"""
    if cancel_event is None:
        return False
    try:
        return bool(cancel_event.is_set())
    except Exception:  # noqa: BLE001 - 取消标记读不出来不能反过来卡住循环
        return False

def _field(obj: Any, key: str, default: Any = None) -> Any:
    """同时按 dict 和属性读字段(兼容 dict / dataclass 两种回复形状)。"""
    if isinstance(obj, dict):
        return obj.get(key, default)
    return getattr(obj, key, default)

def _wait_backoff(seconds: float, cancel_event: Any) -> bool:
    """可取消的退避。返回 True 表示期间收到了取消。"""
    if seconds <= 0:
        return _cancel_requested(cancel_event)
    deadline = time.monotonic() + seconds
    while True:
        if _cancel_requested(cancel_event):
            return True
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            return False
        time.sleep(min(_CANCEL_POLL_SECONDS, remaining))

def _watch_cancel(cancel_event: Any, cancel_hook: Any, stop: threading.Event) -> None:
    """后台取消 watcher:``cancel_event`` 置位 → 调 ``cancel_hook()``(一般是
    ``client.cancel``),用于打断阻塞中的 HTTP 调用。

    * **只在置位后**调用一次;正常跑完时 ``stop`` 置位,线程立刻退出(不会漏线程)。
    * 不用 ``cancel_event.wait()``:正常结束(取消标记永不置位)时也要能唤醒。
    * ``cancel_hook`` 的任何异常都吞掉 —— watcher 是旁路,不能反过来弄挂主循环。
    """
    while not stop.is_set():
        if _cancel_requested(cancel_event):
            try:
                cancel_hook()
            except Exception:  # noqa: BLE001 - 取消失败不能影响主循环
                log.debug("client.cancel failed", exc_info=True)
            return
        stop.wait(CANCEL_POLL_SECONDS)

def _text_of(content: Any) -> str:
    """把回复的 content 归一化成文本。

    ``str`` 直接用;content blocks 列表只取文本块(``{"type":"text",...}`` 或
    裸字符串),thinking 等其它块由 :func:`_thinking_of` 单独处理。
    """
    if content is None:
        return ""
    if isinstance(content, str):
        return content
    if isinstance(content, (list, tuple)):
        pieces: list[str] = []
        for block in content:
            if isinstance(block, str):
                pieces.append(block)
                continue
            if isinstance(block, dict):
                if block.get("type") in (None, "text"):
                    pieces.append(str(block.get("text") or ""))
                continue
            text = getattr(block, "text", None)
            if isinstance(text, str):
                pieces.append(text)
        return "".join(pieces)
    return str(content)

def _thinking_of(reply: Any) -> str:
    """从 ``Message.blocks`` / ``Message.thinking`` 里抽思考文本(可能没有)。"""
    pieces: list[str] = []
    direct = _field(reply, "thinking", None)
    if isinstance(direct, str) and direct:
        pieces.append(direct)
    # thinking 可能挂在 ``blocks``(归一化后的块),也可能混在 ``content`` 的
    # content blocks 里(适配层原样透传 anthropic 响应时)。
    for source in (_field(reply, "blocks", None), _field(reply, "content", None)):
        if not isinstance(source, (list, tuple)):
            continue
        for block in source:
            if not isinstance(block, dict):
                continue
            if block.get("type") not in ("thinking", "reasoning"):
                continue
            value = block.get("thinking")
            if not isinstance(value, str):
                value = block.get("text")
            if isinstance(value, str) and value:
                pieces.append(value)
    return "".join(pieces)

def _tool_call_name(call: Any) -> str:
    name = _field(call, "name", "")
    if not name:
        function = _field(call, "function", None)
        if function is not None:
            name = _field(function, "name", "")
    return str(name or "")

def _tool_call_input(call: Any) -> Any:
    raw = _field(call, "input", None)
    if raw is None:
        function = _field(call, "function", None)
        if function is not None:
            raw = _field(function, "arguments", None)
    return raw

def _tool_call_id(call: Any, turn: int, index: int) -> str:
    value = _field(call, "id", "")
    if value:
        return str(value)
    return f"toolu_{turn}_{index}"

def _payload_of(raw: Any) -> tuple[dict[str, Any], str]:
    """工具入参归一化成 dict。返回 ``(payload, error)``,error 非空表示没法用。"""
    if raw is None:
        return {}, ""
    if isinstance(raw, dict):
        return raw, ""
    if isinstance(raw, str):
        text = raw.strip()
        if not text:
            return {}, ""
        try:
            value = json.loads(text)
        except ValueError as exc:
            return {}, f"invalid tool input: {exc}"
        if isinstance(value, dict):
            return value, ""
        return {}, f"invalid tool input: expected object, got {type(value).__name__}"
    return {}, f"invalid tool input: expected object, got {type(raw).__name__}"

def _coerce_result(value: Any) -> ToolResult:
    """工具返回值归一化。工具协议要求 ``ToolResult``,这里对历史实现留一手。"""
    if isinstance(value, ToolResult):
        return value
    text = getattr(value, "text", None)
    is_error = getattr(value, "is_error", None)
    if isinstance(text, str) and isinstance(is_error, bool):
        return ToolResult(text=text, is_error=is_error)
    if value is None:
        return ToolResult.ok("")
    return ToolResult.ok(str(value))

def _tool_schema(tool: Any) -> dict[str, Any]:
    """``Tool`` -> LLM 适配层要的中间形状(``llm.py`` 再翻译成 openai/anthropic)。"""
    schema = getattr(tool, "input_schema", None)
    return {
        "name": str(getattr(tool, "name", "") or ""),
        "description": str(getattr(tool, "description", "") or ""),
        "input_schema": schema if isinstance(schema, dict) else dict(_EMPTY_SCHEMA),
    }

def _usage_event(usage: Any) -> KernelEvent:
    """``Usage`` -> ``kind=usage`` 事件(字段归一化,容忍别的 Usage 实现)。"""
    return KernelEvent(
        kind="usage",
        input_tokens=int(_field(usage, "input_tokens", 0) or 0),
        output_tokens=int(_field(usage, "output_tokens", 0) or 0),
        cache_read_tokens=int(_field(usage, "cache_read_tokens", 0) or 0),
        cache_write_tokens=int(_field(usage, "cache_write_tokens", 0) or 0),
    )

def _assistant_message(reply: Any) -> Any:
    """要回填进对话的 assistant 消息。dict 回复转成 ``Message``,其余原样保留。"""
    if isinstance(reply, Message):
        return reply
    if isinstance(reply, dict):
        blocks = reply.get("blocks")
        tool_calls = reply.get("tool_calls")
        return Message(
            role=str(reply.get("role") or "assistant"),
            content=_text_of(reply.get("content")),
            blocks=list(blocks) if isinstance(blocks, list) else [],
            tool_calls=list(tool_calls) if isinstance(tool_calls, list) else [],
        )
    return reply

def _unpack_reply(value: Any) -> tuple[Any, Any]:
    """``client.complete()`` 返回值 -> ``(reply, usage)``。

    契约是 ``(Message, Usage)`` 二元组;个别实现只返回 ``Message`` 时也接受,
    usage 当作 None(不发 usage 事件)。
    """
    if isinstance(value, tuple) and len(value) == 2:
        return value[0], value[1]
    return value, None

def _effective_max_turns(request: Any) -> int:
    """``KernelRequest.effective_max_turns()``;缺失/异常时按默认 40。"""
    getter = getattr(request, "effective_max_turns", None)
    if callable(getter):
        try:
            return int(getter())
        except Exception:  # noqa: BLE001
            pass
    raw = int(getattr(request, "max_turns", 0) or 0)
    return raw if raw > 0 else DEFAULT_MAX_TURNS

# ---------------------------------------------------------------- Session
class Session:
    """一次内核运行的会话:持有 LLM 客户端、工具表、权限策略。

    **不依赖** ``rnet.kernel.llm``:``client`` 只需要实现

        complete(*, system: list[str], messages: list[Message],
                 tools: list[dict]) -> tuple[Message, Usage]

    这样 LLM 适配层(openai / anthropic)和 agent 循环可以各自测试、各自替换。
    """

    def __init__(
        self,
        *,
        client: Any,
        request: KernelRequest,
        tools: dict[str, Tool],
        permission: Any = None,
    ) -> None:
        self.client = client
        self.request = request
        self.tools: dict[str, Tool] = dict(tools or {})
        #: 权限策略:有 ``check(tool_name, payload) -> (allowed, reason)``;None = 不检查。
        self.permission = permission
        #: 传给 LLM 的工具 schema(顺序与 ``tools`` 插入顺序一致,方便对拍)。
        self.tool_schemas: list[dict[str, Any]] = [
            _tool_schema(tool) for tool in self.tools.values()
        ]
        #: 最近一次 ``prompt()`` 的完整消息快照(方便调试/测试断言,非契约)。
        self.messages: list[Message] = []

    # ------------------------------------------------------------ 入口
    def prompt(self, cancel_event: Any = None) -> EventIterator:
        """跑一轮完整对话,逐条产出 :class:`KernelEvent`。

        ``cancel_event``:任何带 ``is_set()`` 的对象(通常是 ``threading.Event``);
        置位后产出一条 ``result(cancelled)`` 并结束生成器。

        **取消能真正打断阻塞中的 LLM 调用**:``client`` 提供线程安全 ``cancel()``
        时(``rnet.kernel.llm.LLMClient`` 有),这里起一个后台 watcher 线程,
        取消标记一置位就 ``client.cancel()`` 关掉活跃 HTTP 连接,``complete()``
        立刻抛 ``RequestAbortedError``(RetryableError 子类)被转成 ``cancelled``;
        否则只能等 HTTP 自己返回(就是之前的 D7 延迟)。watcher 在本方法退出时
        (正常完成 / 取消 / 生成器被 close)停止,不会残留线程。
        """
        cancel_hook = getattr(self.client, "cancel", None)
        watcher: threading.Thread | None = None
        stop_watcher = threading.Event()
        # 只有「有取消标记」且「客户端能被打断」时才起线程 —— 普通测试替身
        # (没有 cancel 方法)行为完全不变。
        if cancel_event is not None and callable(cancel_hook):
            watcher = threading.Thread(
                target=_watch_cancel,
                args=(cancel_event, cancel_hook, stop_watcher),
                name="kernel-cancel-watch",
                daemon=True,
            )
            watcher.start()
        try:
            yield from self._run(cancel_event)
        finally:
            stop_watcher.set()
            if watcher is not None:
                watcher.join(timeout=1.0)

    def _run(self, cancel_event: Any = None) -> EventIterator:
        """循环本体(``prompt()`` 负责 watcher 的生命周期和取消收尾)。"""
        request = self.request
        system = list(getattr(request, "system", []) or [])
        max_turns = _effective_max_turns(request)
        prompt_text = str(getattr(request, "prompt", "") or "")
        messages: list[Message] = [Message(role="user", content=prompt_text)]
        self.messages = messages
        tool_schemas = self.tool_schemas

        accumulated: list[str] = []
        turns = 0

        # 一进来就检查:调用方可能已经按了停止。
        if _cancel_requested(cancel_event):
            yield KernelEvent.result_event(reason="cancelled", turns=turns)
            return

        # ARTEX: max_turns <= 0 表示不设步数上限（由任务超时/收尾控制）。
        while max_turns <= 0 or turns < max_turns:
            turns += 1

            # ---- 1) 调模型(RetryableError 重试 1 次;AuthError 不重试)
            try:
                reply, usage = self._complete(system, messages, tool_schemas, cancel_event)
            except _Cancelled:
                yield KernelEvent.result_event(
                    reason="cancelled", turns=turns, text="".join(accumulated)
                )
                return
            except Exception as exc:  # noqa: BLE001 - 模型/适配层的任何异常都要变成终态
                # R9:按异常类型细分 reason(AuthError/网络 → model_error,
                # 超时 → aborted_streaming,其余 → error),对齐 Go 的 terminal reason。
                yield KernelEvent.result_event(
                    reason=_reason_for_error(exc),
                    turns=turns,
                    text="".join(accumulated),
                    error=str(exc),
                )
                return

            # 模型调用是不可中断的同步调用;回来后再看一眼取消标记,
            # 避免"用户已按停止,却又收到 completed"。
            if _cancel_requested(cancel_event):
                yield KernelEvent.result_event(
                    reason="cancelled", turns=turns, text="".join(accumulated)
                )
                return

            # ---- 2) 先发 thinking / text(usage 留到轮末结算,见第 5 步)
            thinking = _thinking_of(reply)
            if thinking:
                yield KernelEvent.thinking_event(thinking)
            text = _text_of(_field(reply, "content", ""))
            if text:
                accumulated.append(text)
                yield KernelEvent.text_event(text)

            # ---- 3) 没有工具调用 = 模型说完了
            calls = _field(reply, "tool_calls", None) or []
            if not calls:
                # 本轮到此结束:先结算 usage,再给终态(Go 的顺序)。
                if usage is not None:
                    yield _usage_event(usage)
                yield KernelEvent.result_event(
                    reason="completed", turns=turns, text="".join(accumulated)
                )
                return

            # ---- 4) 执行工具,把结果作为 tool 消息塞回对话
            messages.append(_assistant_message(reply))
            for index, call in enumerate(calls):
                if _cancel_requested(cancel_event):
                    yield KernelEvent.result_event(
                        reason="cancelled", turns=turns, text="".join(accumulated)
                    )
                    return
                call_id = _tool_call_id(call, turns, index)
                name = _tool_call_name(call)
                raw_input = _tool_call_input(call)
                yield KernelEvent(kind="tool_use", id=call_id, name=name, input=raw_input)

                payload, input_error = _payload_of(raw_input)
                if input_error:
                    result = ToolResult.fail(input_error)
                else:
                    result = self._execute(name, payload)

                yield KernelEvent(
                    kind="tool_result",
                    tool_use_id=call_id,
                    is_error=result.is_error,
                    text=result.text,
                )
                messages.append(
                    Message(role="tool", content=result.text, tool_call_id=call_id)
                )

            # ---- 5) 每轮最后结算 usage:Go 的 usage 在 tool_result 之后
            if usage is not None:
                yield _usage_event(usage)

        # ---- 6) 轮次用完
        yield KernelEvent.result_event(
            reason="max_turns", turns=turns, text="".join(accumulated)
        )

    # ------------------------------------------------------------ 内部
    def _complete(
        self,
        system: list[str],
        messages: list[Message],
        tools: list[dict[str, Any]],
        cancel_event: Any,
    ) -> tuple[Any, Any]:
        """调一次模型。``RetryableError`` 重试 ``MAX_RETRIES`` 次(可被取消打断)。"""
        attempt = 0
        while True:
            try:
                return _unpack_reply(
                    self.client.complete(system=system, messages=messages, tools=tools)
                )
            except AuthError:
                # 鉴权错误不可重试,直接上抛给 prompt() 变成终态。
                raise
            except RetryableError:
                if attempt >= MAX_RETRIES:
                    raise
                attempt += 1
                if _wait_backoff(RETRY_BACKOFF_SECONDS, cancel_event):
                    raise _Cancelled() from None

    def _execute(self, name: str, payload: dict[str, Any]) -> ToolResult:
        """查工具表 → 过权限 → 执行。任何失败都转成 ``ToolResult.fail``。"""
        tool = self.tools.get(name)
        if tool is None:
            return ToolResult.fail(f"unknown tool: {name}")

        if self.permission is not None:
            try:
                verdict = self.permission.check(name, payload)
            except Exception as exc:  # noqa: BLE001 - 权限层异常按拒绝处理
                return ToolResult.fail(f"permission check failed: {exc}")
            if isinstance(verdict, tuple) and len(verdict) == 2:
                allowed, reason = bool(verdict[0]), str(verdict[1] or "")
            else:  # 容忍只返回 bool 的实现
                allowed, reason = bool(verdict), ""
            if not allowed:
                return ToolResult.fail(f"permission denied: {reason}")

        try:
            result = tool.call(payload, workdir=str(getattr(self.request, "workdir", "") or ""))
        except Exception as exc:  # noqa: BLE001 - 工具异常绝不能让循环崩掉
            return ToolResult.fail(f"tool {name} failed: {exc}")
        return _coerce_result(result)

__all__ = [
    "CANCEL_POLL_SECONDS",
    "MAX_RETRIES",
    "RETRY_BACKOFF_SECONDS",
    "Session",
]