"""旁路问答服务(对应 ARTEX ``sidequestion/service.go`` + ``context.go Respond``)。

``SideQuestionService`` 只有 provider:

- 没有 harness、没有 tool executor、没有 transcript writer、没有模型 failover 链;
- ``answer()`` 是**一次**独立补全;
- ``respond()`` 在它外面包上有界准备(历史折叠/主上下文压缩)与**最多一次**
  上下文溢出恢复(与 Go 的 ``Respond`` 完全同构)。

provider 协议见 ``Provider``;适配 ``rnet.kernel.llm.LLMClient`` 的实现在
``server/side_executor.py``(宿主侧,不在本包内)。
"""

from __future__ import annotations

from dataclasses import replace
from typing import Callable, Protocol

from .budget import (
    DEFAULT_WINDOW_TOKENS,
    CompletionRequest,
    estimate_input_tokens,
    is_context_overflow,
)
from .context import (
    ContextBuilder,
    SideQuestionCancelled,
    SideQuestionError,
)
from .request import assemble  # noqa: F401 - 供宿主/测试复用
from .types import (
    Answer,
    Completion,
    ContextInfo,
    ContextOptions,
    Replay,
    SideSnapshot,
    add_usage,
)

#: 模型试图调工具且没有文本时的固定回答(逐字对应 Go service.go)。
TOOL_USE_MESSAGE = "当前旁路提问不能执行工具操作，请在主会话中发出操作请求。"

#: 模型既没文本也没工具调用时的错误(对应 Go「模型没有返回回答」)。
EMPTY_ANSWER_ERROR = "模型没有返回回答"

#: 上下文溢出恢复最多重试几次(Go: ``for attempt := 0; attempt < 2``)。
MAX_ANSWER_ATTEMPTS = 2


class Provider(Protocol):
    """一次独立补全的 provider 协议。

    对应 normа ``llm.Provider`` 的最小面:``complete`` + ``stream``。
    两个方法都返回 :class:`Completion`(文本 / stop_reason / usage / tool_use)。
    """

    def complete(self, request: CompletionRequest) -> Completion:
        """非流式补全。"""

    def stream(
        self,
        request: CompletionRequest,
        on_text: Callable[[str], None] | None = None,
    ) -> Completion:
        """流式补全;``on_text`` 每收到一段文本就回调一次。"""


class SideQuestionService:
    """旁路问答服务。对应 ``service.go SideQuestionService``。"""

    def __init__(self, provider: Provider) -> None:
        self.provider = provider

    def answer(
        self,
        request: CompletionRequest,
        streaming: bool = False,
        update: Callable[[Answer], None] | None = None,
        should_cancel: Callable[[], bool] | None = None,
    ) -> Completion:
        """执行一次独立补全。对应 ``service.go Answer``。

        空文本规则与 Go 一致:出现 tool_use 时给出固定说明;否则报「没有返回」。
        """
        if callable(should_cancel) and should_cancel():
            raise SideQuestionCancelled("回答已停止")

        if streaming:
            chunks: list[str] = []
            usage: dict[str, int] = {}

            def on_text(text: str) -> None:
                chunks.append(text)
                if callable(update):
                    update(Answer(text="".join(chunks), usage=dict(usage)))

            completion = self.provider.stream(request, on_text)
            usage = dict(completion.usage or {})
        else:
            completion = self.provider.complete(request)
            if callable(update):
                update(
                    Answer(
                        text=completion.text,
                        usage=dict(completion.usage or {}),
                        tool_use=completion.tool_use,
                    )
                )

        if callable(should_cancel) and should_cancel():
            raise SideQuestionCancelled("回答已停止")

        if not str(completion.text or "").strip():
            if completion.tool_use:
                completion = replace(completion, text=TOOL_USE_MESSAGE)
            else:
                raise SideQuestionError(EMPTY_ANSWER_ERROR)
        return completion

    def respond(
        self,
        snapshot: SideSnapshot,
        question: str,
        replay: Replay,
        options: ContextOptions | None = None,
        update: Callable[[Answer, ContextInfo], None] | None = None,
        should_cancel: Callable[[], bool] | None = None,
    ) -> tuple[Answer, ContextInfo, BaseException | None]:
        """准备 + 回答 + 最多一次溢出恢复。对应 ``context.go Respond``。

        返回 ``(answer, info, error)``。``error`` 为 ``None`` 表示成功;取消抛出的
        ``SideQuestionCancelled`` 也会作为 error 返回(宿主据此写 cancelled)。
        """
        options = options or ContextOptions()
        window = int(snapshot.window_tokens or 0) or DEFAULT_WINDOW_TOKENS
        builder = ContextBuilder(
            self.provider,
            replay,
            window=window,
            on_update=update,
            should_cancel=should_cancel,
        )
        answer = Answer()
        error: BaseException | None = None

        try:
            builder.progress("preparing")
            builder.load_history()
            previous_size = 0
            attempt = 0
            while attempt < MAX_ANSWER_ATTEMPTS:
                request = builder.prepare(snapshot, question, options, attempt > 0)
                size = estimate_input_tokens(request)
                if attempt > 0 and size >= previous_size:
                    error = SideQuestionError("旁路压缩未能进一步缩减上下文，已停止重试")
                    break
                previous_size = size
                builder.progress("answering")

                def on_partial(partial: Answer) -> None:
                    """服务层单参回调 → 宿主双参回调(并计入整理用量)。"""
                    add_usage(partial.usage, builder.usage)
                    if callable(update):
                        update(partial, builder.info)

                try:
                    completed = self.answer(
                        request,
                        bool(snapshot.streaming),
                        on_partial,
                        should_cancel,
                    )
                except SideQuestionCancelled:
                    raise
                except BaseException as exc:  # noqa: BLE001 - 交给宿主落 failed
                    answer, error = Answer(), exc
                else:
                    answer, error = completed, None
                cancelled = callable(should_cancel) and should_cancel()
                if (
                    attempt > 0
                    or answer.text
                    or answer.tool_use
                    or not is_context_overflow(error)
                    or cancelled
                ):
                    break
                add_usage(builder.usage, answer.usage)
                answer = Answer()
                builder.info.overflow_retried = True
                builder.progress("retrying")
                attempt += 1
        except SideQuestionCancelled as exc:
            error = exc
        except BaseException as exc:  # noqa: BLE001 - 同上
            error = exc

        add_usage(answer.usage, builder.usage)
        return answer, builder.info, error


__all__ = [
    "EMPTY_ANSWER_ERROR",
    "MAX_ANSWER_ATTEMPTS",
    "Provider",
    "SideQuestionService",
    "TOOL_USE_MESSAGE",
]
