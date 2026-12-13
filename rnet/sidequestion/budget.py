"""旁路问答的 token 预算与上下文溢出判定。

ARTEX sidequestion 行          本文件

## 这层的核心是"先算预算,再决定塞多少"

旁路问答要把主 Agent 的上下文(可能几十万 token)塞进一次独立调用。
模型上下文有限,所以必须先估算再裁剪 —— ``build_request`` 会循环丢弃
最旧的历史,直到装得下。

三个函数各有职责:

| 函数 | 作用 |
| --- | --- |
| ``output_budget`` | 输出留多少 token(默认 8192,上限 32768) |
| ``input_budget`` | 输入能占多少 = 窗口 - 输出 - 安全余量 |
| ``estimate_input_tokens`` | 估算一个请求的输入 token 数 |

## ``estimate_input_tokens`` 是**近似算法**,已标注

Go 版依赖 ``compaction.EstimateTokens``(外部 norma 库),它按**字节**估算:

> EstimateInputTokens follows norma's byte-based block estimate with its 4/3
> **safety factor**.

本实现照同样的思路(**字节数 ÷ 3 × 4/3 + 固定开销**),但**无法保证
与 norma 逐字节一致** —— 那个函数的源码不在手上。

**影响**:估算偏保守(多留余量)是安全的,偏激进(少留余量)会导致
边缘情况下 400。本实现刻意偏保守。

需要精确对齐时,把 ``estimate_message_tokens`` 换成实测分词器的计数即可,
其余代码不动。

## ``is_context_overflow`` 为什么按错误文本匹配

不同 provider 的"上下文超长"错误文案完全不同:

| provider | 典型文案 |
| --- | --- |
| OpenAI | ``context_length_exceeded`` / ``maximum context length`` |
| Anthropic | ``prompt is too long`` |
| 其他 | ``context window`` / ``input is too long`` |

没有统一的状态码,只能匹配文案。**这是启发式,不是契约** ——
匹配不上时会退化成"按普通错误处理",即不做溢出恢复重试。"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from typing import Any, Sequence

#: 输出 token 的默认值。
DEFAULT_OUTPUT_TOKENS = 8192

#: 输出 token 的硬上限。
MAX_OUTPUT_TOKENS = 32768

#: 保留多少条最近的历史交换。
MAX_RECENT_EXCHANGES = 20

#: 模型窗口未知时的回退值。
DEFAULT_WINDOW_TOKENS = 200000

#: 安全余量:窗口的 1/20,但限制在 [128, 8192] 之间。
MIN_SAFETY_MARGIN = 128
MAX_SAFETY_MARGIN = 8192

#: 每条消息的框架开销(token)。
MESSAGE_FRAMING_TOKENS = 8

#: 每个 system 块的额外开销。
SYSTEM_OVERHEAD_TOKENS = 8

#: 字节 → token 的粗略除数。
#:
#: 英文约 4 字节/token,中文约 3 字节/token,取 3 是**保守**选择
#: (宁可高估也不低估)。
BYTES_PER_TOKEN = 3

#: 安全系数:在字节估算之上再乘 4/3,与 norma 一致。
SAFETY_NUMERATOR = 4
SAFETY_DENOMINATOR = 3

#: 上下文溢出错误的识别标记(小写匹配)。
OVERFLOW_MARKERS: tuple[str, ...] = (
    "context_length_exceeded",
    "maximum context length",
    "context window",
    "prompt is too long",
    "input is too long",
    "context length exceeded",
)


class ContextBudgetError(RuntimeError):
    """压缩后仍超预算。对应 ``ErrContextBudget``。"""


@dataclass(slots=True)
class Snapshot:
    """主上下文的一份快照(只保留预算计算需要的字段)。

    对应 Go 的 ``Snapshot`` —— 完整版还带 ``Request`` / ``Model`` 等,
    这里只抽取与 token 预算相关的部分。
    """

    #: 模型窗口 token 数(≤0 表示未知)。
    window_tokens: int = 0


@dataclass(slots=True)
class Message:
    """一条消息(简化形态)。

    ``role`` 与 ``text`` 足够做估算;**不**保留图片/工具调用块 ——
    那些在 Python 侧还没有对应的数据结构。
    """

    role: str = "user"
    text: str = ""
    #: 附加的 JSON 负载(工具结果等)的长度,用于估算但不保留内容。
    payload_bytes: int = 0


@dataclass(slots=True)
class CompletionRequest:
    """一次 LLM 请求的**可估算视图**。

    对应 Go 的 ``llm.CompletionRequest``,但只保留估算需要的字段。
    """

    system: list[str] = field(default_factory=list)
    messages: list[Message] = field(default_factory=list)
    tools: list[Any] = field(default_factory=list)
    max_tokens: int = 0


def estimate_message_tokens(messages: Sequence[Message]) -> int:
    """估算一组消息的 token 数(**不含** 4/3 安全系数)。

    对应 ``compaction.EstimateTokens`` 的职责。**这是近似实现**,
    见模块文档里的说明。
    """
    total = 0
    for message in messages:
        text_bytes = len((message.text or "").encode("utf-8"))
        total += (text_bytes + message.payload_bytes) // BYTES_PER_TOKEN
        total += MESSAGE_FRAMING_TOKENS
    return total


def estimate_input_tokens(request: CompletionRequest) -> int:
    """估算一次请求的输入 token 数。对应 ``EstimateInputTokens``。

        公式(与 Go 同构):

        ```
        tokens = estimate(messages) * 4/3 + 32 + len(messages)*8
               + Σ((len(system)+2)/3 + 8)
               + Σ((len(tool_json)+2)/3 + 8)
        ```

        为什么 ``+32``:请求本身的结构开销(``model`` / ``stream`` /
        ``temperature`` 等字段)。

    **一处已知的不确定性**:Go 的公式里 framing 可能被算了**两遍** ——
    ``compaction.EstimateTokens`` 若已含每条消息的框架开销,那
    ``+ len(messages)*8`` 就是重复。我们不知道那个函数的内部细节,
    所以照抄了公式。**结果是估算偏保守(偏高)**,对预算是安全方向:
    宁可少塞内容也不要在边缘情况下 400。

        为什么 system 与 tool 用 ``(len+2)/3`` 而不用 4/3:
        它们是短字符串,按保守的 3 字节/token 直接算即可。"""
    base = estimate_message_tokens(request.messages)
    tokens = base * SAFETY_NUMERATOR // SAFETY_DENOMINATOR
    tokens += 32
    tokens += len(request.messages) * MESSAGE_FRAMING_TOKENS

    for text in request.system:
        encoded = len((text or "").encode("utf-8"))
        tokens += (encoded + 2) // BYTES_PER_TOKEN + SYSTEM_OVERHEAD_TOKENS

    for tool in request.tools:
        try:
            encoded = len(json.dumps(tool, ensure_ascii=False).encode("utf-8"))
        except (TypeError, ValueError):
            encoded = 0
        tokens += (encoded + 2) // BYTES_PER_TOKEN + SYSTEM_OVERHEAD_TOKENS

    return tokens


def output_budget(request: CompletionRequest, configured: int = 0) -> int:
    """算输出 token 预算。对应 ``outputBudget``。

    - ``configured<=0`` → 用 ``DEFAULT_OUTPUT_TOKENS``
    - 硬上限 ``MAX_OUTPUT_TOKENS``
    - 请求自带的 ``max_tokens`` 更小时以它为准
    """
    budget = configured if configured > 0 else DEFAULT_OUTPUT_TOKENS
    budget = min(budget, MAX_OUTPUT_TOKENS)
    if request.max_tokens > 0:
        budget = min(budget, request.max_tokens)
    return budget


def input_budget(snapshot: Snapshot, output_tokens: int) -> int:
    """算输入能占多少 token。对应 ``inputBudget``。

    ``窗口 - 输出 - 安全余量``,其中安全余量是窗口的 1/20
    但限制在 [128, 8192] 之间。
    """
    window = snapshot.window_tokens
    if window <= 0:
        window = DEFAULT_WINDOW_TOKENS
    margin = min(MAX_SAFETY_MARGIN, max(MIN_SAFETY_MARGIN, window // 20))
    return window - output_tokens - margin


def is_context_overflow(error: BaseException | str | None) -> bool:
    """判断一个错误是否是"上下文超长"。对应 ``isContextOverflow``。

    按错误文本匹配,因为不同 provider 的文案与状态码都不一样。
    """
    if error is None:
        return False
    text = str(error).lower()
    if not text:
        return False
    return any(marker in text for marker in OVERFLOW_MARKERS)


def is_running(status: str) -> bool:
    """交换是否在运行中。对应 ``Exchange.Running``。"""
    return (status or "") == "running"


__all__ = [
    "BYTES_PER_TOKEN",
    "ContextBudgetError",
    "DEFAULT_OUTPUT_TOKENS",
    "DEFAULT_WINDOW_TOKENS",
    "MAX_OUTPUT_TOKENS",
    "MAX_RECENT_EXCHANGES",
    "MAX_SAFETY_MARGIN",
    "MIN_SAFETY_MARGIN",
    "OVERFLOW_MARKERS",
    "CompletionRequest",
    "Message",
    "Snapshot",
    "estimate_input_tokens",
    "estimate_message_tokens",
    "input_budget",
    "is_context_overflow",
    "is_running",
    "output_budget",
]