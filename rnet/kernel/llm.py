"""Python 内核的 LLM 适配层（openai / anthropic / openai-responses 三种 wire format）。

替代 norma 的 ``llm`` 包（``provider.go`` / ``openai.go`` / ``anthropic.go`` /
``sse.go`` / ``accumulate.go``）。只负责「发请求、解析流、归一化」。

## 对外契约

- :class:`rnet.kernel.types.Message` / :class:`~rnet.kernel.types.Usage` /
  :class:`~rnet.kernel.types.StreamChunk` / ``AuthError`` / ``RetryableError``
  全部来自 ``types.py``（共同依赖，这里只 re-export，不重复定义）。
- ``LLMClient.stream(...)`` 产出 ``StreamChunk``；``LLMClient.complete(...)``
  内部复用 ``stream()`` 聚合成一条 assistant ``Message`` + ``Usage``。
- ``complete()`` 返回的 ``Message``：``content`` 是文本（K2 的 ``accumulated_text``
  直接用它），``tool_calls`` 是 ``[{"id","name","input"}]``，``input`` 已从
  流式分片里拼好并 ``json.loads`` 成 dict；``blocks`` 额外保留按到达顺序的
  text / thinking / tool_use 块，便于回放。

## 与 ``types.py`` 的一处名称差异（**不能改 types.py**）

``types.StreamChunk`` 的 docstring 写的是 ``tool_start`` / ``tool_delta``，
但 K1 契约（task-12）定的是 ``tool_call_start`` / ``tool_call_delta``。本模块
按**契约**产出后者；``types.py`` 的说明属过时文案，已在报告里提出。
kind 全集见 :data:`CHUNK_KINDS`。

## 与 Go（norma）的对齐与已知差异

对齐：
- 路径：openai ``{base}/chat/completions``、anthropic ``{base}/v1/messages``、
  openai-responses ``{base}/responses``；anthropic 额外容忍 base 已带 ``/v1``
  或完整 ``/messages``，openai-responses 容忍 base 已带完整 ``/responses``。
- 鉴权：openai ``Authorization: Bearer``；anthropic ``x-api-key`` +
  ``anthropic-version: 2023-06-01``。
- 工具 schema：openai 包成 ``{"type":"function","function":{...}}``，
  anthropic 原样 ``{"name","description","input_schema"}``。
- 流式：SSE 解析支持 ``\r\n``、多行 ``data:`` 拼接、``data: [DONE]``；
  anthropic 的 ``event:`` 行忽略（``data`` 里自带 ``type``）。
- usage：openai ``prompt_tokens`` / ``completion_tokens`` /
  ``prompt_tokens_details.cached_tokens``；anthropic 的 ``input_tokens`` 只算
  非缓存部分，这里把 ``cache_read`` + ``cache_creation`` 折进 ``input_tokens``
  （与 norma 一致），缓存两项另存。
- anthropic ``message_start`` 只取输入侧 usage（output 置 0），输出 token 由
  ``message_delta`` 给，避免重复计数（norma 行为）。
- thinking：openai 的 ``reasoning_content`` / ``reasoning`` / ``reasoning_text``、
  anthropic 的 ``thinking_delta`` 都归成 ``kind="thinking"``。
- openai-responses（Responses API，语义照 norma ``openai_responses.go``）：
  system 走顶层 ``instructions``；历史是扁平的 ``input`` items
  （``message`` / ``function_call`` / ``function_call_output``）；工具 schema
  扁平（``{"type":"function","name","description","parameters"}``）；输出上限
  字段是 ``max_output_tokens``；``store=false`` 无状态（每次带全量历史）。
  流式事件：``response.output_text.delta`` /
  ``response.reasoning_summary_text.delta`` /
  ``response.function_call_arguments.delta`` / ``response.completed``。

已知差异：
- **不保留 thinking 签名**：``StreamChunk`` 没有签名字段，anthropic
  ``signature_delta`` 会被丢弃；回放历史时也不带 thinking 块（与 norma 在
  thinking 关闭时的 ``filterThinkingBlocks`` 一致）。若将来要开 extended
  thinking，需要给 ``types.StreamChunk`` 加字段。
- **不做内部重试**：契约要求 429/5xx/超时抛 ``RetryableError``，重试由上层
  （K2 的 loop）决定。norma 的 ``doStream`` 内部会重试 3 次。
- ``openai-responses`` **不做静默降级**：Go 内核的 ``resolveFormat`` 只区分
  anthropic，其余全当 openai（于是这类 profile 会打到 ``/chat/completions``，
  能用但语义不对：发的是 ``messages``/``max_tokens`` 而不是
  ``input``/``max_output_tokens``）。Python 实现真正的 Responses API
  （``/responses`` + 扁平 input + 扁平工具 schema）；事件流语义与 Go 一致，
  下发请求体不同。上下文压缩 boundary、工具块配对修复仍未实现：契约里没有，
  K 系列也用不到。
- ``max_tokens``：``LLMClient`` 多了一个可选参数（默认 0 = 不发上限字段，
  与 Go 内核 ``MaxTokens=0`` 行为一致）。anthropic 例外：``max_tokens`` 必填，
  0 时回落到 ``DEFAULT_ANTHROPIC_MAX_TOKENS``。
"""

from __future__ import annotations

import json
import logging
import os
import threading
from typing import Any, Iterable, Iterator, Sequence
from urllib.parse import urlsplit

import httpx

from .types import (
    AuthError,
    KernelError,
    Message,
    RetryableError,
    StreamChunk,
    Usage,
)

log = logging.getLogger(__name__)

class RequestAbortedError(RetryableError):
    """请求被 :meth:`LLMClient.cancel` 主动中止。

    继承 ``RetryableError`` 是为了**兼容现有 ``loop.py``**：它只对
    ``RetryableError`` 做重试 —— 而取消场景下 ``cancel_event`` 已经置位，
    ``_wait_backoff`` 会立刻返回 True 并转成 ``_Cancelled``，不会真的再发一次
    请求（接线说明见模块 docstring 的「取消」一节）。

    ``reason`` 供入口层做终态映射：``aborted_streaming`` 是 Go 内核超时/取消的
    终止原因（``rnet/agent/terminal_reason.py``）。``loop.py`` 即使不 import
    本类型，也可以 ``getattr(exc, "reason", "")`` 判断。
    """

    #: 终止原因（与 Go 的 ``aborted_streaming`` 对齐）。
    reason = "aborted_streaming"

#: anthropic Messages API 版本头（norma 默认值）。
ANTHROPIC_VERSION = "2023-06-01"

#: 三种格式的默认端点（与 norma 的 env 回落一致）。
DEFAULT_BASE_URL = {
    "openai": "https://api.openai.com/v1",
    "anthropic": "https://api.anthropic.com",
    "openai-responses": "https://api.openai.com/v1",
}

#: anthropic 的 ``max_tokens`` 是必填项；norma 的 agentcore 不传时默认 8192。
DEFAULT_ANTHROPIC_MAX_TOKENS = 8192

#: 默认读超时（秒）。``timeout`` 参数 <= 0 时回落到它。
DEFAULT_TIMEOUT = 600.0

#: 建连超时（秒），与契约一致（``httpx.Timeout(timeout, connect=10.0)``）。
CONNECT_TIMEOUT = 10.0

#: httpx 0.28 要求 ``proxy=`` 是带 scheme 的完整 URL；用户手填的 profile.proxy
#: 可能是裸 ``host:port``，直接传会报 ``Unknown scheme for proxy URL``。
_ALLOWED_PROXY_SCHEMES = frozenset({"http", "https", "socks5"})


def _normalize_proxy_url(proxy: str) -> str:
    """把代理地址归一化成 httpx 能接受的 URL；非法值返回空串（= 直连）。

    规则与 ``rnet/server/web_tools.py::normalize_proxy``、``rnet/server/llm_client.py``
    的同名函数一致：空 → 空；无 ``://`` 补 ``http://``；http/https/socks5 原样；
    非法 scheme 或无主机 → 一行 warning 后不传 proxy，不抛异常。
    """
    raw = str(proxy or "").strip()
    if not raw:
        return ""
    candidate = raw if "://" in raw else "http://" + raw
    try:
        parts = urlsplit(candidate)
    except ValueError:
        parts = None
    scheme = parts.scheme.lower() if parts is not None else ""
    if parts is None or scheme not in _ALLOWED_PROXY_SCHEMES or not parts.netloc:
        log.warning(
            "[llm] 忽略非法代理地址 %r: scheme=%r（不传 proxy，改为直连）", raw, scheme
        )
        return ""
    return candidate

#: ``StreamChunk.kind`` 全集。按 task-12 契约命名。
CHUNK_TEXT = "text"
CHUNK_THINKING = "thinking"
CHUNK_TOOL_START = "tool_call_start"
CHUNK_TOOL_DELTA = "tool_call_delta"
CHUNK_USAGE = "usage"
CHUNK_DONE = "done"

CHUNK_KINDS = (
    CHUNK_TEXT,
    CHUNK_THINKING,
    CHUNK_TOOL_START,
    CHUNK_TOOL_DELTA,
    CHUNK_USAGE,
    CHUNK_DONE,
)

#: 可重试的 HTTP 状态码（408 请求超时 / 425 too early / 429 限流 / 5xx 另判）。
_RETRYABLE_STATUS = frozenset({408, 425, 429})

#: anthropic 流内 ``error`` 事件的类型 -> 错误类。
_AUTH_ERROR_TYPES = frozenset(
    {"authentication_error", "permission_error", "invalid_api_key", "insufficient_quota"}
)
_RETRYABLE_ERROR_TYPES = frozenset(
    {"overloaded_error", "api_error", "rate_limit_error", "timeout_error", "server_error"}
)

# ================================================================ 小工具

def _int(value: Any) -> int:
    """宽容转 int。``None`` / 非法值 -> 0。"""
    try:
        return int(value or 0)
    except (TypeError, ValueError):
        return 0

def _join_system(segments: Iterable[str] | None) -> str:
    """拼接 system 段：去空白、丢空段、用空行分隔。对应 norma ``joinSystem``。"""
    parts: list[str] = []
    for segment in segments or []:
        text = str(segment or "").strip()
        if text:
            parts.append(text)
    return "\n\n".join(parts)

def _normalize_format(raw: str) -> str:
    """规范化格式名（与 ``types.resolve_format`` 的别名保持一致）。

    不认识的直接报错（K6 会把构造失败转成 provider_error）。
    ``openai-responses`` 同时接受 ``openai_responses`` / ``responses`` 两个别名。
    """
    text = str(raw or "").strip().lower()
    if text == "anthropic":
        return "anthropic"
    if text in ("openai-responses", "openai_responses", "responses"):
        return "openai-responses"
    if text == "openai":
        return "openai"
    raise KernelError(
        f"llm: 不支持的 format {raw!r}（仅 openai / anthropic / openai-responses）"
    )

def _tool_defs(tools: Iterable[dict[str, Any]] | None) -> list[dict[str, Any]]:
    """把中间形状 ``{"name","description","input_schema"}`` 归一化。

    同时容忍已经是 openai 形状的 ``{"type":"function","function":{...}}``，避免
    调用方传错形状时静默丢工具。
    """
    out: list[dict[str, Any]] = []
    for item in tools or []:
        if not isinstance(item, dict):
            continue
        function = item.get("function") if isinstance(item.get("function"), dict) else None
        source = function or item
        name = str(source.get("name") or "").strip()
        if not name:
            continue
        description = str(source.get("description") or "")
        schema = source.get("input_schema")
        if not isinstance(schema, dict):
            schema = source.get("parameters")
        if not isinstance(schema, dict):
            schema = {"type": "object", "properties": {}}
        out.append({"name": name, "description": description, "input_schema": schema})
    return out

def _blocks_of(message: Message) -> list[dict[str, Any]]:
    """取一条消息的内容块。

    优先级：``message.blocks`` > ``content`` 为 blocks 列表（task-12 契约的
    ``str | list[dict]`` 写法）> ``content`` 文本 + ``tool_calls``。
    """
    raw_blocks = getattr(message, "blocks", None) or []
    blocks = [block for block in raw_blocks if isinstance(block, dict)]
    if blocks:
        return blocks
    content = getattr(message, "content", "")
    if isinstance(content, (list, tuple)):
        return [block for block in content if isinstance(block, dict)]
    text = content if isinstance(content, str) else str(content or "")
    out: list[dict[str, Any]] = []
    if text:
        out.append({"type": "text", "text": text})
    for call in getattr(message, "tool_calls", None) or []:
        if not isinstance(call, dict):
            continue
        payload = call.get("input")
        out.append(
            {
                "type": "tool_use",
                "id": str(call.get("id") or ""),
                "name": str(call.get("name") or ""),
                "input": payload if isinstance(payload, dict) else {},
            }
        )
    return out

def _text_of(blocks: Iterable[dict[str, Any]]) -> str:
    """拼出所有 text 块。"""
    return "".join(
        str(block.get("text") or "") for block in blocks if block.get("type") == "text"
    )

def _flatten_content(value: Any) -> str:
    """把 ``tool_result.content``（str 或 text 块数组）压成文本。"""
    if isinstance(value, str):
        return value
    if isinstance(value, (list, tuple)):
        parts: list[str] = []
        for block in value:
            if isinstance(block, dict) and block.get("type") == "text":
                parts.append(str(block.get("text") or ""))
            elif isinstance(block, str):
                parts.append(block)
        return "".join(parts)
    return "" if value is None else str(value)

def _pick_reasoning(payload: dict[str, Any]) -> str:
    """取推理文本。

    网关字段名不统一：DeepSeek 是 ``reasoning_content``，OpenRouter/vLLM 用
    ``reasoning``，还有 ``reasoning_text``（norma ``pickReasoning``）。
    """
    for key in ("reasoning_content", "reasoning", "reasoning_text"):
        value = payload.get(key)
        if isinstance(value, str) and value:
            return value
    return ""

def _openai_usage(payload: Any) -> Usage:
    """openai usage -> 归一化 Usage。"""
    if not isinstance(payload, dict):
        return Usage()
    details = payload.get("prompt_tokens_details")
    cached = _int(details.get("cached_tokens")) if isinstance(details, dict) else 0
    return Usage(
        input_tokens=_int(payload.get("prompt_tokens")),
        output_tokens=_int(payload.get("completion_tokens")),
        cache_read_tokens=cached,
    )

def _anthropic_usage(payload: Any, *, output_only: bool = False) -> Usage:
    """anthropic usage -> 归一化 Usage。

    ``output_only=True`` 用于 ``message_delta``（那里只取 output，输入侧已在
    ``message_start`` 计过，重复加会把 input 翻倍）。
    """
    if not isinstance(payload, dict):
        return Usage()
    if output_only:
        return Usage(output_tokens=_int(payload.get("output_tokens")))
    cache_read = _int(payload.get("cache_read_input_tokens"))
    cache_write = _int(payload.get("cache_creation_input_tokens"))
    return Usage(
        input_tokens=_int(payload.get("input_tokens")) + cache_read + cache_write,
        output_tokens=_int(payload.get("output_tokens")),
        cache_read_tokens=cache_read,
        cache_write_tokens=cache_write,
    )

def _extract_error_text(body: str) -> str:
    """从错误响应体里抽可读信息（``error.message`` / ``message`` / 原文）。"""
    text = (body or "").strip()
    if not text:
        return ""
    try:
        payload = json.loads(text)
    except ValueError:
        return text[:500]
    if isinstance(payload, dict):
        error = payload.get("error")
        if isinstance(error, dict):
            message = error.get("message")
            if message:
                return str(message)[:500]
        if isinstance(error, str) and error:
            return error[:500]
        message = payload.get("message")
        if message:
            return str(message)[:500]
    return text[:500]

def _status_error(fmt: str, status: int, body: str) -> KernelError:
    """HTTP 状态 -> 异常。401/403 不可重试；429/5xx/408 可重试。"""
    detail = _extract_error_text(body)
    message = f"{fmt}: status {status}" + (f": {detail}" if detail else "")
    if status in (401, 403):
        return AuthError(message)
    if status in _RETRYABLE_STATUS or 500 <= status <= 599:
        return RetryableError(message)
    return KernelError(message)

def _frame_error(fmt: str, error: Any) -> KernelError:
    """流内 ``error`` 帧/对象 -> 异常（识别鉴权类与可重试类）。"""
    error_type = ""
    message = ""
    if isinstance(error, dict):
        error_type = str(error.get("type") or error.get("code") or "")
        message = str(error.get("message") or "")
    elif isinstance(error, str):
        message = error
    text = f"{fmt}: {message or 'stream error'}"
    lowered = error_type.lower()
    if lowered in _AUTH_ERROR_TYPES or "auth" in lowered or "api_key" in lowered:
        return AuthError(text)
    if (
        lowered in _RETRYABLE_ERROR_TYPES
        or "overload" in lowered
        or "rate_limit" in lowered
        or "timeout" in lowered
        or "server_error" in lowered
    ):
        return RetryableError(text)
    return KernelError(text)

def _iter_sse(lines: Iterable[str]) -> Iterator[tuple[str, str]]:
    """SSE 行 -> ``(event, data)``。对应 norma ``sseScanner.next``。

    - 空行是一个事件的结束；多行 ``data:`` 用 ``\\n`` 拼接（SSE 规范）。
    - 兼容 ``\\r\\n``（httpx 已去 ``\\n``，这里再 ``rstrip("\\r")``）。
    - 注释行（``:`` 开头）与 ``id:`` / ``retry:`` 忽略。
    """
    event = ""
    data_lines: list[str] = []
    for raw in lines:
        line = str(raw).rstrip("\r")
        if line == "":
            if event or data_lines:
                yield event, "\n".join(data_lines)
            event = ""
            data_lines = []
            continue
        if line.startswith(":"):
            continue
        field, sep, value = line.partition(":")
        if not sep:
            continue
        if value.startswith(" "):
            value = value[1:]
        if field == "event":
            event = value.strip()
        elif field == "data":
            data_lines.append(value)
    if event or data_lines:
        yield event, "\n".join(data_lines)

def _parse_args(raw: str) -> dict[str, Any]:
    """把流式拼起来的 tool 参数 JSON 解析成 dict。非法 JSON 回退 ``{}``。"""
    text = (raw or "").strip()
    if not text:
        return {}
    try:
        parsed = json.loads(text)
    except ValueError:
        log.debug("[llm] tool 参数不是合法 JSON，回退 {}: %r", text[:200])
        return {}
    if isinstance(parsed, dict):
        return parsed
    return {"value": parsed}

# ================================================================ 消息编码

def _openai_messages(
    system: Iterable[str] | None, messages: Sequence[Message]
) -> list[dict[str, Any]]:
    """统一消息模型 -> openai ``messages``。

    - system 段拼成首条 ``role=system`` 消息（对应 norma ``toOpenAIMessages``）。
    - assistant 的 tool_use 块 -> ``tool_calls``；thinking -> ``reasoning_content``。
    - user 消息里的 tool_result 块 -> 独立的 ``role=tool`` 消息。
    - 内容为空且没有 tool_calls 的 assistant 消息补 ``"…"``，否则 OpenAI 会
      400（``content or tool_calls must be set``）。
    """
    out: list[dict[str, Any]] = []
    system_text = _join_system(system)
    if system_text:
        out.append({"role": "system", "content": system_text})
    for message in messages or []:
        role = str(getattr(message, "role", "user") or "user")
        blocks = _blocks_of(message)
        if role == "system":
            text = _text_of(blocks)
            if text:
                out.append({"role": "system", "content": text})
            continue
        if role == "tool":
            tool_call_id = str(getattr(message, "tool_call_id", "") or "")
            out.append(
                {
                    "role": "tool",
                    "tool_call_id": tool_call_id,
                    "content": _flatten_content(blocks) if blocks else "",
                }
            )
            continue
        if role == "assistant":
            text_parts: list[str] = []
            reasoning_parts: list[str] = []
            tool_calls: list[dict[str, Any]] = []
            for block in blocks:
                block_type = str(block.get("type") or "")
                if block_type == "text":
                    text_parts.append(str(block.get("text") or ""))
                elif block_type == "thinking":
                    reasoning_parts.append(str(block.get("thinking") or ""))
                elif block_type == "tool_use":
                    tool_calls.append(
                        {
                            "id": str(block.get("id") or ""),
                            "type": "function",
                            "function": {
                                "name": str(block.get("name") or ""),
                                "arguments": json.dumps(
                                    block.get("input")
                                    if isinstance(block.get("input"), dict)
                                    else {},
                                    ensure_ascii=False,
                                ),
                            },
                        }
                    )
            payload: dict[str, Any] = {"role": "assistant"}
            text = "".join(text_parts)
            if text or tool_calls:
                payload["content"] = text
            else:
                payload["content"] = "…"
            if reasoning_parts:
                payload["reasoning_content"] = "".join(reasoning_parts)
            if tool_calls:
                payload["tool_calls"] = tool_calls
            out.append(payload)
            continue
        # role == "user"（以及未知角色按 user 处理）
        text_parts = []
        tool_messages: list[dict[str, Any]] = []
        for block in blocks:
            block_type = str(block.get("type") or "")
            if block_type == "text":
                text_parts.append(str(block.get("text") or ""))
            elif block_type == "tool_result":
                tool_use_id = str(block.get("tool_use_id") or "")
                if not tool_use_id:
                    continue
                tool_messages.append(
                    {
                        "role": "tool",
                        "tool_call_id": tool_use_id,
                        "content": _flatten_content(block.get("content")),
                    }
                )
        out.extend(tool_messages)
        text = "".join(text_parts)
        if text:
            out.append({"role": "user", "content": text})
    return out

def _anthropic_messages(messages: Sequence[Message]) -> list[dict[str, Any]]:
    """统一消息模型 -> anthropic ``messages``（content blocks 形状）。

    - ``role=tool`` 转成一条 ``role=user`` 的 ``tool_result`` 块（Anthropic 没有
      tool 角色）。
    - thinking 块**不回放**（契约里没有 thinking 开关，等价于 norma 的
      ``filterThinkingBlocks(thinkingEnabled=False)``；anthropic 在未开启
      thinking 时拒绝回放 thinking 块）。
    - 空 content 的消息丢弃；相邻同角色消息合并（anthropic 要求交替）。
    """
    out: list[dict[str, Any]] = []
    for message in messages or []:
        role = str(getattr(message, "role", "user") or "user")
        if role == "system":
            continue
        blocks = _blocks_of(message)
        content: list[dict[str, Any]] = []
        if role == "tool":
            tool_use_id = str(getattr(message, "tool_call_id", "") or "")
            if not tool_use_id:
                continue
            content.append(
                {
                    "type": "tool_result",
                    "tool_use_id": tool_use_id,
                    "content": [{"type": "text", "text": _flatten_content(blocks)}],
                }
            )
        else:
            for block in blocks:
                block_type = str(block.get("type") or "")
                if block_type == "text":
                    text = str(block.get("text") or "")
                    if text:
                        content.append({"type": "text", "text": text})
                elif block_type == "thinking":
                    continue
                elif block_type == "tool_use":
                    payload = block.get("input")
                    content.append(
                        {
                            "type": "tool_use",
                            "id": str(block.get("id") or ""),
                            "name": str(block.get("name") or ""),
                            "input": payload if isinstance(payload, dict) else {},
                        }
                    )
                elif block_type == "tool_result":
                    tool_use_id = str(block.get("tool_use_id") or "")
                    if not tool_use_id:
                        continue
                    item: dict[str, Any] = {
                        "type": "tool_result",
                        "tool_use_id": tool_use_id,
                        "content": [
                            {
                                "type": "text",
                                "text": _flatten_content(block.get("content")),
                            }
                        ],
                    }
                    if block.get("is_error"):
                        item["is_error"] = True
                    content.append(item)
                elif block_type in ("image", "document"):
                    content.append(dict(block))
        if not content:
            continue
        out_role = "assistant" if role == "assistant" else "user"
        out.append({"role": out_role, "content": content})
    # 相邻同角色合并：删掉空消息后可能留下两条 user。
    merged: list[dict[str, Any]] = []
    for message in out:
        if merged and merged[-1]["role"] == message["role"]:
            merged[-1]["content"] = list(merged[-1]["content"]) + list(message["content"])
        else:
            merged.append(message)
    return merged

# ================================================================ openai-responses

def _responses_input(messages: Sequence[Message]) -> list[dict[str, Any]]:
    """统一消息模型 -> Responses API 的扁平 ``input`` items。

    对应 norma ``toResponsesInput``：

    - 文本块聚合成 ``{"role": ..., "content": text}``（保持块顺序：文本块
      必须在它后面的 tool_use / tool_result 之前 flush）；
    - assistant 的 tool_use -> ``{"type":"function_call", "call_id", "name",
      "arguments"}``（``arguments`` 是 JSON **字符串**）；
    - 工具结果 -> ``{"type":"function_call_output", "call_id", "output"}``；
    - thinking 块不回放（Responses API 自己管理 reasoning 状态）。
    """
    items: list[dict[str, Any]] = []
    for message in messages or []:
        role = str(getattr(message, "role", "user") or "user")
        if role == "system":
            continue
        blocks = _blocks_of(message)
        if role == "tool":
            tool_use_id = str(getattr(message, "tool_call_id", "") or "")
            if not tool_use_id:
                continue
            items.append(
                {
                    "type": "function_call_output",
                    "call_id": tool_use_id,
                    "output": _flatten_content(blocks),
                }
            )
            continue
        role_out = "assistant" if role == "assistant" else "user"
        text_parts: list[str] = []

        def flush_text() -> None:
            text = "".join(text_parts)
            if text:
                items.append({"role": role_out, "content": text})
                text_parts.clear()

        for block in blocks:
            block_type = str(block.get("type") or "")
            if block_type == "text":
                text_parts.append(str(block.get("text") or ""))
            elif block_type == "thinking":
                continue
            elif block_type == "tool_use":
                flush_text()
                payload = block.get("input")
                items.append(
                    {
                        "type": "function_call",
                        "call_id": str(block.get("id") or ""),
                        "name": str(block.get("name") or ""),
                        "arguments": json.dumps(
                            payload if isinstance(payload, dict) else {},
                            ensure_ascii=False,
                        ),
                    }
                )
            elif block_type == "tool_result":
                flush_text()
                tool_use_id = str(block.get("tool_use_id") or "")
                if not tool_use_id:
                    continue
                items.append(
                    {
                        "type": "function_call_output",
                        "call_id": tool_use_id,
                        "output": _flatten_content(block.get("content")),
                    }
                )
        flush_text()
    return items

def _openai_responses_usage(payload: Any) -> Usage:
    """Responses API usage -> 归一化 Usage。

    ``input_tokens`` 已经包含缓存部分（OpenAI 语义），
    ``input_tokens_details.cached_tokens`` 是其中的缓存子集。
    """
    if not isinstance(payload, dict):
        return Usage()
    details = payload.get("input_tokens_details")
    cached = _int(details.get("cached_tokens")) if isinstance(details, dict) else 0
    return Usage(
        input_tokens=_int(payload.get("input_tokens")),
        output_tokens=_int(payload.get("output_tokens")),
        cache_read_tokens=cached,
    )

def _responses_payload_chunks(payload: dict[str, Any]) -> Iterator[StreamChunk]:
    """解析一个**非流式** Responses API 响应体为 chunks。"""
    if payload.get("error"):
        raise _frame_error("openai-responses", payload.get("error"))
    # 有的网关把最终响应包在 {"type":"response.completed","response":{...}} 里。
    if not isinstance(payload.get("output"), list):
        inner = payload.get("response")
        if isinstance(inner, dict):
            payload = inner
    usage = payload.get("usage")
    if isinstance(usage, dict):
        yield StreamChunk(kind=CHUNK_USAGE, usage=_openai_responses_usage(usage))
    for index, item in enumerate(payload.get("output") or []):
        if not isinstance(item, dict):
            continue
        item_type = str(item.get("type") or "")
        if item_type == "message":
            for block in item.get("content") or []:
                if not isinstance(block, dict):
                    continue
                if str(block.get("type") or "") == "output_text" and block.get("text"):
                    yield StreamChunk(
                        kind=CHUNK_TEXT, text=str(block.get("text") or "")
                    )
        elif item_type == "reasoning":
            for block in list(item.get("summary") or []) + list(item.get("content") or []):
                if not isinstance(block, dict) or not block.get("text"):
                    continue
                if str(block.get("type") or "") in ("summary_text", "reasoning_text", ""):
                    yield StreamChunk(
                        kind=CHUNK_THINKING, text=str(block.get("text") or "")
                    )
        elif item_type == "function_call":
            yield StreamChunk(
                kind=CHUNK_TOOL_START,
                tool_index=index,
                tool_id=str(item.get("call_id") or ""),
                tool_name=str(item.get("name") or ""),
            )
            arguments = item.get("arguments")
            if isinstance(arguments, dict):
                arguments = json.dumps(arguments, ensure_ascii=False)
            if isinstance(arguments, str) and arguments.strip():
                yield StreamChunk(
                    kind=CHUNK_TOOL_DELTA, tool_index=index, args_delta=arguments
                )

# ================================================================ 流式聚合

class _Accumulator:
    """把 ``StreamChunk`` 归并成一条 assistant Message。对应 norma ``Accumulator``。

    text 与 thinking 按到达顺序分块（切换类型时落块），tool_use 块在第一次出现
    （``tool_call_start``）时就落块，参数留给 ``message()`` 统一解析。
    """

    def __init__(self) -> None:
        self.usage = Usage()
        self._blocks: list[dict[str, Any]] = []
        self._text_parts: list[str] = []
        self._thinking_parts: list[str] = []
        self._tools: dict[int, dict[str, Any]] = {}
        self._tool_order: list[int] = []

    def _flush(self) -> None:
        if self._thinking_parts:
            self._blocks.append(
                {"type": "thinking", "thinking": "".join(self._thinking_parts)}
            )
            self._thinking_parts = []
        if self._text_parts:
            self._blocks.append({"type": "text", "text": "".join(self._text_parts)})
            self._text_parts = []

    def _tool_entry(self, index: int) -> dict[str, Any]:
        entry = self._tools.get(index)
        if entry is None:
            block: dict[str, Any] = {
                "type": "tool_use",
                "id": "",
                "name": "",
                "input": {},
            }
            entry = {"block": block, "args": ""}
            self._tools[index] = entry
            self._tool_order.append(index)
            self._blocks.append(block)
        return entry

    def add(self, chunk: StreamChunk) -> None:
        kind = chunk.kind
        if kind == CHUNK_TEXT:
            if not chunk.text:
                return
            if self._thinking_parts:
                self._flush()
            self._text_parts.append(chunk.text)
        elif kind == CHUNK_THINKING:
            if not chunk.text:
                return
            if self._text_parts:
                self._flush()
            self._thinking_parts.append(chunk.text)
        elif kind == CHUNK_TOOL_START:
            self._flush()
            entry = self._tool_entry(chunk.tool_index)
            if chunk.tool_id:
                entry["block"]["id"] = chunk.tool_id
            if chunk.tool_name:
                entry["block"]["name"] = chunk.tool_name
        elif kind == CHUNK_TOOL_DELTA:
            entry = self._tool_entry(chunk.tool_index)
            entry["args"] += chunk.args_delta or ""
        elif kind == CHUNK_USAGE and chunk.usage is not None:
            self.usage += chunk.usage

    def message(self) -> Message:
        self._flush()
        tool_calls: list[dict[str, Any]] = []
        for index in self._tool_order:
            entry = self._tools[index]
            block = entry["block"]
            payload = _parse_args(str(entry["args"]))
            block["input"] = payload
            tool_calls.append(
                {"id": block["id"], "name": block["name"], "input": payload}
            )
        content = "".join(
            str(block.get("text") or "")
            for block in self._blocks
            if block.get("type") == "text"
        )
        return Message(
            role="assistant",
            content=content,
            blocks=self._blocks,
            tool_calls=tool_calls,
        )

# ================================================================ 缓冲响应（网关忽略 stream 时）

def _openai_payload_chunks(payload: dict[str, Any]) -> Iterator[StreamChunk]:
    """解析一个**非流式** openai Chat Completions 响应体为 chunks。"""
    if payload.get("error"):
        raise _frame_error("openai", payload.get("error"))
    choices = payload.get("choices")
    if not isinstance(choices, list) or not choices:
        raise KernelError("openai: empty response (no choices)")
    usage = payload.get("usage")
    if isinstance(usage, dict):
        yield StreamChunk(kind=CHUNK_USAGE, usage=_openai_usage(usage))
    first = choices[0] if isinstance(choices[0], dict) else {}
    message = first.get("message") if isinstance(first.get("message"), dict) else {}
    reasoning = _pick_reasoning(message)
    if reasoning:
        yield StreamChunk(kind=CHUNK_THINKING, text=reasoning)
    content = message.get("content")
    if isinstance(content, str) and content:
        yield StreamChunk(kind=CHUNK_TEXT, text=content)
    refusal = message.get("refusal")
    if isinstance(refusal, str) and refusal:
        yield StreamChunk(kind=CHUNK_TEXT, text=refusal)
    for index, item in enumerate(message.get("tool_calls") or []):
        if not isinstance(item, dict):
            continue
        function = item.get("function") if isinstance(item.get("function"), dict) else {}
        yield StreamChunk(
            kind=CHUNK_TOOL_START,
            tool_index=index,
            tool_id=str(item.get("id") or ""),
            tool_name=str(function.get("name") or ""),
        )
        arguments = function.get("arguments")
        if isinstance(arguments, str) and arguments:
            yield StreamChunk(
                kind=CHUNK_TOOL_DELTA, tool_index=index, args_delta=arguments
            )
        elif isinstance(arguments, dict):
            yield StreamChunk(
                kind=CHUNK_TOOL_DELTA,
                tool_index=index,
                args_delta=json.dumps(arguments, ensure_ascii=False),
            )

def _anthropic_payload_chunks(payload: dict[str, Any]) -> Iterator[StreamChunk]:
    """解析一个**非流式** anthropic Messages 响应体为 chunks。"""
    if str(payload.get("type") or "") == "error" or payload.get("error"):
        raise _frame_error("anthropic", payload.get("error") or payload)
    usage = payload.get("usage")
    if isinstance(usage, dict):
        yield StreamChunk(kind=CHUNK_USAGE, usage=_anthropic_usage(usage))
    for index, block in enumerate(payload.get("content") or []):
        if not isinstance(block, dict):
            continue
        block_type = str(block.get("type") or "")
        if block_type == "text" and block.get("text"):
            yield StreamChunk(kind=CHUNK_TEXT, text=str(block.get("text") or ""))
        elif block_type == "thinking" and block.get("thinking"):
            yield StreamChunk(kind=CHUNK_THINKING, text=str(block.get("thinking") or ""))
        elif block_type == "tool_use":
            yield StreamChunk(
                kind=CHUNK_TOOL_START,
                tool_index=index,
                tool_id=str(block.get("id") or ""),
                tool_name=str(block.get("name") or ""),
            )
            if block.get("input") is not None:
                yield StreamChunk(
                    kind=CHUNK_TOOL_DELTA,
                    tool_index=index,
                    args_delta=json.dumps(block.get("input"), ensure_ascii=False),
                )

# ================================================================ 客户端

class LLMClient:
    """两种 wire format 的 LLM 客户端。

    对应 norma 的 ``llm.NewProvider`` + ``Provider.Stream/Complete``。线程安全：
    每次调用新建一个 ``httpx.Client``，实例本身只读。
    """

    def __init__(
        self,
        *,
        format: str,
        base_url: str,
        api_key: str,
        model: str,
        proxy: str = "",
        timeout: float = DEFAULT_TIMEOUT,
        max_tokens: int = 0,
        transport: httpx.BaseTransport | None = None,
    ) -> None:
        self.format = _normalize_format(format)
        self.model = str(model or "")
        env_key = "ANTHROPIC_API_KEY" if self.format == "anthropic" else "OPENAI_API_KEY"
        env_base = "ANTHROPIC_BASE_URL" if self.format == "anthropic" else "OPENAI_BASE_URL"
        self.api_key = str(api_key or "").strip() or str(os.environ.get(env_key) or "")
        base = str(base_url or "").strip().rstrip("/")
        if not base:
            base = (
                str(os.environ.get(env_base) or "").strip().rstrip("/")
                or DEFAULT_BASE_URL[self.format]
            )
        self.base_url = base
        from rnet.build_profile import LOCKED_BUILD, enforce_base_url

        if LOCKED_BUILD:
            enforce_base_url(base)
        self.proxy = str(proxy or "").strip()
        try:
            parsed_timeout = float(timeout)
        except (TypeError, ValueError):
            parsed_timeout = DEFAULT_TIMEOUT
        self.timeout = parsed_timeout if parsed_timeout > 0 else DEFAULT_TIMEOUT
        try:
            parsed_max_tokens = int(max_tokens or 0)
        except (TypeError, ValueError):
            parsed_max_tokens = 0
        #: 输出上限。0 = 不发该字段（与 Go 内核 ``MaxTokens=0`` 一致）；
        #: anthropic 例外，它的 ``max_tokens`` 必填，见 ``_anthropic_body``。
        self.max_tokens = parsed_max_tokens if parsed_max_tokens > 0 else 0
        #: 测试注入点：``httpx.MockTransport``。生产调用不传。
        self._transport = transport
        # ---- 取消支持（R10）----
        #: 保护下面四个字段；``cancel()`` 会从别的线程读写。
        self._active_lock = threading.Lock()
        #: 当前进行中的 client / response。``cancel()`` 会 close 它们（集合以
        #: 支持调度器偶尔复用同一个 client 的并发调用；正常内核是一次一个）。
        self._active_clients: set[httpx.Client] = set()
        self._active_responses: set[httpx.Response] = set()
        #: 本次请求是否被 ``cancel()`` 打断。每次 ``stream()`` 开始时清掉。
        self._cancelled = False

    # ------------------------------------------------------------ 请求构造

    def _endpoint(self) -> str:
        """拼出请求 URL。对应 norma 的 ``BaseURL + path``。"""
        base = self.base_url
        if self.format == "anthropic":
            if base.endswith("/messages"):
                return base
            if base.endswith("/v1"):
                return base + "/messages"
            return base + "/v1/messages"
        if self.format == "openai-responses":
            if base.endswith("/responses"):
                return base
            return base + "/responses"
        if base.endswith("/chat/completions"):
            return base
        return base + "/chat/completions"

    def _headers(self, *, accept: str) -> dict[str, str]:
        headers = {"content-type": "application/json", "accept": accept}
        if self.format == "anthropic":
            headers["x-api-key"] = self.api_key
            headers["anthropic-version"] = ANTHROPIC_VERSION
        else:
            headers["authorization"] = f"Bearer {self.api_key}"
        return headers

    def _openai_body(
        self,
        *,
        system: Iterable[str] | None,
        messages: Sequence[Message],
        tools: Iterable[dict[str, Any]] | None,
        stream: bool,
    ) -> dict[str, Any]:
        body: dict[str, Any] = {
            "model": self.model,
            "messages": _openai_messages(system, messages),
            "stream": stream,
        }
        defs = _tool_defs(tools)
        if defs:
            body["tools"] = [
                {
                    "type": "function",
                    "function": {
                        "name": item["name"],
                        "description": item["description"],
                        "parameters": item["input_schema"],
                    },
                }
                for item in defs
            ]
        if self.max_tokens > 0:
            # 与 Go 内核一致：默认（0）不传上限，避免网关对未知字段报错。
            body["max_tokens"] = self.max_tokens
        if stream:
            # 流式才带；有些网关在非流式请求上拒绝这个字段（norma 同行为）。
            body["stream_options"] = {"include_usage": True}
        return body

    def _anthropic_body(
        self,
        *,
        system: Iterable[str] | None,
        messages: Sequence[Message],
        tools: Iterable[dict[str, Any]] | None,
        stream: bool,
    ) -> dict[str, Any]:
        body: dict[str, Any] = {
            "model": self.model,
            "max_tokens": self.max_tokens or DEFAULT_ANTHROPIC_MAX_TOKENS,
            "messages": _anthropic_messages(messages),
            "stream": stream,
        }
        system_parts: list[str] = []
        system_text = _join_system(system)
        if system_text:
            system_parts.append(system_text)
        for message in messages or []:
            if str(getattr(message, "role", "") or "") != "system":
                continue
            text = _text_of(_blocks_of(message))
            if text.strip():
                system_parts.append(text.strip())
        if system_parts:
            body["system"] = [{"type": "text", "text": "\n\n".join(system_parts)}]
        defs = _tool_defs(tools)
        if defs:
            body["tools"] = [
                {
                    "name": item["name"],
                    "description": item["description"],
                    "input_schema": item["input_schema"],
                }
                for item in defs
            ]
        return body

    def _openai_responses_body(
        self,
        *,
        system: Iterable[str] | None,
        messages: Sequence[Message],
        tools: Iterable[dict[str, Any]] | None,
        stream: bool,
    ) -> dict[str, Any]:
        """Responses API 请求体。对应 norma ``openai_responses.go::buildBody``。

        与 Chat Completions 的差异：``input``（扁平 items）代替 ``messages``、
        ``instructions`` 承载 system、工具 schema 扁平（不包 ``function``）、
        上限字段是 ``max_output_tokens``、``store=false``（无状态，每次带全量
        历史）。thinking 块不回放（Responses API 自己管理 reasoning 状态）。
        """
        body: dict[str, Any] = {
            "model": self.model,
            "input": _responses_input(messages),
            "stream": stream,
            "store": False,
        }
        instructions_parts: list[str] = []
        system_text = _join_system(system)
        if system_text:
            instructions_parts.append(system_text)
        for message in messages or []:
            if str(getattr(message, "role", "") or "") != "system":
                continue
            text = _text_of(_blocks_of(message)).strip()
            if text:
                instructions_parts.append(text)
        if instructions_parts:
            body["instructions"] = "\n\n".join(instructions_parts)
        defs = _tool_defs(tools)
        if defs:
            body["tools"] = [
                {
                    "type": "function",
                    "name": item["name"],
                    "description": item["description"],
                    "parameters": item["input_schema"],
                }
                for item in defs
            ]
        if self.max_tokens > 0:
            body["max_output_tokens"] = self.max_tokens
        return body

    def _body(
        self,
        *,
        system: Iterable[str] | None,
        messages: Sequence[Message],
        tools: Iterable[dict[str, Any]] | None,
        stream: bool,
    ) -> dict[str, Any]:
        if self.format == "anthropic":
            return self._anthropic_body(
                system=system, messages=messages, tools=tools, stream=stream
            )
        if self.format == "openai-responses":
            return self._openai_responses_body(
                system=system, messages=messages, tools=tools, stream=stream
            )
        return self._openai_body(
            system=system, messages=messages, tools=tools, stream=stream
        )

    def _new_client(self) -> httpx.Client:
        kwargs: dict[str, Any] = {
            "timeout": httpx.Timeout(self.timeout, connect=CONNECT_TIMEOUT),
            # 关键：**不要**读进程环境里的代理。
            # 抓包时 engine 会把 HTTPS_PROXY/HTTP_PROXY 压进 os.environ 给
            # worker 的 shell 用；httpx 默认 trust_env=True 会顺带把 LLM
            # 请求也送进自己的 MITM 代理，响应解压报
            # "Error -3 while decompressing data"，整轮 worker 全部失败。
            # LLM 出网只认 profile.proxy 这一个显式配置。
            "trust_env": False,
            # 显式声明不接收 zstd / br：httpx 装了 zstandard 就会在
            # Accept-Encoding 里带上 zstd，而部分网关（Cloudflare/nginx）
            # 会返回 content-encoding: zstd 但正文其实没压，解码时报
            # "Unknown frame descriptor"，整轮 planner 直接失败。
            # 只留 gzip/deflate，出问题也能被 httpx 正常处理。
            "headers": {"accept-encoding": "gzip, deflate"},
        }
        proxy = _normalize_proxy_url(self.proxy)
        if proxy:
            kwargs["proxy"] = proxy
        if self._transport is not None:
            kwargs["transport"] = self._transport
        return httpx.Client(**kwargs)

    # ------------------------------------------------------------ 取消

    def cancel(self) -> None:
        """中止当前进行中的请求。**可从其他线程调用，幂等。**

        ``close()`` 活跃的 ``httpx.Response`` / ``httpx.Client`` 会立刻打断
        正在阻塞的 ``iter_lines()`` / 等响应头的连接（Windows 上表现为
        ``httpx.ReadError``），``stream()`` 再把它翻译成
        :class:`RequestAbortedError`。

        没有请求在跑时只置标记；下一次 ``stream()`` 开始会清掉标记，所以
        不会影响后续请求。
        """
        with self._active_lock:
            self._cancelled = True
            responses = list(self._active_responses)
            clients = list(self._active_clients)
        for active in [*responses, *clients]:
            self._close_quietly(active)

    def _was_cancelled(self) -> bool:
        with self._active_lock:
            return self._cancelled

    def _add_active_client(self, client: httpx.Client) -> None:
        """登记活跃 client；若期间已被取消，关掉它并立刻中止。"""
        with self._active_lock:
            self._active_clients.add(client)
            cancelled = self._cancelled
        if cancelled:
            self._close_quietly(client)
            raise RequestAbortedError("request aborted")

    def _add_active_response(self, response: httpx.Response) -> None:
        """登记活跃 response；若期间已被取消，关掉它并立刻中止。"""
        with self._active_lock:
            self._active_responses.add(response)
            cancelled = self._cancelled
        if cancelled:
            self._close_quietly(response)
            raise RequestAbortedError("request aborted")

    def _drop_active_client(self, client: httpx.Client) -> None:
        with self._active_lock:
            self._active_clients.discard(client)

    def _drop_active_response(self, response: httpx.Response) -> None:
        with self._active_lock:
            self._active_responses.discard(response)

    @staticmethod
    def _close_quietly(target: Any) -> None:
        """``close()`` 并吞掉异常（可能已被另一个线程 / 上下文管理器关掉）。"""
        try:
            target.close()
        except Exception:  # noqa: BLE001 - 关闭失败不影响取消语义
            log.debug("[llm] cancel: close 失败（忽略）", exc_info=True)

    # ------------------------------------------------------------ 对外方法

    def stream(
        self,
        *,
        system: list[str],
        messages: list[Message],
        tools: list[dict[str, Any]],
    ) -> Iterator[StreamChunk]:
        """流式调用，逐块产出 ``StreamChunk``（最后一块是 ``kind="done"``）。

        HTTP/网络错误在这里抛出：401/403 -> ``AuthError``；429/5xx/超时/网络
        -> ``RetryableError``；其余 4xx -> ``KernelError``。

        **取消**：另一个线程调用 :meth:`cancel` 会 close 当前 client / response，
        阻塞中的读会立刻抛异常，这里把它翻译成 :class:`RequestAbortedError`
        （``RetryableError`` 子类，``reason="aborted_streaming"``）。没有调用
        ``cancel()`` 时行为与之前完全一致。
        """
        body = self._body(system=system, messages=messages, tools=tools, stream=True)
        url = self._endpoint()
        headers = self._headers(accept="text/event-stream")
        with self._active_lock:
            # 每次请求开始前清标记：上一次的 cancel 不污染下一次请求。
            self._cancelled = False
        response: httpx.Response | None = None
        try:
            with self._new_client() as client:
                try:
                    self._add_active_client(client)
                    with client.stream(
                        "POST", url, json=body, headers=headers
                    ) as response:
                        if response.status_code >= 400:
                            try:
                                raw_error = response.read()
                            except httpx.HTTPError:
                                raw_error = b""
                            raise _status_error(
                                self.format,
                                response.status_code,
                                raw_error.decode("utf-8", "replace"),
                            )
                        self._add_active_response(response)
                        content_type = str(
                            response.headers.get("content-type") or ""
                        ).lower()
                        if "text/event-stream" in content_type:
                            yield from self._stream_sse(response)
                        else:
                            yield from self._buffered_chunks(response.read())
                finally:
                    if response is not None:
                        self._drop_active_response(response)
                    self._drop_active_client(client)
        except RequestAbortedError:
            raise
        except (AuthError, RetryableError, KernelError) as exc:
            if self._was_cancelled():
                raise RequestAbortedError("request aborted") from exc
            raise
        except httpx.TimeoutException as exc:
            if self._was_cancelled():
                raise RequestAbortedError("request aborted") from exc
            raise RetryableError(f"{self.format}: 请求超时: {exc}") from exc
        except httpx.HTTPError as exc:
            if self._was_cancelled():
                raise RequestAbortedError("request aborted") from exc
            raise RetryableError(f"{self.format}: 网络错误: {exc}") from exc
        except Exception as exc:  # noqa: BLE001 - close() 可能抛非 HTTPError 形态
            if self._was_cancelled():
                raise RequestAbortedError("request aborted") from exc
            raise
        yield StreamChunk(kind=CHUNK_DONE)

    def complete(
        self,
        *,
        system: list[str],
        messages: list[Message],
        tools: list[dict[str, Any]],
    ) -> tuple[Message, Usage]:
        """非流式补全：内部复用 ``stream()`` 聚合成完整 assistant 消息。"""
        accumulator = _Accumulator()
        for chunk in self.stream(system=system, messages=messages, tools=tools):
            accumulator.add(chunk)
        return accumulator.message(), accumulator.usage

    # ------------------------------------------------------------ 流解析

    def _stream_sse(self, response: httpx.Response) -> Iterator[StreamChunk]:
        events = _iter_sse(response.iter_lines())
        if self.format == "anthropic":
            yield from self._stream_anthropic(events)
        elif self.format == "openai-responses":
            yield from self._stream_responses(events)
        else:
            yield from self._stream_openai(events)

    def _stream_openai(
        self, events: Iterable[tuple[str, str]]
    ) -> Iterator[StreamChunk]:
        """openai SSE 帧解析。对应 norma ``parseOpenAIFrame``。"""
        started: set[int] = set()
        for _event, data in events:
            text = data.strip()
            if not text:
                continue
            if text == "[DONE]":
                return
            try:
                frame = json.loads(text)
            except ValueError:
                log.debug("[llm] openai: 忽略非 JSON 帧: %r", text[:200])
                continue
            if not isinstance(frame, dict):
                continue
            if frame.get("error"):
                raise _frame_error("openai", frame.get("error"))
            usage = frame.get("usage")
            if isinstance(usage, dict):
                yield StreamChunk(kind=CHUNK_USAGE, usage=_openai_usage(usage))
            choices = frame.get("choices")
            if not isinstance(choices, list) or not choices:
                continue
            first = choices[0] if isinstance(choices[0], dict) else {}
            delta = first.get("delta")
            if not isinstance(delta, dict):
                continue
            reasoning = _pick_reasoning(delta)
            if reasoning:
                yield StreamChunk(kind=CHUNK_THINKING, text=reasoning)
            content = delta.get("content")
            if isinstance(content, str) and content:
                yield StreamChunk(kind=CHUNK_TEXT, text=content)
            refusal = delta.get("refusal")
            if isinstance(refusal, str) and refusal:
                yield StreamChunk(kind=CHUNK_TEXT, text=refusal)
            for item in delta.get("tool_calls") or []:
                if not isinstance(item, dict):
                    continue
                index = _int(item.get("index"))
                function = (
                    item.get("function")
                    if isinstance(item.get("function"), dict)
                    else {}
                )
                tool_id = str(item.get("id") or "")
                tool_name = str(function.get("name") or "")
                # 同一 index 只发一次 start —— 分片里 id/name 只在第一片出现。
                if index not in started and (tool_id or tool_name):
                    started.add(index)
                    yield StreamChunk(
                        kind=CHUNK_TOOL_START,
                        tool_index=index,
                        tool_id=tool_id,
                        tool_name=tool_name,
                    )
                arguments = function.get("arguments")
                if isinstance(arguments, str) and arguments:
                    yield StreamChunk(
                        kind=CHUNK_TOOL_DELTA,
                        tool_index=index,
                        args_delta=arguments,
                    )

    def _stream_responses(
        self, events: Iterable[tuple[str, str]]
    ) -> Iterator[StreamChunk]:
        """openai Responses API SSE 解析。对应 norma ``parseResponsesFrame``。

        事件名优先用 SSE 的 ``event:`` 行；有些网关只在 JSON 里给 ``type``，
        所以两者都看。``output_index`` 当作 ``tool_index`` 用（同一函数调用的
        start / delta 必须落在同一个 index 上）。
        """
        tool_indexes: dict[str, int] = {}
        started: set[int] = set()
        args_seen: set[int] = set()
        text_seen = False

        def index_of(frame: dict[str, Any]) -> int:
            """取 output_index；缺失时按 item_id 回查，最后回退 0。"""
            if "output_index" in frame:
                return _int(frame.get("output_index"))
            item_id = str(frame.get("item_id") or "")
            if item_id and item_id in tool_indexes:
                return tool_indexes[item_id]
            return 0

        for event, data in events:
            text = data.strip()
            if not text:
                continue
            if text == "[DONE]":
                return
            try:
                frame = json.loads(text)
            except ValueError:
                log.debug(
                    "[llm] openai-responses: 忽略非 JSON 帧: %r", text[:200]
                )
                continue
            if not isinstance(frame, dict):
                continue
            frame_type = str(event or "").strip() or str(frame.get("type") or "")
            if frame_type == "response.output_text.delta":
                delta = frame.get("delta")
                if isinstance(delta, str) and delta:
                    text_seen = True
                    yield StreamChunk(kind=CHUNK_TEXT, text=delta)
            elif frame_type in (
                "response.reasoning_summary_text.delta",
                "response.reasoning_text.delta",
            ):
                delta = frame.get("delta")
                if isinstance(delta, str) and delta:
                    yield StreamChunk(kind=CHUNK_THINKING, text=delta)
            elif frame_type == "response.output_item.added":
                item = frame.get("item")
                if not isinstance(item, dict):
                    continue
                if str(item.get("type") or "") != "function_call":
                    continue
                index = index_of(frame)
                for key in (item.get("call_id"), item.get("id")):
                    if key:
                        tool_indexes[str(key)] = index
                started.add(index)
                yield StreamChunk(
                    kind=CHUNK_TOOL_START,
                    tool_index=index,
                    tool_id=str(item.get("call_id") or item.get("id") or ""),
                    tool_name=str(item.get("name") or ""),
                )
            elif frame_type == "response.function_call_arguments.delta":
                delta = frame.get("delta")
                if not isinstance(delta, str) or not delta:
                    continue
                index = index_of(frame)
                args_seen.add(index)
                yield StreamChunk(
                    kind=CHUNK_TOOL_DELTA, tool_index=index, args_delta=delta
                )
            elif frame_type == "response.output_item.done":
                # 兜底：个别网关不发 arguments.delta，只在 item.done 给全量参数。
                item = frame.get("item")
                if not isinstance(item, dict):
                    continue
                if str(item.get("type") or "") != "function_call":
                    continue
                index = index_of(frame)
                if index in args_seen:
                    continue
                arguments = item.get("arguments")
                if not isinstance(arguments, str) or not arguments.strip():
                    continue
                if index not in started:
                    started.add(index)
                    yield StreamChunk(
                        kind=CHUNK_TOOL_START,
                        tool_index=index,
                        tool_id=str(item.get("call_id") or ""),
                        tool_name=str(item.get("name") or ""),
                    )
                args_seen.add(index)
                yield StreamChunk(
                    kind=CHUNK_TOOL_DELTA, tool_index=index, args_delta=arguments
                )
            elif frame_type == "response.output_text.done":
                # 兜底：没有 delta 时用完整文本（有 delta 就不重复发）。
                if text_seen:
                    continue
                full_text = frame.get("text")
                if isinstance(full_text, str) and full_text:
                    text_seen = True
                    yield StreamChunk(kind=CHUNK_TEXT, text=full_text)
            elif frame_type in ("response.completed", "response.incomplete"):
                response = frame.get("response")
                if isinstance(response, dict):
                    usage = response.get("usage")
                    if isinstance(usage, dict):
                        yield StreamChunk(
                            kind=CHUNK_USAGE,
                            usage=_openai_responses_usage(usage),
                        )
            elif frame_type in ("response.failed", "error"):
                response = frame.get("response")
                error = frame.get("error")
                if error is None and isinstance(response, dict):
                    error = response.get("error")
                raise _frame_error("openai-responses", error or frame)

    def _stream_anthropic(
        self, events: Iterable[tuple[str, str]]
    ) -> Iterator[StreamChunk]:
        """anthropic SSE 帧解析。对应 norma ``parseAnthropicFrame``。"""
        for event, data in events:
            text = data.strip()
            if not text:
                continue
            try:
                frame = json.loads(text)
            except ValueError:
                # 容忍 keepalive / 非 JSON 行（norma 同样跳过）。
                continue
            if not isinstance(frame, dict):
                continue
            frame_type = str(frame.get("type") or event or "")
            if frame_type == "message_start":
                message = frame.get("message")
                usage = message.get("usage") if isinstance(message, dict) else None
                if isinstance(usage, dict):
                    # 输入侧在 message_start、输出侧在 message_delta；这里只取输入，
                    # 否则会和 message_delta 重复累加（norma 行为）。
                    start_usage = _anthropic_usage(usage)
                    start_usage.output_tokens = 0
                    yield StreamChunk(kind=CHUNK_USAGE, usage=start_usage)
            elif frame_type == "content_block_start":
                index = _int(frame.get("index"))
                block = frame.get("content_block")
                if not isinstance(block, dict):
                    continue
                block_type = str(block.get("type") or "")
                if block_type == "tool_use":
                    yield StreamChunk(
                        kind=CHUNK_TOOL_START,
                        tool_index=index,
                        tool_id=str(block.get("id") or ""),
                        tool_name=str(block.get("name") or ""),
                    )
                elif block_type == "text" and block.get("text"):
                    yield StreamChunk(
                        kind=CHUNK_TEXT, text=str(block.get("text") or "")
                    )
                elif block_type == "thinking" and block.get("thinking"):
                    yield StreamChunk(
                        kind=CHUNK_THINKING, text=str(block.get("thinking") or "")
                    )
            elif frame_type == "content_block_delta":
                index = _int(frame.get("index"))
                delta = frame.get("delta")
                if not isinstance(delta, dict):
                    continue
                delta_type = str(delta.get("type") or "")
                if delta_type == "text_delta" and delta.get("text"):
                    yield StreamChunk(
                        kind=CHUNK_TEXT, text=str(delta.get("text") or "")
                    )
                elif delta_type == "thinking_delta" and delta.get("thinking"):
                    yield StreamChunk(
                        kind=CHUNK_THINKING, text=str(delta.get("thinking") or "")
                    )
                elif delta_type == "signature_delta":
                    # StreamChunk 没有签名字段；契约里也不需要，直接丢弃。
                    log.debug("[llm] anthropic: 丢弃 thinking signature delta")
                elif delta_type == "input_json_delta" and delta.get("partial_json"):
                    yield StreamChunk(
                        kind=CHUNK_TOOL_DELTA,
                        tool_index=index,
                        args_delta=str(delta.get("partial_json") or ""),
                    )
            elif frame_type == "message_delta":
                usage = frame.get("usage")
                if isinstance(usage, dict):
                    yield StreamChunk(
                        kind=CHUNK_USAGE,
                        usage=_anthropic_usage(usage, output_only=True),
                    )
            elif frame_type == "message_stop":
                return
            elif frame_type == "error":
                raise _frame_error("anthropic", frame.get("error") or frame)

    def _buffered_chunks(self, raw: bytes) -> Iterator[StreamChunk]:
        """处理非 SSE 响应。

        两种情况：
        1. 网关忽略 ``stream=true``，直接回完整 JSON 补全 -> 解析成 chunks。
        2. 200 但 body 是 error 对象，或内容其实是 SSE 文本（content-type 不
           规范）-> 分别抛错 / 按 SSE 解析。
        """
        text = raw.decode("utf-8", "replace").strip()
        if not text:
            return
        if text.startswith("{") or text.startswith("["):
            try:
                payload = json.loads(text)
            except ValueError:
                payload = None
            if isinstance(payload, dict):
                if self.format == "anthropic":
                    yield from _anthropic_payload_chunks(payload)
                elif self.format == "openai-responses":
                    yield from _responses_payload_chunks(payload)
                else:
                    yield from _openai_payload_chunks(payload)
                return
        events = _iter_sse(text.splitlines())
        if self.format == "anthropic":
            yield from self._stream_anthropic(events)
        elif self.format == "openai-responses":
            yield from self._stream_responses(events)
        else:
            yield from self._stream_openai(events)

__all__ = [
    "ANTHROPIC_VERSION",
    "CHUNK_DONE",
    "CHUNK_KINDS",
    "CHUNK_TEXT",
    "CHUNK_THINKING",
    "CHUNK_TOOL_DELTA",
    "CHUNK_TOOL_START",
    "CHUNK_USAGE",
    "CONNECT_TIMEOUT",
    "DEFAULT_ANTHROPIC_MAX_TOKENS",
    "DEFAULT_BASE_URL",
    "DEFAULT_TIMEOUT",
    "LLMClient",
    "AuthError",
    "KernelError",
    "Message",
    "RequestAbortedError",
    "RetryableError",
    "StreamChunk",
    "Usage",
]