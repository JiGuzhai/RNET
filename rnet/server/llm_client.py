"""最小 LLM 客户端:连通性测试与模型列举。

ARTEX 的 LLM 实现来自外部库 ``github.com/Autumn-27/norma/llm``(见 go.mod),
本项目里**没有**对应源码。所以 Python 侧重写一个**最小可用**的客户端,只覆盖
``server`` 层需要的两个操作:

- ``TestConnection`` —— 发一条极短的请求,验证端点/密钥/字段名是否可用
- ``ListModels``   —— 拉 ``/models`` 列表

========================  ==============================
ARTEX 侧调用                本文件
========================  ==============================
``agent.TestConnection``      test_connection()
``llm.Provider.ListModels``   list_models()
========================  ==============================

**支持三种 format**(与 ``LLMProfile.Format`` 一致):

| format | 路径 | 认证 | 请求体关键字段 |
| --- | --- | --- | --- |
| ``openai`` | ``/chat/completions`` | ``Authorization: Bearer`` | ``messages`` / ``max_tokens`` |
| ``anthropic`` | ``/messages`` | ``x-api-key`` + ``anthropic-version`` | ``messages`` / ``max_tokens`` |
| ``openai-responses`` | ``/responses`` | ``Authorization: Bearer`` | ``input`` / ``max_output_tokens`` |

**刻意不做的事**:重试、SSE 解析、工具调用、上下文压缩。连通性测试只需要
"发一条、收一条";重试参数甚至不能带进来 —— 测试有硬超时,叠加配置的重试
只会把本来能用的端点测成超时。
"""

from __future__ import annotations

import logging
import time
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlsplit

import httpx

log = logging.getLogger(__name__)

#: 连通性测试的硬超时(秒)。与 ARTEX 的 30s 对齐。
TEST_TIMEOUT_SECONDS = 30.0
#: 测试请求的输出上限(越小越快)。
TEST_MAX_TOKENS = 16
#: 默认 Anthropic 版本头。
ANTHROPIC_VERSION = "2023-06-01"

#: 支持的格式。
SUPPORTED_FORMATS = ("openai", "anthropic", "openai-responses")

#: httpx 0.28 要求 ``proxy=`` 是带 scheme 的完整 URL；用户手填的 profile.proxy
#: 可能是裸 ``host:port``，直接传会报 ``Unknown scheme for proxy URL``。
_ALLOWED_PROXY_SCHEMES = frozenset({"http", "https", "socks5"})


def _normalize_proxy_url(proxy: str) -> str:
    """把代理地址归一化成 httpx 能接受的 URL；非法值返回空串（= 直连）。

    规则与 ``rnet/server/web_tools.py::normalize_proxy``、``rnet/kernel/llm.py``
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


@dataclass(slots=True)
class LLMConfig:
    """一次调用的连接参数(对应 ``agent.Config``)。"""

    #: 对应 ``llm_profiles.id`` —— 熔断注册表用它做 key。
    #: 0 表示"还没有 id"（预检阶段构造的临时 config），此时跳过熔断记账。
    profile_id: int = 0

    provider: str = "openai"
    model: str = ""
    base_url: str = ""
    api_key: str = ""
    proxy: str = ""
    stream: bool = True
    thinking_type: str = ""
    reasoning_effort: str = ""
    session_header_key: str = ""
    max_tokens_field: str = ""
    max_tokens: int = 0

    def __post_init__(self) -> None:
        from rnet.build_profile import LOCKED_BUILD, enforce_base_url

        if LOCKED_BUILD:
            enforce_base_url(self.resolved_base())

    def resolved_base(self) -> str:
        """补齐默认 base_url 并去掉尾部斜杠。"""
        base = (self.base_url or "").strip().rstrip("/")
        if base:
            return base
        if self.provider == "anthropic":
            return "https://api.anthropic.com/v1"
        return "https://api.openai.com/v1"

class LLMClientError(Exception):
    """调用失败;消息可直接展示给用户。"""

#: 测试注入点:非 None 时所有请求走这个 transport(避免真实网络)。
_TEST_TRANSPORT: Any = None

def set_test_transport(transport: Any) -> None:
    """测试用:替换出站 transport。传 None 恢复真实网络。"""
    global _TEST_TRANSPORT
    _TEST_TRANSPORT = transport

def _client(config: LLMConfig, timeout: float) -> httpx.Client:
    """按配置建 httpx 客户端(含代理)。"""
    kwargs: dict[str, Any] = {"timeout": timeout}
    proxy = _normalize_proxy_url(config.proxy)
    if proxy:
        kwargs["proxy"] = proxy
    if _TEST_TRANSPORT is not None:
        kwargs["transport"] = _TEST_TRANSPORT
    return httpx.Client(**kwargs)

def _headers(config: LLMConfig, session_id: str = "") -> dict[str, str]:
    """按格式拼认证头。"""
    headers = {"Content-Type": "application/json"}
    if config.provider == "anthropic":
        headers["x-api-key"] = config.api_key
        headers["anthropic-version"] = ANTHROPIC_VERSION
    else:
        headers["Authorization"] = f"Bearer {config.api_key}"
    if config.session_header_key and session_id:
        headers[config.session_header_key] = session_id
    return headers

def _test_body(config: LLMConfig) -> tuple[str, dict[str, Any]]:
    """按格式返回 (路径, 请求体)。"""
    if config.provider == "anthropic":
        return "/messages", {
            "model": config.model,
            "max_tokens": TEST_MAX_TOKENS,
            "messages": [{"role": "user", "content": "ping"}],
        }
    if config.provider == "openai-responses":
        return "/responses", {
            "model": config.model,
            "max_output_tokens": TEST_MAX_TOKENS,
            "input": "ping",
        }
    body: dict[str, Any] = {
        "model": config.model,
        "messages": [{"role": "user", "content": "ping"}],
    }
    # 输出上限的字段名由配置决定:""=max_tokens;max_completion_tokens=新键
    field = config.max_tokens_field or "max_tokens"
    body[field] = TEST_MAX_TOKENS
    return "/chat/completions", body

def _extract_error(response: httpx.Response) -> str:
    """从错误响应里抽出可读信息。"""
    try:
        payload = response.json()
    except ValueError:
        text = (response.text or "").strip()
        return text[:500] or f"HTTP {response.status_code}"
    if isinstance(payload, dict):
        error = payload.get("error")
        if isinstance(error, dict):
            message = error.get("message")
            if message:
                return str(message)
        if isinstance(error, str) and error:
            return error
        message = payload.get("message")
        if message:
            return str(message)
    return f"HTTP {response.status_code}: {str(payload)[:300]}"

def _extract_text(config: LLMConfig, payload: dict[str, Any]) -> str:
    """从成功响应里抽出回复文本。"""
    if config.provider == "anthropic":
        blocks = payload.get("content")
        if isinstance(blocks, list):
            parts = [
                str(b.get("text") or "")
                for b in blocks
                if isinstance(b, dict) and b.get("type") == "text"
            ]
            return "".join(parts)
        return ""
    if config.provider == "openai-responses":
        output = payload.get("output")
        if isinstance(output, list):
            parts: list[str] = []
            for item in output:
                if not isinstance(item, dict):
                    continue
                for block in item.get("content") or []:
                    if isinstance(block, dict) and block.get("type") == "output_text":
                        parts.append(str(block.get("text") or ""))
            return "".join(parts)
        return str(payload.get("output_text") or "")
    choices = payload.get("choices")
    if isinstance(choices, list) and choices:
        first = choices[0]
        if isinstance(first, dict):
            message = first.get("message")
            if isinstance(message, dict):
                return str(message.get("content") or "")
    return ""

def test_connection(config: LLMConfig) -> tuple[int, str]:
    """发一条极短请求验证连通性。返回 (毫秒, 回复文本)。

    失败抛 ``LLMClientError``(消息可直接展示)。
    """
    if not config.api_key:
        raise LLMClientError("未提供 API Key")
    if not config.model:
        raise LLMClientError("未提供模型")
    if config.provider not in SUPPORTED_FORMATS:
        raise LLMClientError(f"不支持的格式：{config.provider}")

    path, body = _test_body(config)
    url = config.resolved_base() + path
    session_id = f"test-{int(time.time() * 1000)}"
    started = time.monotonic()
    try:
        with _client(config, TEST_TIMEOUT_SECONDS) as client:
            response = client.post(url, json=body, headers=_headers(config, session_id))
    except httpx.TimeoutException as exc:
        raise LLMClientError(f"连接超时（{TEST_TIMEOUT_SECONDS:.0f}s）") from exc
    except httpx.HTTPError as exc:
        raise LLMClientError(f"连接失败：{exc}") from exc

    elapsed_ms = int((time.monotonic() - started) * 1000)
    if response.status_code >= 400:
        raise LLMClientError(_extract_error(response))
    try:
        payload = response.json()
    except ValueError as exc:
        raise LLMClientError("响应不是合法 JSON") from exc
    if not isinstance(payload, dict):
        raise LLMClientError("响应格式异常")
    return elapsed_ms, _extract_text(config, payload)

def list_models(config: LLMConfig) -> list[str]:
    """拉取可用模型 id 列表(失败抛 ``LLMClientError``)。

    候选端点按顺序尝试,返回**第一个**给出非空列表的:

    - ``openai`` / ``openai-responses``:``{base}/models``(base 会先剥掉
      ``/chat/completions`` 或 ``/responses`` 后缀,容忍传完整端点 URL)
    - ``anthropic``:``{base}/models``;若 base 含 ``/anthropic`` 段,再回落到
      剥掉该段后的 ``/models`` 与 ``/v1/models``(DeepSeek 这类兼容第三方只在
      OpenAI 路径上暴露模型列表)
    """
    if not config.api_key:
        raise LLMClientError("未提供 API Key")

    base = config.resolved_base()

    if config.provider == "anthropic":
        b = base
        if b.endswith("/v1/messages"):
            b = b[: -len("/v1/messages")]
        b = b.rstrip("/")
        candidates: list[tuple[str, dict[str, str]]] = [(b + "/models", _headers(config))]
        if b.endswith("/anthropic"):
            root = b[: -len("/anthropic")].rstrip("/")
            bearer = {
                "Content-Type": "application/json",
                "Authorization": f"Bearer {config.api_key}",
            }
            candidates.append((root + "/models", bearer))
            candidates.append((root + "/v1/models", bearer))
    else:
        b = base
        for suffix in ("/chat/completions", "/responses"):
            if b.endswith(suffix):
                b = b[: -len(suffix)]
        b = b.rstrip("/")
        candidates = [(b + "/models", _headers(config))]

    last_error = ""
    empty_ok = False
    try:
        with _client(config, TEST_TIMEOUT_SECONDS) as client:
            for url, headers in candidates:
                try:
                    response = client.get(url, headers=headers)
                except httpx.HTTPError as exc:
                    last_error = f"连接失败：{exc}"
                    continue
                if response.status_code >= 400:
                    last_error = _extract_error(response)
                    continue
                try:
                    payload = response.json()
                except ValueError:
                    last_error = "响应不是合法 JSON"
                    continue
                models = _parse_models(payload)
                if models:
                    return models
                empty_ok = True
    except httpx.HTTPError as exc:
        raise LLMClientError(f"连接失败：{exc}") from exc

    if empty_ok:
        return []
    raise LLMClientError(last_error or "模型列表为空")

def _parse_models(payload: Any) -> list[str]:
    """从响应体里抽模型 id（兼容 ``data[].id`` 与 ``models[].name``）。"""
    if not isinstance(payload, dict):
        return []
    items = payload.get("data")
    if not isinstance(items, list):
        items = payload.get("models")
    out: list[str] = []
    for item in items or []:
        if isinstance(item, dict):
            model_id = item.get("id") or item.get("name")
            if model_id:
                out.append(str(model_id))
        elif isinstance(item, str):
            out.append(item)
    out.sort()
    return out

def config_from_payload(body: dict[str, Any]) -> LLMConfig:
    """把请求体转成 LLMConfig(对应 ``agent.ConfigFrom``)。"""
    streaming = body.get("streaming")
    return LLMConfig(
        provider=str(body.get("provider") or "openai"),
        model=str(body.get("model") or ""),
        base_url=str(body.get("base_url") or ""),
        api_key=str(body.get("api_key") or ""),
        proxy=str(body.get("proxy") or ""),
        stream=True if streaming is None else bool(streaming),
        thinking_type=str(body.get("thinking_type") or ""),
        reasoning_effort=str(body.get("reasoning_effort") or ""),
        session_header_key=str(body.get("session_header_key") or ""),
        max_tokens_field=str(body.get("max_tokens_field") or ""),
    )

__all__ = [
    "ANTHROPIC_VERSION",
    "set_test_transport",
    "LLMClientError",
    "LLMConfig",
    "SUPPORTED_FORMATS",
    "TEST_MAX_TOKENS",
    "TEST_TIMEOUT_SECONDS",
    "config_from_payload",
    "list_models",
    "test_connection",
]
# ================================================================ 多轮补全(对话用)

def _chat_body(config: LLMConfig, messages: list[dict[str, str]]) -> tuple[str, dict[str, Any]]:
    """按格式返回 (路径, 多轮请求体)。"""
    if config.provider == "anthropic":
        system_parts = [m["content"] for m in messages if m.get("role") == "system"]
        turns = [m for m in messages if m.get("role") != "system"]
        body: dict[str, Any] = {
            "model": config.model,
            "max_tokens": config.max_tokens or 2048,
            "messages": turns,
        }
        if system_parts:
            body["system"] = "\n\n".join(system_parts)
        return "/messages", body
    if config.provider == "openai-responses":
        return "/responses", {
            "model": config.model,
            "input": messages,
            "max_output_tokens": config.max_tokens or 2048,
        }
    body = {"model": config.model, "messages": messages}
    field = config.max_tokens_field or "max_tokens"
    body[field] = config.max_tokens or 2048
    return "/chat/completions", body

def complete(config: LLMConfig, messages: list[dict[str, str]]) -> str:
    """发一次**非流式**的多轮补全,返回回复文本。

    这是对话接口的最小实现:不带工具、不做流式。失败抛 ``LLMClientError``。

    **接入了进程级熔断**（``llmpool_health``）：调用前查该配置是否在冷却期，
    成功后清零、失败后计数。这样一条配置额度耗尽时，后续调用会立刻跳过，
    而不是每个任务各撞一次墙。
    """
    from ..llmpool_health import registry

    profile_id = int(getattr(config, "profile_id", 0) or 0)
    breaker = registry()

    if profile_id:
        state = breaker.get(profile_id)
        if state.open():
            remaining = int(max(0.0, state.open_until - time.time()))
            raise LLMClientError(
                f"该配置处于熔断冷却期（还剩 {remaining} 秒）：{state.last_error or '上次调用失败'}"
            )

    if not config.api_key:
        _trip(config, "未提供 API Key", hard=True)
        raise LLMClientError("未提供 API Key")
    if not config.model:
        _trip(config, "未提供模型", hard=True)
        raise LLMClientError("未提供模型")
    if config.provider not in SUPPORTED_FORMATS:
        _trip(config, f"不支持的格式：{config.provider}", hard=True)
        raise LLMClientError(f"不支持的格式：{config.provider}")

    path, body = _chat_body(config, messages)
    url = config.resolved_base() + path
    session_id = f"conv-{int(time.time() * 1000)}"
    try:
        with _client(config, TEST_TIMEOUT_SECONDS * 4) as client:
            response = client.post(url, json=body, headers=_headers(config, session_id))
    except httpx.TimeoutException as exc:
        # 超时是瞬时失败，累计到阈值才熔断
        _trip(config, "对话请求超时", hard=False)
        raise LLMClientError("对话请求超时") from exc
    except httpx.HTTPError as exc:
        _trip(config, f"连接失败：{exc}", hard=False)
        raise LLMClientError(f"连接失败：{exc}") from exc

    if response.status_code >= 400:
        detail = _extract_error(response)
        # 4xx 里的额度/鉴权类错误是确定性的，立即熔断；5xx 与 429 算瞬时
        hard = response.status_code in (401, 402, 403, 404)
        _trip(config, detail, hard=hard)
        raise LLMClientError(detail)
    try:
        payload = response.json()
    except ValueError as exc:
        _trip(config, "响应不是合法 JSON", hard=False)
        raise LLMClientError("响应不是合法 JSON") from exc
    if not isinstance(payload, dict):
        _trip(config, "响应格式异常", hard=False)
        raise LLMClientError("响应格式异常")

    text = _extract_text(config, payload)
    if profile_id:
        breaker.pass_(profile_id)
    return text

def _trip(config: LLMConfig, message: str, hard: bool) -> None:
    """记一次失败到熔断注册表。profile_id 缺失时静默跳过（预检阶段没有 id）。"""
    from ..llmpool_health import registry

    profile_id = int(getattr(config, "profile_id", 0) or 0)
    if not profile_id:
        return
    registry().trip(profile_id, message, hard)

def config_from_profile(profile: Any) -> LLMConfig:
    """db.LLMProfile → LLMConfig。"""
    return LLMConfig(
        profile_id=int(getattr(profile, "id", 0) or 0),
        provider=str(getattr(profile, "format", "") or "openai"),
        model=str(getattr(profile, "model", "") or ""),
        base_url=str(getattr(profile, "base_url", "") or ""),
        api_key=str(getattr(profile, "api_key", "") or ""),
        proxy=str(getattr(profile, "proxy", "") or ""),
        stream=bool(getattr(profile, "streaming", True)),
        thinking_type=str(getattr(profile, "thinking_type", "") or ""),
        reasoning_effort=str(getattr(profile, "reasoning_effort", "") or ""),
        session_header_key=str(getattr(profile, "session_header_key", "") or ""),
        max_tokens_field=str(getattr(profile, "max_tokens_field", "") or ""),
        max_tokens=int(getattr(profile, "max_tokens", 0) or 0),
    )

__all__ += ["complete", "config_from_profile"]