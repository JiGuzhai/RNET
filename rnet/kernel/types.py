"""Python 版 Agent 内核的公共契约。

替代 ``kernel/main.go``（Go + norma SDK 的 241 行宿主）。原来内核是独立进程，
Python 宿主只能通过 stdin/stdout 传 JSON、读 NDJSON；换成 Python 之后内核能
直接 import ``rnet`` 的业务代码，自定义工具不再需要跨进程通道。

## 字段对齐

``KernelRequest`` / ``KernelEvent`` 直接对应 ``kernel/main.go`` 的 ``Request``
与 ``OutEvent``。**字段名不能改** —— 宿主 ``rnet/agent/kernel.py`` 已按这套
JSON 解析。``omitempty`` 用 ``to_dict()`` 的条件过滤实现，两边载荷可逐字节对拍。
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Callable, Iterator, Protocol

#: 不带 ``tools`` 字段时给的工具集（Go 的 ``buildTools(nil)``）。
READONLY_TOOLS: tuple[str, ...] = ("Read", "LS", "Glob", "Grep")

#: 全部内置工具。前 8 个是 Go ``kernel/main.go:buildTools`` 的 switch 分支;
#: 后 4 个是 norma ``agentcore.go`` 额外注入的后台任务管理工具（白名单里显式
#: 给出工具时也会一并下发,见 ``tools/custom.py::collect``）。
BUILTIN_TOOLS: tuple[str, ...] = (
    "Read", "Write", "Edit", "MultiEdit", "LS", "Glob", "Grep", "Bash",
    # Skill：加载技能文档。必须在白名单里，否则「只给 Skill」的名单会被静默丢弃。
    "Skill",
    "TaskOutput", "TaskStop", "TaskList", "Monitor",
)

#: 默认最大轮次（Go 的 ``maxTurns <= 0 -> 40``）。
DEFAULT_MAX_TURNS = 40

#: 支持的 LLM 格式。与 ``rnet/server/llm_client.py`` 的 ``SUPPORTED_FORMATS``
#: 保持一致 —— 三个格式的端点和请求体都不同，不能混用。
SUPPORTED_FORMATS: tuple[str, ...] = ("openai", "anthropic", "openai-responses")

#: 四种权限模式，与 Go 的 ``permission.Mode`` 一一对应。
PERMISSION_MODES: tuple[str, ...] = ("default", "plan", "accept_edits", "bypass")

def resolve_permission_mode(raw: str) -> str:
    """字符串 -> 规范化的权限模式。对应 Go 的 ``resolveMode``。"""
    text = str(raw or "").strip()
    if text == "plan":
        return "plan"
    if text in ("accept_edits", "acceptEdits"):
        return "accept_edits"
    if text in ("bypass", "bypass_permissions"):
        return "bypass"
    return "default"

def resolve_format(raw: str) -> str:
    """字符串 -> LLM 格式。

    三种格式与 ``rnet/server/llm_client.py`` 的 ``SUPPORTED_FORMATS`` 一致：
    ``openai`` / ``anthropic`` / ``openai-responses``。

    **不能把 ``openai-responses`` 静默降级成 ``openai``** —— 两者的端点和
    请求体都不同（``/responses`` + ``input``/``max_output_tokens`` vs
    ``/chat/completions`` + ``messages``/``max_tokens``），降级会把请求打到
    错误路径，返回一个难以诊断的 4xx。
    """
    text = str(raw or "").strip()
    if text == "anthropic":
        return "anthropic"
    if text in ("openai-responses", "openai_responses", "responses"):
        return "openai-responses"
    return "openai"

class KernelError(Exception):
    """内核运行失败。"""

class AuthError(KernelError):
    """鉴权失败（401/403）。**不可重试**。"""

class RetryableError(KernelError):
    """临时性失败（429 / 5xx / 超时 / 网络）。**可以重试**。"""

@dataclass(slots=True)
class KernelRequest:
    """一次运行请求。对应 ``kernel/main.go`` 的 ``Request``。

    ``tools`` 是**指针语义**：``None`` = 字段缺失（给只读核心集），
    ``[]`` = 显式不要任何工具。
    """

    prompt: str = ""
    system: list[str] = field(default_factory=list)
    format: str = "openai"
    base_url: str = ""
    api_key: str = ""
    model: str = ""
    proxy: str = ""
    max_turns: int = 0
    workdir: str = ""
    tools: list[str] | None = None
    permission_mode: str = "default"
    timeout_seconds: int = 0

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "KernelRequest":
        def _str(key: str, default: str = "") -> str:
            value = data.get(key)
            return str(value) if isinstance(value, str) else default

        def _int(key: str) -> int:
            value = data.get(key)
            try:
                return int(value) if value is not None else 0
            except (TypeError, ValueError):
                return 0

        raw_system = data.get("system")
        system = (
            [str(item) for item in raw_system if isinstance(item, str)]
            if isinstance(raw_system, list) else []
        )

        if "tools" in data:
            raw_tools = data.get("tools")
            tools: list[str] | None = (
                [str(item) for item in raw_tools] if isinstance(raw_tools, list) else []
            )
        else:
            tools = None

        return cls(
            prompt=_str("prompt"),
            system=system,
            format=resolve_format(_str("format")),
            base_url=_str("base_url"),
            api_key=_str("api_key"),
            model=_str("model"),
            proxy=_str("proxy"),
            max_turns=_int("max_turns"),
            workdir=_str("workdir"),
            tools=tools,
            permission_mode=resolve_permission_mode(_str("permission_mode")),
            timeout_seconds=_int("timeout_seconds"),
        )

    def effective_tools(self) -> list[str]:
        """实际要构建的工具名。对应 Go 的 ``buildTools``。"""
        if self.tools is None:
            return list(READONLY_TOOLS)
        return [name for name in self.tools if name in BUILTIN_TOOLS]

    def effective_max_turns(self) -> int:
        """实际生效的轮次上限。

        ARTEX 语义：``0 = 不限制``。这里返回 0 让 ``loop`` 真正不设上限；
        缺失/异常时仍回落 ``DEFAULT_MAX_TURNS``。
        """
        return int(self.max_turns)

@dataclass(slots=True)
class KernelEvent:
    """输出的单个事件。对应 ``kernel/main.go`` 的 ``OutEvent``。

    ``to_dict()`` 实现 Go 的 ``omitempty``：空值不出现。宿主用
    ``data.get(...)`` 读，缺键等价于空值，所以省略是安全的。
    """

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
    cache_write_tokens: int = 0

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {"kind": self.kind}
        if self.text:
            out["text"] = self.text
        if self.id:
            out["id"] = self.id
        if self.name:
            out["name"] = self.name
        if self.input is not None:
            out["input"] = self.input
        if self.tool_use_id:
            out["tool_use_id"] = self.tool_use_id
        if self.is_error:
            out["is_error"] = True
        if self.reason:
            out["reason"] = self.reason
        if self.turns:
            out["turns"] = self.turns
        if self.error:
            out["error"] = self.error
        if self.input_tokens:
            out["input_tokens"] = self.input_tokens
        if self.output_tokens:
            out["output_tokens"] = self.output_tokens
        if self.cache_read_tokens:
            out["cache_read_tokens"] = self.cache_read_tokens
        if self.cache_write_tokens:
            out["cache_write_tokens"] = self.cache_write_tokens
        return out

    @classmethod
    def text_event(cls, text: str) -> "KernelEvent":
        return cls(kind="text", text=text)

    @classmethod
    def thinking_event(cls, text: str) -> "KernelEvent":
        return cls(kind="thinking", text=text)

    @classmethod
    def result_event(
        cls, *, reason: str, turns: int = 0, text: str = "", error: str = ""
    ) -> "KernelEvent":
        return cls(kind="result", reason=reason, turns=turns, text=text, error=error)

@dataclass(slots=True)
class Message:
    """对话消息。对应 norma 的 ``llm.Message``。"""

    role: str = "user"
    content: str = ""
    """文本内容。也可以是 content blocks 列表（``list[dict]``）——
    anthropic 的多模态消息用后者。"""

    blocks: list[dict[str, Any]] = field(default_factory=list)
    """原始 content blocks（anthropic 风格）。非空时编码层优先用它。

    **这个字段不能删** —— ``llm.py`` 和 ``loop.py`` 都用 ``Message(blocks=...)``
    构造消息（anthropic 的 thinking / tool_use block 走这里）。
    """

    tool_call_id: str = ""
    tool_calls: list[dict[str, Any]] = field(default_factory=list)

@dataclass(slots=True)
class Usage:
    """token 用量。两种 format 的字段名不同，这里归一化。"""

    input_tokens: int = 0
    output_tokens: int = 0
    cache_read_tokens: int = 0
    cache_write_tokens: int = 0

    def __iadd__(self, other: "Usage") -> "Usage":
        self.input_tokens += other.input_tokens
        self.output_tokens += other.output_tokens
        self.cache_read_tokens += other.cache_read_tokens
        self.cache_write_tokens += other.cache_write_tokens
        return self

@dataclass(slots=True)
class StreamChunk:
    """LLM 流式增量。

    ``kind``：``text`` / ``thinking`` / ``tool_call_start`` /
    ``tool_call_delta`` / ``usage`` / ``done``。
    """

    kind: str = "text"
    text: str = ""
    tool_index: int = 0
    tool_id: str = ""
    tool_name: str = ""
    args_delta: str = ""
    usage: Usage | None = None

@dataclass(slots=True)
class ToolResult:
    """工具执行结果。对应 norma 的 ``tool.Result``。"""

    text: str = ""
    is_error: bool = False
    #: 工具命令自身超时（不是模型/任务预算耗尽）；供宿主和测试结构化识别。
    timed_out: bool = False
    #: 前台超限自动转后台 / 显式 run_in_background 时置位。
    background: bool = False
    task_id: str = ""
    requested_timeout: int = 0
    capped_timeout: int = 0

    @classmethod
    def ok(cls, text: str) -> "ToolResult":
        return cls(text=text, is_error=False)

    @classmethod
    def fail(cls, text: str) -> "ToolResult":
        return cls(text=text, is_error=True)

class Tool(Protocol):
    """工具接口。``input_schema`` 是 JSON Schema。"""

    name: str
    description: str
    input_schema: dict[str, Any]

    def call(self, payload: dict[str, Any], *, workdir: str) -> ToolResult:
        """执行一次。**不允许抛异常** —— 失败返回 ``ToolResult.fail(...)``。"""
        ...

#: 自定义工具的签名：``(payload, workdir) -> ToolResult``。
CustomToolFn = Callable[[dict[str, Any], str], ToolResult]

#: 事件产出器。
EventIterator = Iterator[KernelEvent]

__all__ = [
    "AuthError",
    "BUILTIN_TOOLS",
    "CustomToolFn",
    "DEFAULT_MAX_TURNS",
    "EventIterator",
    "KernelError",
    "KernelEvent",
    "KernelRequest",
    "Message",
    "PERMISSION_MODES",
    "READONLY_TOOLS",
    "RetryableError",
    "SUPPORTED_FORMATS",
    "StreamChunk",
    "Tool",
    "ToolResult",
    "Usage",
    "resolve_format",
    "resolve_permission_mode",
]