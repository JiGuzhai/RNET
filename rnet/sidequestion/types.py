"""sidequestion 的数据类型。

对应 ARTEX:

========================  ==========================================
ARTEX                     本模块
========================  ==========================================
``request.go Exchange``   ``Exchange``(回放用的子集)
``service.go Answer``     ``Answer``
``context.go Memory``     ``Memory``
``context.go ContextInfo`` ``ContextInfo``
``context.go Replay``     ``Replay``
``context.go ContextOptions`` ``ContextOptions``
``capture.go Snapshot``   ``SideSnapshot``(contextBuilder 用的运行时子集)
provider 单次补全结果      ``Completion``

放在单独模块里是为了避免 ``context`` / ``service`` 互相 import。
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, Callable

from .budget import CompletionRequest

#: 用量字段(与 kernel ``Usage`` 的归一化字段一致)。
USAGE_FIELDS = ("input_tokens", "output_tokens", "cache_read_tokens", "cache_write_tokens")


def add_usage(target: dict[str, int], extra: dict[str, int] | None) -> dict[str, int]:
    """把 ``extra`` 累加进 ``target`` 并返回 ``target``(就地修改)。"""
    out = target if isinstance(target, dict) else {}
    for key in USAGE_FIELDS:
        if extra and key in extra:
            out[key] = int(out.get(key) or 0) + int(extra.get(key) or 0)
    # 保留 provider 额外字段(如果有),但不累加未知键
    for key, value in (extra or {}).items():
        if key not in USAGE_FIELDS and key not in out:
            out[key] = value
    return out


@dataclass(slots=True)
class Answer:
    """一次侧问回答。对应 ``service.go Answer``。"""

    text: str = ""
    usage: dict[str, int] = field(default_factory=dict)
    tool_use: bool = False


@dataclass(slots=True)
class Completion:
    """provider 一次补全的结果(适配层返回,服务层消费)。"""

    text: str = ""
    stop_reason: str = ""
    usage: dict[str, int] = field(default_factory=dict)
    tool_use: bool = False


@dataclass(slots=True)
class Memory:
    """旁路记忆。对应 ``context.go Memory``。

    ``through`` 是**持久化的 ordinal 游标**,不是数组下标 —— 重启、分页、
    失败的请求都不会让它偏移。``snapshot_summary`` 缓存主上下文早期部分的
    摘要(``snapshot_key`` + ``tail_start`` 共同判定是否可复用)。
    """

    history: str = ""
    through: int = 0
    snapshot_key: str = ""
    snapshot_summary: str = ""
    tail_start: int = 0

    @classmethod
    def from_dict(cls, data: Any) -> "Memory":
        data = data if isinstance(data, dict) else {}
        return cls(
            history=str(data.get("history") or ""),
            through=int(data.get("through") or 0),
            snapshot_key=str(data.get("snapshot_key") or ""),
            snapshot_summary=str(data.get("snapshot_summary") or ""),
            tail_start=int(data.get("tail_start") or 0),
        )

    def to_dict(self) -> dict[str, Any]:
        """按 Go ``omitempty`` 序列化。"""
        out: dict[str, Any] = {}
        if self.history:
            out["history"] = self.history
        if self.through:
            out["through"] = self.through
        if self.snapshot_key:
            out["snapshot_key"] = self.snapshot_key
        if self.snapshot_summary:
            out["snapshot_summary"] = self.snapshot_summary
        if self.tail_start:
            out["tail_start"] = self.tail_start
        return out


@dataclass(slots=True)
class ContextInfo:
    """本轮上下文整理结果(持久化到 exchange.context)。对应 ``ContextInfo``。"""

    phase: str = ""
    recent_exchanges: int = 0
    history_summarized: bool = False
    snapshot_summarized: bool = False
    estimated_input_tokens: int = 0
    input_budget: int = 0
    output_tokens: int = 0
    overflow_retried: bool = False

    @classmethod
    def from_dict(cls, data: Any) -> "ContextInfo":
        data = data if isinstance(data, dict) else {}
        return cls(
            phase=str(data.get("phase") or ""),
            recent_exchanges=int(data.get("recent_exchanges") or 0),
            history_summarized=bool(data.get("history_summarized")),
            snapshot_summarized=bool(data.get("snapshot_summarized")),
            estimated_input_tokens=int(data.get("estimated_input_tokens") or 0),
            input_budget=int(data.get("input_budget") or 0),
            output_tokens=int(data.get("output_tokens") or 0),
            overflow_retried=bool(data.get("overflow_retried")),
        )

    def to_dict(self) -> dict[str, Any]:
        """按 Go ``omitempty`` 序列化(三个必填字段永远输出)。"""
        out: dict[str, Any] = {
            "recent_exchanges": self.recent_exchanges,
            "history_summarized": self.history_summarized,
            "snapshot_summarized": self.snapshot_summarized,
        }
        if self.phase:
            out["phase"] = self.phase
        if self.estimated_input_tokens:
            out["estimated_input_tokens"] = self.estimated_input_tokens
        if self.input_budget:
            out["input_budget"] = self.input_budget
        if self.output_tokens:
            out["output_tokens"] = self.output_tokens
        if self.overflow_retried:
            out["overflow_retried"] = True
        return out


@dataclass(slots=True)
class Replay:
    """历史回放钩子。对应 ``context.go Replay``。

    ``load(after)`` 返回 ordinal 升序、状态 completed 的已确认问答(有界分页);
    ``save(memory)`` 持久化记忆。两者都是可选钩子。
    """

    memory: Memory = field(default_factory=Memory)
    load: Callable[[int], list[Any]] | None = None
    save: Callable[[Memory], None] | None = None


@dataclass(slots=True)
class ContextOptions:
    """上下文整理选项。对应 ``ContextOptions``。"""

    output_tokens: int = 0


@dataclass(slots=True)
class SideSnapshot:
    """contextBuilder 视角的快照(``capture.go Snapshot`` 的运行时子集)。

    ``request`` 是主 Agent 最近一次模型请求的克隆;``signature`` 用于缓存
    早期上下文摘要(等价 Go 对整份 snapshot 做 sha256)。
    """

    window_tokens: int = 0
    streaming: bool = False
    request: CompletionRequest = field(default_factory=CompletionRequest)
    signature: str = ""


@dataclass(slots=True)
class Exchange:
    """回放用的旁路问答。对应 ``request.go Exchange`` 的字段子集。"""

    ordinal: int = 0
    question: str = ""
    answer: str = ""
    status: str = "completed"
    snapshot_at: datetime | None = None


__all__ = [
    "USAGE_FIELDS",
    "add_usage",
    "Answer",
    "Completion",
    "Memory",
    "ContextInfo",
    "Replay",
    "ContextOptions",
    "SideSnapshot",
    "Exchange",
]