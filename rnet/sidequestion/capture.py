"""旁路问答的主 Agent 快照捕获(对应 ARTEX ``sidequestion/capture.go``)。

ARTEX 的捕获链:

- ``Capture``:持有 parent / run_id / version / publisher;每次模型请求
  ``save(req, model)`` —— 克隆请求体、version++、publish 给宿主;宿主落库
  (``db.SaveSideSnapshot``)。
- ``Attach``:把当前 run 的捕获器挂到 ``deps.CallModel`` / ``deps.CallModelSync``;
  ``Bind`` 再包住真实 provider,在 ``Complete``/``Stream`` 成功后把 assistant
  消息追加进快照并再次 publish。
- ``Finish``:run 终态(含异常)时用 terminal messages 覆盖最后一个快照,保证
  快照包含完整的最终对话(含工具结果)。

Python 的对应实现:

- ``Capture`` + ``arm/take_pending_capture``:宿主(``engine._llm_config``)在本
  线程装一个**一次性**待捕获 spec;``agent.kernel._run_events_python`` 拿到后
  用 ``wrap_client`` 包住 ``LLMClient``,run 结束(正常/异常)调 ``finish``。
- ``wrap_client``:等价 ``Attach``+``Bind`` —— 每次 ``complete``/``stream``
  先把请求体存成快照,成功后追加 assistant 消息。
- publish 回调由宿主提供(``engine`` 里转成 ``db.Snapshot`` 落库);任何发布
  失败只记日志,**绝不影响主 run**。

与 Go 的差异:Go 用 ``context.Context`` 传 publisher/capture;Python 用
``contextvars``(线程/异步上下文隔离,语义等价)。
"""

from __future__ import annotations

import contextvars
import copy
import json
import logging
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Callable, Iterator

log = logging.getLogger(__name__)

#: 一次 run 的发布回调:收到快照(本模块 ``Snapshot``)后由宿主落库。
Publisher = Callable[["Snapshot"], None]


@dataclass(slots=True)
class Parent:
    """旁路父级归属。对应 ``capture.go Parent``。"""

    conversation_id: int = 0
    task_id: int = 0
    exploration_id: int = 0
    intent_id: int = 0

    def key(self) -> str:
        """会话 key。逐字对应 Go ``Parent.Key()``。"""
        if self.conversation_id > 0:
            return f"conv-{self.conversation_id}"
        if self.intent_id > 0:
            return (
                f"task-{self.task_id}-exp-{self.exploration_id}"
                f"-worker-i{self.intent_id}"
            )
        return f"task-{self.task_id}-exp-{self.exploration_id}-main"


@dataclass(slots=True)
class Model:
    """模型配置身份(**不含凭据/代理地址**)。对应 ``capture.go Model``。"""

    profile_id: int = 0
    name: str = ""
    format: str = ""
    model: str = ""
    identity: str = ""
    streaming: bool = False
    window_tokens: int = 0


@dataclass(slots=True)
class Snapshot:
    """一次主 Agent 检查点。对应 ``capture.go Snapshot``。"""

    parent: Parent = field(default_factory=Parent)
    run_id: int = 0
    version: int = 0
    captured_at: datetime | None = None
    model: Model = field(default_factory=Model)
    request: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        """按 Go json tag 序列化(供发布/调试)。"""
        out: dict[str, Any] = {
            "parent": {
                key: value
                for key, value in (
                    ("conversation_id", self.parent.conversation_id),
                    ("task_id", self.parent.task_id),
                    ("exploration_id", self.parent.exploration_id),
                    ("intent_id", self.parent.intent_id),
                )
                if value
            },
            "run_id": self.run_id,
            "version": self.version,
            "model": {
                "profile_id": self.model.profile_id,
                "name": self.model.name,
                "format": self.model.format,
                "model": self.model.model,
                "identity": self.model.identity,
                "streaming": self.model.streaming,
                "window_tokens": self.model.window_tokens,
            },
            "request": self.request,
        }
        if self.captured_at is not None:
            out["captured_at"] = self.captured_at.isoformat()
        return out


def clone_request(request: dict[str, Any]) -> dict[str, Any]:
    """深拷贝请求体(等价 Go 的 ``json.Marshal`` → ``Unmarshal``)。

    纯 JSON 语义:不可序列化字段会在 ``default=str`` 下转字符串;这保证
    ``db.save_side_snapshot`` 的 ``jsonb`` 永远收得下。
    """
    try:
        return json.loads(json.dumps(request, ensure_ascii=False, default=str))
    except Exception:  # noqa: BLE001
        return copy.deepcopy(request)


def _message_to_dict(message: Any) -> dict[str, Any]:
    """kernel ``Message`` → 快照里的消息 dict。"""
    if isinstance(message, dict):
        return dict(message)
    out: dict[str, Any] = {"role": str(getattr(message, "role", "") or "user")}
    content = getattr(message, "content", "")
    if isinstance(content, (str, list)):
        out["content"] = content
    else:
        out["content"] = str(content or "")
    blocks = getattr(message, "blocks", None)
    if blocks:
        out["blocks"] = blocks
    tool_calls = getattr(message, "tool_calls", None)
    if tool_calls:
        out["tool_calls"] = tool_calls
    tool_call_id = getattr(message, "tool_call_id", "")
    if tool_call_id:
        out["tool_call_id"] = tool_call_id
    return out


def _tool_to_dict(tool: Any) -> dict[str, Any]:
    """工具 schema → dict(已经是 dict 的原样返回)。"""
    if isinstance(tool, dict):
        return dict(tool)
    payload: dict[str, Any] = {
        "name": str(getattr(tool, "name", "") or ""),
        "description": str(getattr(tool, "description", "") or ""),
    }
    schema = getattr(tool, "input_schema", None)
    if schema is not None:
        payload["input_schema"] = schema
    return payload


class Capture:
    """一次主 Agent run 的快照捕获器。对应 ``capture.go Capture``。"""

    def __init__(
        self,
        parent: Parent,
        model: Model,
        publish: Publisher | None = None,
        *,
        run_id: int | None = None,
    ) -> None:
        self.parent = parent
        self.model = model
        self.publish = publish
        self.run_id = int(run_id if run_id is not None else time.time_ns())
        self.version = 0
        self.last: Snapshot | None = None

    # ------------------------------------------------------------ 保存

    def save(self, request: dict[str, Any]) -> Snapshot:
        """克隆请求、version++ 并发布。对应 ``Capture.save``。"""
        self.version += 1
        snapshot = Snapshot(
            parent=self.parent,
            run_id=self.run_id,
            version=self.version,
            captured_at=datetime.now(timezone.utc),
            model=self.model,
            request=clone_request(request),
        )
        self.last = snapshot
        if callable(self.publish):
            try:
                self.publish(snapshot)
            except Exception as exc:  # noqa: BLE001 - 观测不能影响主 run
                log.warning("[btw] 发布侧问快照失败: %s", exc)
        return snapshot

    def save_request(
        self,
        system: Any,
        messages: Any,
        tools: Any,
        max_tokens: int = 0,
    ) -> Snapshot:
        """把一次模型请求落成快照。"""
        request = {
            "system": [str(part) for part in (system or [])],
            "messages": [_message_to_dict(message) for message in (messages or [])],
            "tools": [_tool_to_dict(tool) for tool in (tools or [])],
            "max_tokens": int(max_tokens or 0),
        }
        return self.save(request)

    def append_assistant(self, message: Any) -> Snapshot | None:
        """把 assistant 回复追加进最后一个快照并再次发布(对应 ``Bind``)。"""
        if self.last is None:
            return None
        request = clone_request(self.last.request)
        messages = list(request.get("messages") or [])
        messages.append(_message_to_dict(message))
        request["messages"] = messages
        return self.save(request)

    def finish(self, messages: Any) -> Snapshot | None:
        """run 结束:用最终消息列表覆盖快照并发布。对应 ``Finish``。

        ``messages`` 是内核 ``session.messages``(含工具结果);没有捕获到任何
        请求时什么都不做。Go 会保留首条 host system-reminder,Python 没有这个
        概念,所以直接用 terminal messages。
        """
        if self.last is None:
            return None
        request = clone_request(self.last.request)
        request["messages"] = [_message_to_dict(message) for message in (messages or [])]
        return self.save(request)


#: 当前线程待捕获的 spec(engine ``_llm_config`` 装,kernel 取)。
_PENDING: contextvars.ContextVar["Capture | None"] = contextvars.ContextVar(
    "rnet_side_capture_pending", default=None
)


def arm(parent: Parent, model: Model, publish: Publisher | None = None) -> Capture:
    """在本线程装一个一次性捕获器(下一个 kernel run 消费)。"""
    capture = Capture(parent=parent, model=model, publish=publish)
    _PENDING.set(capture)
    return capture


def take_pending_capture() -> Capture | None:
    """取走本线程待捕获器(取走即清空,避免污染后续 run)。"""
    capture = _PENDING.get()
    if capture is not None:
        _PENDING.set(None)
    return capture


def current_capture() -> Capture | None:
    """只读当前待捕获器(测试/诊断用,不消费)。"""
    return _PENDING.get()


def clear_pending_capture() -> None:
    """清空待捕获器(测试/异常兜底用)。"""
    _PENDING.set(None)


class CapturingClient:
    """包住 ``LLMClient``,把每次补全落成快照。对应 ``Attach``+``Bind``。"""

    def __init__(self, inner: Any, capture: Capture) -> None:
        self.inner = inner
        self.capture = capture

    # ------------------------------------------------------------ provider 面

    def complete(self, *args: Any, **kwargs: Any) -> Any:
        system = kwargs.get("system", args[0] if len(args) > 0 else [])
        messages = kwargs.get("messages", args[1] if len(args) > 1 else [])
        tools = kwargs.get("tools", args[2] if len(args) > 2 else [])
        self.capture.save_request(system, messages, tools, getattr(self.inner, "max_tokens", 0))
        message, usage = self.inner.complete(*args, **kwargs)
        try:
            self.capture.append_assistant(message)
        except Exception as exc:  # noqa: BLE001
            log.warning("[btw] 追加 assistant 快照失败: %s", exc)
        return message, usage

    def stream(self, *args: Any, **kwargs: Any) -> Iterator[Any]:
        system = kwargs.get("system", args[0] if len(args) > 0 else [])
        messages = kwargs.get("messages", args[1] if len(args) > 1 else [])
        tools = kwargs.get("tools", args[2] if len(args) > 2 else [])
        self.capture.save_request(system, messages, tools, getattr(self.inner, "max_tokens", 0))
        chunks: list[str] = []
        for chunk in self.inner.stream(*args, **kwargs):
            text = getattr(chunk, "text", "")
            if getattr(chunk, "kind", "") == "text" and text:
                chunks.append(str(text))
            yield chunk
        if chunks:
            try:
                self.capture.append_assistant(
                    {"role": "assistant", "content": "".join(chunks)}
                )
            except Exception as exc:  # noqa: BLE001
                log.warning("[btw] 追加 assistant 快照失败: %s", exc)

    def __getattr__(self, name: str) -> Any:
        return getattr(self.inner, name)


def wrap_client(client: Any, capture: Capture) -> CapturingClient:
    """把 provider 客户端包成捕获版。"""
    return CapturingClient(client, capture)


def to_db_snapshot(snapshot: Snapshot) -> Any:
    """``sidequestion.Snapshot`` → ``db.side_questions.Snapshot``(落库用)。

    这里延迟 import db 模块:``sidequestion`` 包本身不依赖数据库,只有宿主
    发布快照时才需要。
    """
    from ..db.side_questions import Parent as DbParent
    from ..db.side_questions import SideModel as DbModel
    from ..db.side_questions import Snapshot as DbSnapshot

    return DbSnapshot(
        parent=DbParent(
            conversation_id=int(snapshot.parent.conversation_id or 0),
            task_id=int(snapshot.parent.task_id or 0),
            exploration_id=int(snapshot.parent.exploration_id or 0),
            intent_id=int(snapshot.parent.intent_id or 0),
        ),
        run_id=int(snapshot.run_id or 0),
        version=int(snapshot.version or 0),
        captured_at=snapshot.captured_at,
        model=DbModel(
            profile_id=int(snapshot.model.profile_id or 0),
            name=str(snapshot.model.name or ""),
            format=str(snapshot.model.format or ""),
            model=str(snapshot.model.model or ""),
            identity=str(snapshot.model.identity or ""),
            streaming=bool(snapshot.model.streaming),
            window_tokens=int(snapshot.model.window_tokens or 0),
        ),
        request=snapshot.request,
    )


__all__ = [
    "Capture",
    "CapturingClient",
    "Model",
    "Parent",
    "Publisher",
    "Snapshot",
    "arm",
    "clear_pending_capture",
    "clone_request",
    "current_capture",
    "take_pending_capture",
    "to_db_snapshot",
    "wrap_client",
]