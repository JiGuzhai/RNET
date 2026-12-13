"""进程内事件总线：发布/订阅，给 SSE 端点广播实时事件。

对应 ARTEX Go 侧的 ``Broadcaster``（进程内广播器）：发布方把事件丢进总线，
每个订阅者各得一份；SSE handler 从自己的队列里读，读不到就发心跳。Go 用
``chan`` + goroutine 分发，Python 用 ``queue.Queue`` + 发布线程直接入队，语义一致。

**为什么需要它**：``report_api.activity_stream`` 之前没有广播器，只能每
``POLL_INTERVAL`` 秒查一次数据库来"模拟实时"，延迟至少一个轮询周期。有了总线，
归档进度这类事件发布即推送，数据库只用于客户端重连时的 ``since`` 回放。

**设计约束**：

- **不阻塞发布方**：每个订阅者一个 ``queue.Queue(maxsize=256)``；队列满了丢最旧
  的一条（与 Go 带缓冲 channel "满了丢弃"的选择一致），``publish`` 永远立刻返回。
- **锁只保护订阅者集合**：发布前取快照，在锁外入队，一个慢消费者不会拖住别的发布方。
- **进程内单例**：``bus()`` 返回全局实例；``reset()`` 换一个新实例，只给测试用。

**事件约定**：事件是普通 dict。带 ``"type"`` 键的是有名字的事件（SSE 的
``event:`` 名就用它，如 ``archive_progress``）；不带 ``"type"`` 的按活动行处理
（``event: activity``，``id`` 用作 SSE 的 ``id:`` 与游标）。
"""

from __future__ import annotations

import logging
import queue
import threading
from typing import Any, Callable

#: 每个订阅者的队列容量。与 logsink 的 SSE 订阅队列一致。
DEFAULT_QUEUE_SIZE = 256

#: 订阅者队列类型（给类型标注用，不新增运行时类型）。
EventListener = queue.Queue
#: 退订函数类型。
Unsubscribe = Callable[[], None]

class EventBus:
    """最小发布/订阅总线。对应 Go 的 ``Broadcaster``。"""

    def __init__(self, queue_size: int = DEFAULT_QUEUE_SIZE) -> None:
        if queue_size <= 0:
            raise ValueError("queue_size 必须为正数")
        self._lock = threading.Lock()
        self._subscribers: set[EventListener] = set()
        self._queue_size = queue_size
        self._published = 0
        self._dropped = 0

    @property
    def queue_size(self) -> int:
        """订阅者队列容量。"""
        return self._queue_size

    # ---------------------------------------------------------- 订阅
    def subscribe(self) -> tuple[EventListener, Unsubscribe]:
        """注册一个订阅者，返回 ``(队列, 退订函数)``。

        队列由调用方独占读取；退订函数幂等，重复调用不会报错。
        """
        channel: EventListener = queue.Queue(maxsize=self._queue_size)
        with self._lock:
            self._subscribers.add(channel)

        def unsubscribe() -> None:
            with self._lock:
                self._subscribers.discard(channel)

        return channel, unsubscribe

    # ---------------------------------------------------------- 发布
    def publish(self, event: dict[str, Any]) -> None:
        """把事件广播给当前所有订阅者。

        队列满时丢**最旧**的一条再放新事件，绝不阻塞发布方。没有订阅者时直接返回。
        """
        with self._lock:
            subscribers = list(self._subscribers)
            self._published += 1
        if not subscribers:
            return
        for channel in subscribers:
            try:
                channel.put_nowait(event)
                continue
            except queue.Full:
                pass
            # 满了：丢掉最旧的一条给新事件腾位置。
            # get_nowait 仍可能抛 Empty（别的线程刚好取走），那就不用丢。
            lost = 0
            try:
                channel.get_nowait()
                lost += 1
            except queue.Empty:
                pass
            try:
                channel.put_nowait(event)
            except queue.Full:
                lost += 1
            if lost:
                with self._lock:
                    self._dropped += lost

    # ---------------------------------------------------------- 观测
    def subscriber_count(self) -> int:
        """当前订阅者数量。"""
        with self._lock:
            return len(self._subscribers)

    def stats(self) -> dict[str, int]:
        """计数器快照：``published`` / ``dropped`` / ``subscribers``。"""
        with self._lock:
            return {
                "published": self._published,
                "dropped": self._dropped,
                "subscribers": len(self._subscribers),
            }

#: 全局单例。``report_api`` 每次请求都通过 ``bus()`` 取，不缓存引用，
#: 这样测试里的 ``reset()`` 能立刻生效。
_bus = EventBus()

def bus() -> EventBus:
    """进程内全局总线（对应 Go 的 ``s.broadcaster``）。"""
    return _bus

def reset() -> EventBus:
    """换一个新的全局总线并返回它。**只给测试用**。"""
    global _bus
    _bus = EventBus()
    return _bus

# ---------------------------------------------------------------- 便捷发布
def publish(event: dict[str, Any]) -> None:
    """发布到全局总线。"""
    _bus.publish(event)

def publish_event(kind: str, **fields: Any) -> dict[str, Any]:
    """发布一个带 ``type`` 的事件，返回事件本身（方便调用方/测试断言）。"""
    event: dict[str, Any] = {"type": str(kind)}
    event.update(fields)
    _bus.publish(event)
    return event

def publish_activity_safe(
    activity: Any,
    *,
    activity_id: int | None = None,
    created_at: Any = None,
) -> None:
    """发布一条活动事件。**永不抛异常** —— 调用方在数据写入路径上。

    ``activity`` 可以是 dict（已经是 ``to_dict()`` 的形状），也可以是带
    ``to_dict()`` 的对象（``db.exploration.Activity`` 就是后者）。
    ``activity_id`` 给定时覆盖载荷里的 ``id``：``_append_activity`` 要等
    ``INSERT ... RETURNING id`` 之后才有真实 id，对象上的 ``id`` 还是占位的 0。

    ``created_at`` 同理：时间戳由数据库 ``DEFAULT now()`` 生成，只有
    ``RETURNING created_at`` 拿得到。不补的话实时帧缺时间戳，而回放帧有 ——
    前端渲染会一半有、一半没有。

    载荷包成 ``{"type": "activity", ...活动行}``，与 ``report_api`` 的 SSE 帧
    约定一致（``event: activity`` + 活动行作为 ``data``）。

    为什么叫 ``_safe``：这三处调用点都在核心数据写入路径上（新增 activity 行）。
    推事件失败（队列满、锁异常、序列化异常……）**绝不能**让已经写进库的行报错，
    所以整段包在 try 里，异常只记 debug 日志。
    """
    try:
        payload: Any = activity
        if not isinstance(payload, dict):
            to_dict = getattr(payload, "to_dict", None)
            if not callable(to_dict):
                return
            payload = to_dict()
        if not isinstance(payload, dict):
            return
        if activity_id is not None:
            payload = {**payload, "id": int(activity_id)}
        if created_at is not None:
            # 数据库可能返回 datetime，统一成 RFC3339 字符串
            payload = {
                **payload,
                "created_at": (
                    created_at.isoformat()
                    if hasattr(created_at, "isoformat")
                    else str(created_at)
                ),
            }
        bus().publish({"type": "activity", **payload})
    except Exception:  # noqa: BLE001 - 推事件失败绝不能影响调用方的写入
        logging.getLogger(__name__).debug("publish activity failed", exc_info=True)

def publish_archive_progress(job_id: Any, phase: str, progress: Any) -> dict[str, Any]:
    """广播一次归档/恢复/删除进度。

    载荷形状：``{type: "archive_progress", id, phase, progress}``。这里的 ``id``
    是 ``task_archives.id``（归档作业 id），不是 activity id。
    """
    return publish_event(
        "archive_progress",
        id=int(job_id or 0),
        phase=str(phase or ""),
        progress=int(progress or 0),
    )

__all__ = [
    "DEFAULT_QUEUE_SIZE",
    "EventListener",
    "EventBus",
    "Unsubscribe",
    "bus",
    "publish",
    "publish_activity_safe",
    "publish_archive_progress",
    "publish_event",
    "reset",
]