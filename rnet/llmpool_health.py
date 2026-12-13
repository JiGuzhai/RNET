
"""LLM 配置的熔断状态机。

> 某条配置额度用完了，任务 A 发现了，任务 B/C/D 不应该再各撞一次墙。

所以熔断状态是**进程级**的 —— 一个 Registry 被所有任务、所有会话共享。
重建 Pool（改了个无关配置）不会清掉"哪条后端坏了"的记忆。

## 状态机

```
closed ──(连续 N 次瞬时失败 / 任意一次确定性失败)──► open
  ▲                                                │
  │                                          (冷却期结束)
  └────────────(探测成功：Pass)──────────────── half-open
```

* **瞬时失败**（429 / 5xx / 网络）：连续 ``soft_trip_after`` 次才熔断
* **确定性失败**（无额度 / key 无效 / 模型不存在）：第一次就熔断
* **冷却阶梯**：第 1 次 1 分钟、第 2 次 5 分钟、之后 30 分钟
* 冷却期内 ``IsOpen`` 为真，调用方直接跳过这条配置

## 与 Go 的差异

没有差异。``persist`` / ``forget`` 回调保留 —— 让冷却窗口能跨重启（调用方
接到 DB 上，这里不关心存储细节）。"""

from __future__ import annotations

import threading
import time
from dataclasses import dataclass, replace
from typing import Any, Callable

#: 冷却阶梯（秒），按 trip 次数索引。第 1 次 1 分钟、第 2 次 5 分钟、
#: 之后一律 30 分钟。只是被限流的配置恢复得快；一直失败的就不再每轮探测。
BACKOFF_SECONDS: tuple[float, ...] = (60.0, 300.0, 1800.0)

#: 默认连续瞬时失败多少次触发熔断。
SOFT_TRIP_AFTER = 3


@dataclass(slots=True)
class State:
    """一条配置的熔断状态。"""

    fails: int = 0
    """连续失败次数；一次成功会清零。"""

    trips: int = 0
    """累计熔断次数，用于索引冷却阶梯。"""

    open_until: float = 0.0
    """冷却截止时刻（epoch 秒）。0 或已过期 = closed（可用）。"""

    last_error: str = ""
    last_at: float = 0.0

    def open(self, now: float | None = None) -> bool:
        """熔断器当前是否打开（这条配置该被跳过）。"""
        moment = time.time() if now is None else now
        return moment < self.open_until

    def to_dict(self) -> dict[str, Any]:
        """给前端/API 的形态。"""
        now = time.time()
        remaining = max(0.0, self.open_until - now)
        return {
            "fails": self.fails,
            "trips": self.trips,
            "open": self.open(now),
            "open_until": self.open_until,
            "cooldown_remaining_seconds": round(remaining, 3),
            "last_error": self.last_error,
            "last_at": self.last_at,
        }


class Registry:
    """进程级熔断注册表。

    ``persist`` / ``forget`` 可选 —— 让冷却窗口跨重启。两者都在锁外调用，
    因为 ``Trip`` 跑在每个请求的失败路径上。
    """

    def __init__(
        self,
        persist: Callable[[int, State], None] | None = None,
        forget: Callable[[int], None] | None = None,
    ) -> None:
        self._lock = threading.Lock()
        self._states: dict[int, State] = {}
        self._persist = persist
        self._forget = forget
        # 0 = 用内置默认；负数 = 瞬时失败永不熔断
        self._soft_trip = 0
        # 0 = 用冷却阶梯；>0 = 固定窗口
        self._cooldown = 0.0

    # ---------------------------------------------------------- 策略

    def set_policy(self, soft_trip: int, cooldown_seconds: float) -> None:
        """覆盖两个旋钮。随时可调。

        * ``soft_trip``：连续多少次瞬时失败才熔断。0 = 默认（3），
          负数 = 瞬时失败永不熔断（只剩确定性失败能熔断）
        * ``cooldown_seconds``：固定冷却窗口。0 = 用 1/5/30 分钟阶梯
        """
        with self._lock:
            self._soft_trip = int(soft_trip)
            self._cooldown = float(cooldown_seconds or 0.0)

    def _trip_after(self) -> int:
        """有效的瞬时失败阈值。调用方持锁。"""
        if self._soft_trip == 0:
            return SOFT_TRIP_AFTER
        return max(self._soft_trip, 0)

    def _cool_for(self, trips: int) -> float:
        """第 ``trips`` 次熔断的冷却时长（秒）。调用方持锁。"""
        if self._cooldown > 0:
            return self._cooldown
        index = max(0, min(trips - 1, len(BACKOFF_SECONDS) - 1))
        return BACKOFF_SECONDS[index]

    # ---------------------------------------------------------- 读写

    def restore(self, profile_id: int, state: State) -> None:
        """从 DB 恢复启动时的状态（不触发 persist）。"""
        with self._lock:
            self._states[int(profile_id)] = replace(state)

    def get(self, profile_id: int) -> State:
        """取一条配置的状态副本。没有记录时返回干净的 State。"""
        with self._lock:
            state = self._states.get(int(profile_id))
            return replace(state) if state is not None else State()

    def is_open(self, profile_id: int) -> bool:
        return self.get(profile_id).open()

    def snapshot(self) -> dict[int, State]:
        """全部状态（副本）。"""
        with self._lock:
            return {key: replace(value) for key, value in self._states.items()}

    # ---------------------------------------------------------- 状态迁移

    def pass_(self, profile_id: int) -> None:
        """记录一次成功：清零计数，让恢复的配置重新被完全信任。

        （``pass`` 是 Python 关键字，所以带下划线。）
        """
        with self._lock:
            state = self._states.get(int(profile_id))
            if state is None or (
                state.fails == 0 and state.trips == 0 and state.open_until == 0.0
            ):
                return  # 本来就干净，不用写库
            del self._states[int(profile_id)]
            forget = self._forget
        if forget is not None:
            forget(int(profile_id))

    def trip(self, profile_id: int, error_message: str, hard: bool) -> bool:
        """记录一次失败。返回「这次调用是否打开了熔断器」—— 调用方据此只记一次日志。

        * ``hard=True``：确定性失败（无额度 / key 无效 / 模型不存在），立即熔断
        * ``hard=False``：瞬时失败（429 / 5xx / 网络），需要连续 ``soft_trip_after`` 次
        """
        key = int(profile_id)
        now = time.time()
        with self._lock:
            state = self._states.get(key)
            if state is None:
                state = State()
                self._states[key] = state
            state.fails += 1
            state.last_error = error_message
            state.last_at = now
            threshold = self._trip_after()
            tripped = False
            if hard or (threshold > 0 and state.fails >= threshold):
                state.trips += 1
                state.open_until = now + self._cool_for(state.trips)
                # 已经计入这次熔断，为半开探测重新计数
                state.fails = 0
                tripped = True
            snapshot = replace(state)
            persist = self._persist
        if persist is not None:
            persist(key, snapshot)
        return tripped

    def reset(self, profile_id: int) -> None:
        """清掉一条配置的状态 —— UI 上的「立即恢复」。"""
        with self._lock:
            self._states.pop(int(profile_id), None)
            forget = self._forget
        if forget is not None:
            forget(int(profile_id))


#: 进程级单例。调用方用 ``configure()`` 接上 DB 持久化。
_registry = Registry()


def registry() -> Registry:
    """取进程级注册表。"""
    return _registry


def configure(
    persist: Callable[[int, State], None] | None = None,
    forget: Callable[[int], None] | None = None,
    soft_trip: int = 0,
    cooldown_seconds: float = 0.0,
) -> None:
    """重新配置进程级注册表（接 DB、调策略）。启动时调一次。"""
    global _registry
    _registry = Registry(persist=persist, forget=forget)
    _registry.set_policy(soft_trip, cooldown_seconds)


__all__ = [
    "BACKOFF_SECONDS",
    "SOFT_TRIP_AFTER",
    "Registry",
    "State",
    "configure",
    "registry",
]
