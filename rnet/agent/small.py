"""任务级小组件:操作约束渲染、任务时钟、运行归属(对应 ``constraints.go`` /
``taskclock.go`` / ``runinfo.go``)。三者只依赖 db 常量或纯数据,与 LLM 无关。"""

from __future__ import annotations

import time
from dataclasses import dataclass
from typing import Any, Protocol

#: 约束块的引导语。
#:
#: Go 的注释解释了措辞为什么这么强硬:
#:
#: > The framing deliberately puts these ABOVE the exploration/expansion
#: > heuristics so a declared boundary wins the tug-of-war against
#: > "chase another entry surface".
CONSTRAINT_HEADER = (
    "\n\n【操作约束（最高优先级，凌驾于下方一切探索/拓面启发式；"
    "每生成一条意图、每执行一个动作前都必须先自检是否违反，违反即不得进行）】："
)

#: 约束块结尾的提醒。
CONSTRAINT_FOOTER = (
    "\n（发现约束之外的新目标/新端口/新主机，不等于获得授权："
    "除非它落在上述允许范围内，否则记为 out-of-scope 事实并跳过，"
    "不得为其派生意图或执行动作。）"
)


class ConstraintStore(Protocol):
    """``db.ExplorationStore`` 的鸭子类型(只取版本)。"""

    def list_constraints(self) -> list[Any]: ...


def render_constraint_block(store: ConstraintStore | None) -> str:
    """把本任务的操作约束渲染成提示词块。对应 ``constraintBlock``。

    返回空串的条件:``store`` 为 ``None``、读取出错、或没有非空约束。

    allow 与 deny **分组**渲染;每行前面加 ``- ``。
    """
    if store is None:
        return ""

    try:
        rows = store.list_constraints()
    except Exception:  # noqa: BLE001
        return ""
    if not rows:
        return ""

    allow: list[str] = []
    deny: list[str] = []
    for row in rows:
        text = str(getattr(row, "text", "") or "").strip()
        if not text:
            continue
        if str(getattr(row, "kind", "")) == "allow":
            allow.append("- " + text)
        else:
            deny.append("- " + text)

    if not allow and not deny:
        return ""

    parts: list[str] = [CONSTRAINT_HEADER]
    if allow:
        parts.append("\n允许的操作：\n")
        parts.append("\n".join(allow))
    if deny:
        parts.append("\n禁止的操作：\n")
        parts.append("\n".join(deny))
    parts.append(CONSTRAINT_FOOTER)
    return "".join(parts)


@dataclass(slots=True)
class TaskClock:
    """把任务的绝对截止时间带进一次运行。对应 ``TaskClock``。

    运行可以据此把自己的墙钟预算**收敛到任务剩余时间**,并选对收尾措辞
    (单次运行超时 vs 任务超时)。

    零值 = 没有任务级超时(行为与以前完全一致)。
    """

    #: 绝对截止时间(unix 秒);0 = 无任务超时。
    deadline_unix: int = 0
    #: 协调器驱动的 **FINAL** 规划轮(任务即将结束)。
    final: bool = False


def clamp_max_duration(
    deadline_unix: int, own_budget_seconds: float, now: float | None = None
) -> tuple[float, bool]:
    """把任务截止时间折进一次运行自己的墙钟预算。对应 ``clampMaxDuration``。

    - ``own_budget_seconds``:agent 自己的 ``run_seconds``(0 = 不限)
    - 返回 ``(有效时长, 是否被任务约束钳制)``

    **下限 1 秒** —— 绝不返回 ≤0,因为上层把它读作"不限"。
    没设截止时间时原样返回 ``(own_budget, False)``。
    """
    if deadline_unix <= 0:
        return own_budget_seconds, False

    moment = now if now is not None else time.time()
    remaining = deadline_unix - moment
    if remaining < 1.0:
        # max(1, …):绝不传 ≤0(上层把 0 当作"不限")
        remaining = 1.0

    # 任务截止时间是否**是**这次运行的约束:
    # 剩余 ≤ 自己的预算,或自己没有预算(那样剩余永远约束)
    clamped = own_budget_seconds <= 0 or remaining <= own_budget_seconds

    effective = remaining
    if own_budget_seconds > 0 and own_budget_seconds < remaining:
        effective = own_budget_seconds
    return effective, clamped


@dataclass(slots=True)
class RunInfo:
    """标识一次工具调用属于**哪次运行**。对应 ``RunInfo``。

    Go 的注释:

    > Tool assembly only receives ``(ctx, agentKey)`` — the task/exploration ids
    > live in the caller's arguments, not the ctx — so anything wired at assembly
    > time has no way to attribute a call to a task.

    也就是说:工具装配时只能拿到 ``(ctx, agentKey)``,拿不到任务 id。
    所以每次运行在自己的上下文里挂一份 ``RunInfo``,装配闭包读它一次。

    零值 = 归属未知;**每个消费方都必须把它当可选的**。
    """

    #: 任务注册表 id;非任务运行(对话会话)为 0。
    task_id: int = 0
    #: 探索 id;未知为 0。
    exploration_id: int = 0
    #: worker 的意图节点;planner / mainagent / chat 为 0。
    intent_id: int = 0
    #: 对话 id;任务运行为空串。
    session_id: str = ""


def exploration_id(store: Any) -> int:
    """读一个 store 的探索 id,容忍 ``None``。对应 ``explorationID``。

    planner 与 worker 的运行在测试里可能没有 store。
    """
    if store is None:
        return 0
    getter = getattr(store, "id", None)
    if callable(getter):
        try:
            return int(getter() or 0)
        except Exception:  # noqa: BLE001
            return 0
    if isinstance(getter, int):
        return getter
    return 0


__all__ = [
    "CONSTRAINT_FOOTER",
    "CONSTRAINT_HEADER",
    "ConstraintStore",
    "RunInfo",
    "TaskClock",
    "clamp_max_duration",
    "exploration_id",
    "render_constraint_block",
]