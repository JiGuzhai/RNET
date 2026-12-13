"""取消原因登记(对应 ``agent/cancelcause.go``)。

每个取消点都要登记**具名原因**:否则取消现场只剩 "context canceled",分不清用户暂停、
任务被删还是目标达成 —— 而三种情况的后续处理完全不同(用户暂停退回 frontier;目标达成
标 stopped 不算失败;任务被删结果不再使用;超时收尾失败标 exhausted 并保留已写入事实)。
取消点分任务级 / Work 级 / 对话级 / 进程级四组。"""

from __future__ import annotations

from asyncio import CancelledError
from dataclasses import dataclass


@dataclass(slots=True, frozen=True)
class AbortCause:
    """具名的取消原因。对应 ``AbortCause``。

    - ``code``:机器可读的标识(如 ``paused_by_user``)
    - ``short``:一句话摘要(给 UI 用)
    - ``text``:完整说明(给活动轨迹用,含后续处理的语义)
    """

    code: str = ""
    short: str = ""
    text: str = ""


def cause(code: str, short: str, text: str) -> AbortCause:
    """构造一个取消原因。对应 ``cause``。"""
    return AbortCause(code=code, short=short, text=text)


def causef(code: str, short: str, fmt: str, *args: object) -> AbortCause:
    """构造一个带运行时细节的取消原因。对应 ``Causef``。"""
    return AbortCause(code=code, short=short, text=fmt.format(*args))


# ---------------------------------------------------------------- 任务级

ABORT_PAUSED_BY_USER = cause(
    "paused_by_user",
    "用户暂停了任务",
    "用户通过任务控制接口（POST /api/tasks/{id}/control，action=pause）暂停了任务。"
    "本次 Planner/Worker 运行被主动取消；运行中的意图会退回 frontier(open)，"
    "恢复任务后重新领取并从头执行",
)

ABORT_PAUSED_BY_ORCHESTRATOR = cause(
    "paused_by_orchestrator",
    "编排 Agent 暂停了任务",
    "编排 Agent 调用了 pause_task 工具暂停本任务。本次 Planner/Worker 运行被主动取消；"
    "运行中的意图会退回 frontier(open)，恢复后重新执行",
)

ABORT_TASK_DELETED = cause(
    "task_deleted",
    "任务被删除",
    "任务正在删除（DELETE /api/tasks/{id}），删除屏障已取消该任务正在运行的 "
    "Planner、Worker 和主 Agent；本次运行结果不会再被使用",
)

ABORT_PAUSED_ON_RELOAD = cause(
    "paused_on_reload",
    "后端恢复了任务的暂停状态",
    "后端启动时根据数据库中持久化的状态恢复了任务暂停。本次运行被取消；"
    "正常情况下恢复阶段没有正在运行的 Agent",
)

ABORT_GOAL_MET = cause(
    "goal_met",
    "规划者判定任务目标已达成",
    "规划者判定任务目标已达成并将任务置为 done，随后取消仍在运行的 Worker；"
    "这些意图会标记为 stopped，而不是失败",
)

ABORT_SETTLE_DRAIN_TIMEOUT = cause(
    "settle_drain_timeout",
    "任务超时收尾的等待时间已用尽",
    "任务到达 timeout 后等待正在运行的 Worker 优雅收尾，但 90 秒 drain 宽限仍不足，"
    "因此执行硬取消；意图会标记为 exhausted，收尾阶段已经写入的事实和资产会保留",
)

# ---------------------------------------------------------------- Work 级

ABORT_KILLED_BY_PLANNER = cause(
    "killed_by_planner",
    "规划者终止了这条意图",
    "规划者调用 kill_work 主动终止了这条意图，通常表示方向跑偏或已无继续价值；"
    "意图会标记为 stopped，不会自动重新领取",
)

ABORT_WORK_PAUSED_BY_USER = cause(
    "work_paused_by_user",
    "用户暂停了这条 Worker 意图",
    "用户暂停了正在运行的 Worker。本次调用被取消，意图转为 paused；"
    "已经登记的意图、事实、漏洞和活动记录全部保留，恢复后从头重新执行",
)

ABORT_WORK_CANCELLED_BY_USER = cause(
    "work_cancelled_by_user",
    "用户删除了这条 Worker 意图",
    "用户删除了正在运行的 Worker。本次调用被取消；Worker 退出写入区后，"
    "服务端按用户选择的删除模式处理该意图——假删除仅标记为已删除并保留全部产出，"
    "真删除会级联移除该意图及仅由它支撑的下游节点",
)

ABORT_WORK_FINISHED = cause(
    "work_finished",
    "Worker 已正常结束并释放 context",
    "Worker 已正常结束，引擎在 detachWork 中释放其 context 资源。这不是运行中断；"
    "若它出现在中断消息中，说明取消与收场事件发生了竞态",
)

ABORT_PAUSED_RACE_GUARD = cause(
    "paused_race_guard",
    "任务暂停期间拒绝启动新运行",
    "任务处于暂停状态时，引擎拒绝发出新的执行 context，"
    "用于防止 claim 与暂停之间的竞态导致 Worker 继续启动；已领取的意图会退回 frontier",
)

# ---------------------------------------------------------------- 对话级

ABORT_CHAT_STOPPED_BY_USER = cause(
    "chat_stopped_by_user",
    "用户停止了本轮对话",
    "用户点击了停止，主动中止本轮主 Agent 或会话 Agent 运行。"
    "已经产生的活动记录会保留，可以继续发送下一条消息",
)

ABORT_CHAT_PAUSED_WITH_TASK = cause(
    "chat_paused_with_task",
    "任务暂停并中止了主 Agent 对话",
    "用户暂停任务时，正在运行的主 Agent 对话也被同步取消。"
    "已经产生的活动记录会保留；恢复任务后不会自动重放本轮消息",
)

ABORT_CHAT_TURN_FINISHED = cause(
    "chat_turn_finished",
    "本轮对话已正常结束并释放 context",
    "本轮对话已正常结束，服务端正在释放该轮 context 资源。这不是运行中断；"
    "若它出现在中断消息中，说明取消与收场事件发生了竞态",
)

# ---------------------------------------------------------------- 进程级

ABORT_SHUTDOWN = cause(
    "shutdown",
    "后端进程正在关闭",
    "后端进程收到 SIGINT 或 SIGTERM，正在重启、更新或关闭。"
    "所有运行中的 Agent 会被取消；重启后残留的 running 意图会重置为 open 并重新执行",
)

ABORT_RUN_HARD_TIMEOUT = cause(
    "run_hard_timeout",
    "单次运行的硬超时兜底已触发",
    "单次运行超过软墙钟预算及额外宽限，说明模型请求或某个工具长时间没有返回，"
    "导致正常的回合边界收尾无法执行。请重点检查中断前最后一个未返回的工具调用",
)


def abort_reason(cause_or_error: object) -> tuple[str, str, str, bool]:
    """解析一个取消原因。对应 ``AbortReason``。

    返回 ``(code, short, text, ok)``。

    四种情况(顺序与 Go 的 switch 一致):

    1. 附带的是 ``AbortCause`` → 用它
    2. ``TimeoutError``(对应 ``context.DeadlineExceeded``)→ ``deadline_exceeded``
    3. ``CancelledError``(对应 ``context.Canceled``,取消方没给具名原因)
       → ``canceled_no_cause``
    4. 其他异常 → ``"other"`` + 首行(限 80 字符)

    ``cause_or_error is None`` 时返回 ``("", "", "", False)``。
    """
    if cause_or_error is None:
        return "", "", "", False

    if isinstance(cause_or_error, AbortCause):
        return cause_or_error.code, cause_or_error.short, cause_or_error.text, True

    if isinstance(cause_or_error, TimeoutError):
        message = str(cause_or_error)
        return (
            "deadline_exceeded",
            "上游 context 到达 deadline",
            "上游 context 到达 deadline，但设置方没有通过 WithTimeoutCause "
            "附加具名原因: " + message,
            True,
        )

    if isinstance(cause_or_error, CancelledError):
        # Go 的 ``case errors.Is(c, context.Canceled)``:取消方没给具名原因。
        return (
            "canceled_no_cause",
            "取消方未附加具名原因",
            "上游 context 被取消，但取消方没有通过 context.WithCancelCause 附加具名原因；"
            "请在 agent/cancelcause.go 登记原因并接入该取消点",
            True,
        )

    message = str(cause_or_error)
    return "other", first_line(message, 80), message, True


def first_line(text: str, limit: int) -> str:
    """取首行并截断。对应 ``firstLine``。

    Go 的原始实现（要点如下）::

        s = strings.TrimSpace(s)                        // 1. 先 trim
        if before, _, found := strings.Cut(s, "\n"); found {
            s = before                                  // 2. 取首行
        }
        if utf8.RuneCountInString(s) > max {
            s = string([]rune(s)[:max]) + "…"           // 3. 保留 max 个 + 省略号
        }

    **两个容易写错的点**:

    ① **先 trim 再取首行**(不是先取首行再 trim)
    ② 截断时保留 **``limit``** 个字符然后**追加**省略号 ——
       不是"保留 limit-1 个用省略号占位"。

    实测(Go 测试 ``TestFirstLineCapsByRuneNotByte``)::

        firstLine("恢复"*10, 5) == "恢复恢复恢…"   // 5 个字符 + 省略号
    """
    value = (text or "").strip()          # 先 trim
    value = value.split("\n", 1)[0]       # 再取首行
    if len(value) > limit:
        value = value[:limit] + "…"        # 保留 limit 个 + 省略号
    return value


__all__ = [
    "ABORT_CHAT_PAUSED_WITH_TASK",
    "ABORT_CHAT_STOPPED_BY_USER",
    "ABORT_CHAT_TURN_FINISHED",
    "ABORT_GOAL_MET",
    "ABORT_KILLED_BY_PLANNER",
    "ABORT_PAUSED_BY_ORCHESTRATOR",
    "ABORT_PAUSED_BY_USER",
    "ABORT_PAUSED_ON_RELOAD",
    "ABORT_PAUSED_RACE_GUARD",
    "ABORT_RUN_HARD_TIMEOUT",
    "ABORT_SETTLE_DRAIN_TIMEOUT",
    "ABORT_SHUTDOWN",
    "ABORT_TASK_DELETED",
    "ABORT_WORK_CANCELLED_BY_USER",
    "ABORT_WORK_FINISHED",
    "ABORT_WORK_PAUSED_BY_USER",
    "AbortCause",
    "abort_reason",
    "cause",
    "causef",
    "first_line",
]