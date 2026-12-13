"""收尾提示词(wrap-up / settlement)与轮数预算(对应 ``agent/wrapup.go``)。

agent 因**步数耗尽**或**超时**被终止时,SDK 的 settlement 阶段注入一段提示,让它先把已
识别但未写回的内容落库再总结,避免烂尾。

**两套收尾词语义常相反**:per-run 是"这一次 run 的预算用完了";任务超时是"整个任务到点、
即将结束"。planner 尤其明显(per-run:别停继续规划;任务超时:停止规划、做最后判定)。
用错后果严重:该用超时词时用了 per-run → 派出一堆永远执行不了的意图;反之 → 提前收工浪费
剩余时间。

``clamped=True``(本次 run 被任务 deadline 夹逼)时分派:``Timeout`` → 任务超时词;
``MaxTurns`` → 回落 per-run 词。必须让 SDK 在**收尾那一刻**按实际 reason 现场挑,不能在
构建时决定(否则会错配)。"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Callable

#: 通用的 per-run 收尾提示词(未命中的 agent 走它)。
GENERIC_WRAPUP_DEFAULT = (
    "你即将因预算耗尽被终止。请先把已完成但未落库的结果写回,"
    "再**单独用一句话纯文本**总结你做了什么、得到哪些关键结论"
    "(这句会作为本次运行的结果展示)。"
)

#: 通用的收尾轮数预算。
GENERIC_WRAPUP_TURNS = 10

#: planner 的 per-run 收尾词。
#:
#: **注意措辞**:它反复强调"只是这一轮结束,不是任务终止" ——
#: 因为 planner 会被反复唤醒,提前收束整个规划是错的。
PLANNER_WRAPUP_DEFAULT = (
    "你本轮规划的步数即将用尽——注意只是【这一轮】结束,系统之后仍会随态势变化"
    "再次唤醒你继续规划,并非任务终止,你无需在此收束整个规划。"
    "请把本轮已经想清楚的结论落地、别让这一轮白跑,"
    "但也【不要为了收尾硬凑意图】(本轮 0 个意图仍是完全正常的结果)："
    "(1) 若已判断出【当前就该派发】的探索方向,用一次 add_intent 批量提交(想好的别憋着不发);"
    "(2) 对已被某发现/事实证明达成的目标,调 prove_goal 标记 met(别漏判);"
    "(3) 若识别出需要分步的串行利用链,用 TodoWrite 记下,便于下次唤醒接着派。"
    "做完直接结束本轮,无需输出总结文本。"
)

#: mainagent 的 per-run 收尾词。
MAIN_AGENT_WRAPUP_DEFAULT = (
    "你的步数即将用尽,本次交互就要结束。不要再发起新的探索/操作。"
    "请**单独用一句话纯文本**向用户总结当前进展、关键结论,以及建议的下一步。"
)

#: worker 的任务超时收尾词。
WORKER_TASK_TIMEOUT_DEFAULT = (
    "**整个任务已到达超时上限，即将结束**（不是你这次 run 的预算，是整场探索到点了）。"
    "这是最后机会：(1) 把你已识别但还没写回的内容【全部】落库——"
    "新资产 insert_assets、探索结论/事实 record_fact、确认漏洞 report_finding；"
    "(2) 不要再启动任何新命令/探测；"
    "(3) **最后单独用一句话纯文本**总结你在本意图上的关键结论。"
)

#: planner 的任务超时收尾词。
#:
#: 与 per-run 词**语义相反**:这里明确说"整个任务终止""不要再生成任何新意图"。
PLANNER_TASK_TIMEOUT_DEFAULT = (
    "**整个任务已到达超时上限，即将结束**（不是本轮，是整个任务终止）。"
    "请基于当前【全部】事实与发现，做最后一次目标判定："
    "对已被证据证明达成的目标调 prove_goal 标记 met（别漏判）。"
    "**不要再生成任何新意图**（此时派意图也不会再被执行）。"
    "判定完即收束，无需输出总结文本。"
)

#: 终止原因:超时。
REASON_TIMEOUT = "timeout"

#: 终止原因:步数耗尽。
REASON_MAX_TURNS = "max_turns"


@dataclass(slots=True)
class Settlement:
    """一次运行的收尾配置。对应 ``harness.Settlement`` 的可控部分。

    只有 ``prompt`` / ``max_turns`` / ``disabled_tools`` 是管理员可编辑的;
    ``disabled_tools`` 是**代码固定的策略**(不能把"停止探测"的护栏编辑掉)。
    """

    prompt: str = ""
    max_turns: int = 0
    disabled_tools: list[str] = field(default_factory=list)
    #: 按终止原因分派的提示词。空 dict 表示只用 ``prompt``。
    prompt_by_reason: dict[str, str] = field(default_factory=dict)

    def prompt_for(self, reason: str) -> str:
        """按终止原因取提示词。对应运行期的 ``PromptByReason`` 分派。"""
        if self.prompt_by_reason:
            chosen = self.prompt_by_reason.get(reason)
            if chosen:
                return chosen
        return self.prompt


#: 内置 per-run 收尾词,按 agent key 索引。
WRAPUP_DEFAULTS: dict[str, str] = {
    "planner": PLANNER_WRAPUP_DEFAULT,
    "mainagent": MAIN_AGENT_WRAPUP_DEFAULT,
}

#: 各 agent 收尾阶段的轮数预算默认。
WRAPUP_TURN_DEFAULTS: dict[str, int] = {
    "worker": 10,
    "planner": 10,
    "mainagent": 10,
}

#: 内置任务超时收尾词(只给 worker/planner)。
TASK_TIMEOUT_WRAPUP_DEFAULTS: dict[str, str] = {
    "worker": WORKER_TASK_TIMEOUT_DEFAULT,
    "planner": PLANNER_TASK_TIMEOUT_DEFAULT,
}


def _worker_wrapup() -> str:
    """worker 的 per-run 收尾词 —— 复用 ``SETTLE_WRAP_UP_PROMPT``。"""
    from .worker_render import SETTLE_WRAP_UP_PROMPT

    return SETTLE_WRAP_UP_PROMPT


def wrapup_default(agent_key: str) -> str:
    """返回某 agent 的内置 per-run 收尾词。对应 ``WrapupDefault``。

    worker 的默认词定义在 ``worker_render.SETTLE_WRAP_UP_PROMPT``
    (历史上硬编码在那里,Go 的 ``wrapupDefaults`` 直接引用它)。
    未命中的(自定义 agent)走通用兜底。
    """
    if agent_key == "worker":
        return _worker_wrapup()
    return WRAPUP_DEFAULTS.get(agent_key, GENERIC_WRAPUP_DEFAULT)


def wrapup_turns_default(agent_key: str) -> int:
    """返回某 agent 的收尾轮数预算默认。对应 ``WrapupTurnsDefault``。"""
    return WRAPUP_TURN_DEFAULTS.get(agent_key, GENERIC_WRAPUP_TURNS)


def resolve_wrapup(agent_key: str, override: Callable[[str], tuple[str, bool]] | None = None) -> str:
    """求有效的 per-run 收尾词。对应 ``resolveWrapup``。

    DB 覆盖(非空) > 内置默认。**空白字符串不算覆盖**(要 trim 后判断)。
    """
    if override is not None:
        try:
            text, exists = override(agent_key)
        except Exception:  # noqa: BLE001
            text, exists = "", False
        if exists and (text or "").strip():
            return text
    return wrapup_default(agent_key)


def resolve_wrapup_turns(
    agent_key: str, override: Callable[[str], tuple[int, bool]] | None = None
) -> int:
    """求有效的收尾轮数。对应 ``resolveWrapupTurns``。

    **正数**覆盖 > 内置默认(0 或负数不算覆盖)。
    """
    if override is not None:
        try:
            value, exists = override(agent_key)
        except Exception:  # noqa: BLE001
            value, exists = 0, False
        if exists and int(value) > 0:
            return int(value)
    return wrapup_turns_default(agent_key)


def wrapup_settlement(
    agent_key: str,
    disabled_tools: list[str] | None = None,
    prompt_override: Callable[[str], tuple[str, bool]] | None = None,
    turns_override: Callable[[str], tuple[int, bool]] | None = None,
) -> Settlement:
    """构建一次运行的收尾配置。对应 ``wrapupSettlement``。

    提示词与轮数可被管理员按 agent 覆盖;
    ``disabled_tools`` 是**代码策略**,用户编辑不掉。
    """
    return Settlement(
        prompt=resolve_wrapup(agent_key, prompt_override),
        disabled_tools=list(disabled_tools or []),
        max_turns=resolve_wrapup_turns(agent_key, turns_override),
    )


def task_timeout_wrapup_default(agent_key: str) -> str:
    """返回某 agent 的任务超时内置收尾词。对应 ``TaskTimeoutWrapupDefault``。

    未配置(mainagent/chat)返回**空串** —— 表示该 agent 没有任务超时词,
    调用方应当回退 per-run 词。
    """
    return TASK_TIMEOUT_WRAPUP_DEFAULTS.get(agent_key, "")


def resolve_task_timeout_wrapup(
    agent_key: str, override: Callable[[str], tuple[str, bool]] | None = None
) -> str:
    """求有效的任务超时收尾词。对应 ``resolveTaskTimeoutWrapup``。"""
    if override is not None:
        try:
            text, exists = override(agent_key)
        except Exception:  # noqa: BLE001
            text, exists = "", False
        if exists and (text or "").strip():
            return text
    return task_timeout_wrapup_default(agent_key)


def resolve_task_timeout_turns(
    agent_key: str,
    override: Callable[[str], tuple[int, bool]] | None = None,
    turns_override: Callable[[str], tuple[int, bool]] | None = None,
) -> int:
    """求有效的任务超时收尾轮数。对应 ``resolveTaskTimeoutTurns``。

    **默认沿用 per-run 轮数**(不是另设一个)。
    """
    if override is not None:
        try:
            value, exists = override(agent_key)
        except Exception:  # noqa: BLE001
            value, exists = 0, False
        if exists and int(value) > 0:
            return int(value)
    return resolve_wrapup_turns(agent_key, turns_override)


def wrapup_settlement_for_task(
    agent_key: str,
    disabled_tools: list[str] | None = None,
    clamped: bool = False,
    prompt_override: Callable[[str], tuple[str, bool]] | None = None,
    turns_override: Callable[[str], tuple[int, bool]] | None = None,
    timeout_override: Callable[[str], tuple[str, bool]] | None = None,
    timeout_turns_override: Callable[[str], tuple[int, bool]] | None = None,
) -> Settlement:
    """构建**感知任务截止时间**的收尾配置。对应 ``wrapupSettlementForTask``。

    ``clamped`` 的语义:

    - ``True`` —— 本次 run 被任务 deadline 夹逼:
      - ``Timeout`` 收尾 = 任务到点 → **任务超时词**
      - ``MaxTurns`` 收尾 = 夹逼窗口内步数先耗尽、任务还剩几分钟 → **回落 per-run 词**
    - ``False`` —— 任务还早:两种 reason 都用 per-run 词(退化为 ``wrapup_settlement``)

    只有在 ``clamped=True`` **且**该 agent 有任务超时词时才设 ``prompt_by_reason``。
    """
    per_run = resolve_wrapup(agent_key, prompt_override)
    settlement = Settlement(
        prompt=per_run,   # 兜底,也是非 clamped 时两种 reason 的取值
        disabled_tools=list(disabled_tools or []),
        max_turns=resolve_wrapup_turns(agent_key, turns_override),
    )

    if clamped:
        timeout_text = resolve_task_timeout_wrapup(agent_key, timeout_override)
        if timeout_text:
            settlement.prompt_by_reason = {
                REASON_TIMEOUT: timeout_text,   # 任务到点
                REASON_MAX_TURNS: per_run,     # 步数先耗尽、任务还剩时间
            }
            settlement.max_turns = resolve_task_timeout_turns(
                agent_key, timeout_turns_override, turns_override
            )

    return settlement


__all__ = [
    "GENERIC_WRAPUP_DEFAULT",
    "GENERIC_WRAPUP_TURNS",
    "MAIN_AGENT_WRAPUP_DEFAULT",
    "PLANNER_TASK_TIMEOUT_DEFAULT",
    "PLANNER_WRAPUP_DEFAULT",
    "REASON_MAX_TURNS",
    "REASON_TIMEOUT",
    "Settlement",
    "TASK_TIMEOUT_WRAPUP_DEFAULTS",
    "WORKER_TASK_TIMEOUT_DEFAULT",
    "WRAPUP_DEFAULTS",
    "WRAPUP_TURN_DEFAULTS",
    "resolve_task_timeout_turns",
    "resolve_task_timeout_wrapup",
    "resolve_wrapup",
    "resolve_wrapup_turns",
    "task_timeout_wrapup_default",
    "wrapup_default",
    "wrapup_settlement",
    "wrapup_settlement_for_task",
    "wrapup_turns_default",
]