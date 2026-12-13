"""规划者的提示词渲染:态势快照 + 触发事件(对应 ``agent/planner.go`` 的纯渲染部分)。

规划者每轮提示词 = [段 A 角色正文] + [段 B 代码固定的收尾规约] + [本次触发] +
[本轮态势];后两块是本文件。

**触发事件必须单独说清楚**:规划者被事件唤醒且没有上一轮上下文,只给完整态势它无法判断
"这次为什么叫我来"。事件:goal / hint / goal_deleted / goal_edited / finding /
cancelled / done。

三个 best-effort 回落(渲染不能因一次查询失败中断):``fact_ids_yielded`` 失败给空串
(整行不写)、``intent_summary`` 给 ``"?"``、``worker_output`` 给 ``"(取输出失败)"`` /
``"(该 work 尚无输出记录)"``。

``trunc_output`` 按 **rune** 截断(Python 切片天然按字符,别"优化"成按字节,否则中文
被切坏)。``render_graph_overview`` 输出纯 JSON(``ensure_ascii=False``),与
``graph_overview`` 工具返回逐字节一致。"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from typing import Any

from ._util import node_payload

#: worker 输出的截断长度(字符)。
WORKER_OUTPUT_LIMIT = 800

#: 触发事件块的引导语。
TRIGGERS_HEADER = "\n\n【本次触发本轮的实际变动（先看这里，再决定是否补方向）】："

#: 触发事件块的结尾提示。
TRIGGERS_FOOTER = "\n（完整细节可 node_detail / get_worker_output / list_findings 再查。）"

#: 态势快照块的引导语。
OVERVIEW_HEADER = (
    "\n\n【本轮态势（graph_overview 预取，等同你调用该工具的返回；"
    "需要细节再按需调 node_detail/list_facts 等）】：\n"
)

#: 截断后缀。
TRUNCATION_SUFFIX = " …（已截断，完整见 get_worker_output）"

#: 摘要查不到时的占位符。
UNKNOWN_SUMMARY = "?"

#: 规划待办块的引导语。
TODOS_HEADER = "\n\n【你的规划待办（跨唤醒保留，上一轮你写的）】：\n"

#: 规划待办块的操作指引。
TODOS_GUIDANCE = (
    "据此推进：只对【前置步骤已完成 / 其依赖的 fact 已存在】的下一步派意图；"
    "用 TodoWrite 更新清单（把已被 fact 满足的步骤标 completed）。"
    "不要重复派已在清单里 pending/in_progress 的步骤。"
)

#: 待办状态 → 标记符号。
TODO_MARKS: dict[str, str] = {
    "pending": "☐",
    "in_progress": "▶",
    "completed": "✔",
}

#: 未知状态时的默认标记。
TODO_DEFAULT_MARK = "☐"

#: worker 输出取不到时的占位符。
WORKER_OUTPUT_FAILED = "(取输出失败)"
WORKER_OUTPUT_EMPTY = "(该 work 尚无输出记录)"


@dataclass(slots=True)
class TriggerEvent:
    """一次唤醒事件。对应 ``TriggerEvent``。

    ``kind`` 决定渲染哪一条文案,其余字段按 kind 选择性使用。
    """

    kind: str = ""
    #: ``goal`` / ``hint`` 批量事件的文本列表。
    goals: list[str] = field(default_factory=list)
    hints: list[str] = field(default_factory=list)
    #: ``goal_edited`` 的新旧目标。
    old_goal: str = ""
    new_goal: str = ""
    #: ``finding`` / ``cancelled`` / ``done`` 的意图 id。
    intent_id: int = 0
    #: 通用详情(finding 的描述 / cancelled 的删除原因)。
    detail: str = ""
    #: ``cancelled`` 在删除时捕获的意图摘要(节点已不存在,查不到)。
    summary: str = ""


def render_planner_todos(items: list[Any]) -> str:
    """渲染规划者上一轮写的待办清单。对应 ``renderPlannerTodos``。

    清单**跨唤醒保留** —— 这是规划者唯一的持久记忆。

    三个标记:``☐`` 待办 / ``▶`` 进行中 / ``✔`` 已完成。
    未知状态回落到 ``☐``(不要因为状态字符串变了就不显示)。

    结尾的指引是刻意写死的三条约束:

    1. 只对**前置步骤已完成**的下一步派意图
    2. 用 TodoWrite 更新清单(把被 fact 满足的标 completed)
    3. **不要重复派**已在清单里 pending/in_progress 的步骤
    """
    if not items:
        return ""

    parts: list[str] = [TODOS_HEADER]
    for item in items:
        status = str(getattr(item, "status", "") or "")
        mark = TODO_MARKS.get(status, TODO_DEFAULT_MARK)
        content = str(getattr(item, "content", "") or "")
        parts.append(f"  {mark} {content}\n")
    parts.append(TODOS_GUIDANCE)
    return "".join(parts)


def trunc_output(text: str, limit: int) -> str:
    """按**字符**截断。对应 ``truncOutput``。

    Go 用 ``[]rune`` —— Python 的 ``s[:n]`` 语义相同。
    **不要**改成按字节切片:那会把中文从中间切断。
    """
    value = text or ""
    if len(value) <= limit:
        return value
    return value[:limit] + TRUNCATION_SUFFIX


def intent_summary(store: Any, intent_id: int) -> str:
    """读一个意图节点的一行摘要(best-effort)。对应 ``intentSummary``。

    查不到时返回 ``"?"``。
    """
    try:
        node = store.get_node(intent_id)
    except Exception:  # noqa: BLE001
        return UNKNOWN_SUMMARY
    if node is None:
        return UNKNOWN_SUMMARY

    payload = node_payload(node)
    summary = payload.get("summary")
    if isinstance(summary, str) and summary:
        return summary
    return UNKNOWN_SUMMARY


def fact_ids_yielded(store: Any, intent_id: int) -> str:
    """列出某意图本次产出的事实 id,形如 ``#12、#15``。对应 ``factIDsYielded``。

    查不到或没产出时返回空串(那一行整个不写)。
    """
    try:
        ids = store.facts_yielded(intent_id)
    except Exception:  # noqa: BLE001
        return ""
    if not ids:
        return ""
    return "、".join(f"#{int(item)}" for item in ids)


def worker_output(store: Any, intent_id: int) -> str:
    """取一个已结束 worker 的结论(截断后)。对应 ``workerOutput``。

    选**最后一个** ``result`` 类型的活动;没有 result 时选**第一个** ``text``。
    然后读它的完整 detail,空则回落到 summary。
    """
    try:
        activities = store.activity_list(intent_id, 0, 1000)
    except Exception:  # noqa: BLE001
        return WORKER_OUTPUT_FAILED

    # 兼容两种返回形态:(列表) 或 (列表, 总数, 错误)
    if isinstance(activities, tuple):
        activities = activities[0] if activities else []

    picked: Any = None
    for activity in activities or []:
        kind = str(getattr(activity, "kind", "") or "")
        if kind == "result":
            picked = activity
        elif kind == "text" and picked is None:
            picked = activity

    if picked is None:
        return WORKER_OUTPUT_EMPTY

    try:
        detail = store.activity_detail(int(getattr(picked, "id", 0) or 0))
    except Exception:  # noqa: BLE001
        detail = ""
    if not detail:
        detail = str(getattr(picked, "summary", "") or "")
    return trunc_output(detail, WORKER_OUTPUT_LIMIT)


def render_triggers(store: Any, events: list[TriggerEvent]) -> str:
    """把本次唤醒的事件渲染成提示词块。对应 ``renderTriggers``。

    没有事件或没有 store 时返回空串。
    """
    if not events or store is None:
        return ""

    parts: list[str] = [TRIGGERS_HEADER]
    for event in events:
        kind = str(event.kind or "")

        if kind == "goal":
            if len(event.goals) == 1:
                parts.append(
                    f"\n- 人（主 agent）新增了一个目标：{event.goals[0]} —— "
                    "新的待达成目标，请据此补充探索方向（若尚无对应意图）。"
                )
            else:
                joined = "；".join(event.goals)
                parts.append(
                    f"\n- 人（主 agent）新增了 {len(event.goals)} 个目标：{joined} —— "
                    "均为新的待达成目标，请逐一为尚无对应意图的目标补充探索方向。"
                )

        elif kind == "hint":
            if len(event.hints) == 1:
                parts.append(
                    f"\n- 人（主 agent）新增了一条战略提示：{event.hints[0]} —— "
                    "已挂到探索图上，请据此调整/补充探索方向（若尚无对应意图）。"
                )
            else:
                joined = "；".join(event.hints)
                parts.append(
                    f"\n- 人（主 agent）新增了 {len(event.hints)} 条战略提示：{joined} —— "
                    "均已挂到探索图上，请逐一据此调整/补充探索方向。"
                )

        elif kind == "goal_deleted":
            parts.append(
                f"\n- 人删除了该目标：{event.detail} —— "
                "该目标已移除，请据此重判剩余目标/方向（不必再为它派意图）。"
            )

        elif kind == "goal_edited":
            parts.append(
                f"\n- 人修改了目标，由「{event.old_goal}」变为「{event.new_goal}」—— "
                "请据新目标调整探索方向（原方向若已不适用请停派）。"
            )

        elif kind == "finding":
            summary = intent_summary(store, event.intent_id)
            parts.append(
                f"\n- 意图 #{event.intent_id}（{summary}）的 worker 报告了一个 finding："
                f"{event.detail}"
            )

        elif kind == "cancelled":
            # 意图内容优先用删除时捕获的 summary(真删除后节点已不存在)
            summary = event.summary
            if not summary:
                summary = intent_summary(store, event.intent_id)
            parts.append(
                f"\n- 意图 #{event.intent_id} 由用户删除，意图内容是：{summary}、"
                f"删除原因是：{event.detail}。该意图已删除（不再执行）；请据此重新规划。"
            )

        else:   # "done"
            summary = intent_summary(store, event.intent_id)
            output = worker_output(store, event.intent_id)
            parts.append(
                f"\n- 意图 #{event.intent_id}（{summary}）的 worker 结束，输出结论：{output}"
            )
            fact_ids = fact_ids_yielded(store, event.intent_id)
            if fact_ids:
                parts.append(f"；本意图新产生的事实 id：{fact_ids} ")

    parts.append(TRIGGERS_FOOTER)
    return "".join(parts)


def render_graph_overview(data: dict[str, Any]) -> str:
    """把预取的态势快照渲染成提示词块。对应 ``renderGraphOverview``。

    **是纯 JSON** —— 与 ``graph_overview`` 工具的返回逐字节一致,
    模型看到的是同一份东西。序列化失败时返回空串(回落到模型自己调工具)。
    """
    try:
        encoded = json.dumps(data, ensure_ascii=False)
    except (TypeError, ValueError):
        return ""
    return OVERVIEW_HEADER + encoded


__all__ = [
    "OVERVIEW_HEADER",
    "TODOS_GUIDANCE",
    "TODOS_HEADER",
    "TODO_DEFAULT_MARK",
    "TODO_MARKS",
    "TRIGGERS_FOOTER",
    "TRIGGERS_HEADER",
    "TRUNCATION_SUFFIX",
    "TriggerEvent",
    "UNKNOWN_SUMMARY",
    "WORKER_OUTPUT_EMPTY",
    "WORKER_OUTPUT_FAILED",
    "WORKER_OUTPUT_LIMIT",
    "fact_ids_yielded",
    "intent_summary",
    "render_graph_overview",
    "render_planner_todos",
    "render_triggers",
    "trunc_output",
    "worker_output",
]