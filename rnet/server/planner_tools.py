"""planner 的写入类工具 —— 对应 ARTEX ``ToolSet.PlannerTools()`` 的写工具子集。

ARTEX 的 planner 是**工具式**的:系统提示词要求模型调 ``add_intent`` 批量提交探索
方向、``prove_goal`` 证明目标达成、``goal_met`` 整体收官,以及 ``kill_work`` /
``steer_work`` / ``add_hint``。本模块按 ``agent/tools.go`` 原文实现这些写工具。

=========================  ==============================================
ARTEX ``agent/tools.go``            本模块
=========================  ==============================================
1091-1146 ``addIntent``             ``add_intent``
1157-1203 ``proveGoal``             ``prove_goal``
1205-1215 ``goalMet``               ``goal_met``
1676-1700 ``killWorkTool``          ``kill_work``
1706-1737 ``steerWorkTool``         ``steer_work``
1616-1673 ``addHint``               ``add_hint``
=========================  ==============================================

只读工具(``graph_overview`` / ``list_findings`` / ``list_facts`` / ``node_detail`` /
``list_assets`` / ``get_worker_output``)由 ``agent_query_tools.main_agent_tools`` 提供,
这里**直接复用**,不重复实现。

``TodoWrite`` 在本模块实现:待办是**进程内 per-task 的** ``TodoStore``(与 Go
``Planner.todos map[int64]*actool.TodoStore`` 一致,不落库),跨 planner 唤醒保留,
每轮唤醒由 ``build_planner_wakeup`` 渲染进 user 消息。

未移植:``expand_digest`` / ``get_worker_trace`` / ``search_all_worker_traces`` /
``list_goals`` / ``report_finding`` / ``list_companies`` / ``add_company_scope`` /
``add_task_scope`` / ``list_untested_assets`` 等。

约定(与 Go 的 ``ToolSet`` 一致):

- 工具是**闭包绑定 task / store / engine** 的 ``CustomTool``;payload 不能把写入
  重定向到别的任务。
- 任何失败都转 ``ToolResult.fail``,绝不抛异常;提示文案与 Go 逐字一致。
"""

from __future__ import annotations

import json
import threading
from dataclasses import dataclass, field
from typing import Any

from ..db.constants import REL_DERIVED_FROM, REL_PROVES
from ..kernel.tools.custom import CustomTool
from ..kernel.types import ToolResult

#: 探索图节点类型(与 db/constants 的口径一致)。
KIND_GOAL = "goal"
KIND_FACT = "fact"
KIND_FINDING = "finding"
KIND_INTENT = "intent"
KIND_HINT = "hint"

#: 意图默认优先级(Go ``addOneIntent``:priority==0 → 5)。
DEFAULT_INTENT_PRIORITY = 5
#: 判断“所有目标是否都已 met”时一次读多少条目标(Go ``ListByKind(goal, 1000)``)。
MAX_GOALS_SCAN = 1000
#: worker 三分可指定的执行角色（与 rnet.agent.roles 的 key 一致）。
_WORKER_ROLES = frozenset({"worker-recon", "worker-exploit", "worker-report"})
#: planner 一轮最多允许的工具轮次。
#:
#: Go 的 planner 用 ``agentcore.Options.MaxTurns``(0=无限,后台可配)。Python 侧
#: 不暴露该配置,取 8 —— 足够「批量 add_intent + prove_goal + 收尾总结」几轮,
#: 又不会让一次规划无限循环(每轮都是真实 LLM 调用)。
PLANNER_MAX_TURNS = 8

#: Go ``planner.go:454`` 的“无具体变动”唤醒开场白。
PLANNER_LEAD_NO_TRIGGER = (
    "本轮是**定时巡检（心跳到点）/无具体变动信号**的唤醒——图不一定有新变动。"
    "顺带复查在跑意图：长时间无进展或跑偏的用 steer_work 纠偏、方向整个错的用 "
    "kill_work 止损；再判定目标、决定是否补方向："
)

#: Go ``planner.go:458``:无任何 open/running 意图时的强制补方向开场白。
PLANNER_LEAD_IDLE_NO_ACTIVE = (
    "本轮是**定时巡检（心跳到点）**的唤醒,且当前**已没有任何 open 或 running 的意图**"
    "——没有 worker 在跑、也没有排队中的方向,探索已停摆。你**必须**在本轮产出一个或多个"
    "向目标推进、且与图中既有意图**互不重复**的新意图(不得产出 0 意图);先据下面的态势"
    "判定目标是否已达成,未达成则立即补方向："
)

#: Go ``planner.go:461`` 的收尾判定(每轮都拼在 user 输入末尾)。
PLANNER_JUDGMENT = (
    "\n\n据上面的态势，判定目标。目标已【真正达成】（已拿到目标成果/已确认目标漏洞）"
    "时用 prove_goal 逐个标记。**硬底线：只要目标尚未达成、且当前没有任何 open 或 "
    "running 意图（frontier_open=0 且 running_intents 为空），本轮就必须产出至少一个"
    "向目标推进的意图——此时没有在跑的 work 可等、也没有在排队的方向，产出 0 意图=任务"
    "停摆。仅当已有 open/running 意图在推进、或目标已达成时，本轮才可以不产出新意图。**"
)


@dataclass(slots=True)
class PlannerToolState:
    """一次 planner 运行里工具产生的副作用(供 ``engine._call_planner`` 收口)。

    对应 Go ``ToolSet`` 的 ``GoalMet`` / ``Reason`` 字段;``created_intents`` 用于让
    引擎在工具已写入意图时跳过 JSON 兜底、并唤醒 worker。
    """

    created_intents: list[int] = field(default_factory=list)
    hints: list[int] = field(default_factory=list)
    goal_met: bool = False
    reason: str = ""


class _ToolError(Exception):
    """工具内的可读错误(转成 ``ToolResult.fail``)。"""


# ---------------------------------------------------------------- 规划待办(TodoWrite)


#: TodoWrite 的状态(与 norma 的 ``TodoStatus`` 一致)。
TODO_PENDING = "pending"
TODO_IN_PROGRESS = "in_progress"
TODO_COMPLETED = "completed"
TODO_STATUSES = (TODO_PENDING, TODO_IN_PROGRESS, TODO_COMPLETED)

#: TodoWrite 的确认文案(与 norma 逐字一致:只 ack,清单靠下一次 system-reminder 重现)。
TODO_ACK = (
    "Todos have been modified successfully. Keep the todo list current and "
    "continue with the tasks."
)


@dataclass(slots=True)
class TodoItem:
    """一条规划待办(对应 norma 的 ``Todo``)。"""

    content: str
    status: str = TODO_PENDING


class TodoStore:
    """某个任务的规划待办清单(对应 norma 的 ``TodoStore``)。

    **进程内、per-task、跨 planner 唤醒保留** —— 与 Go ``Planner.todos
    map[int64]*actool.TodoStore`` 完全一致;**不落库**,进程重启即丢(Go 也不落库,
    mainagent/worker 的 todo 更是会话级)。每次 ``TodoWrite`` 调用**整体替换**清单。

    为什么不落库:Go 的注释把 todo 定位成"模型自己的规划便签,可再生",只有
    planner 把它跨唤醒保留(靠进程内的 map);为它建表既违背原语义,也没必要。
    """

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._items: list[TodoItem] = []

    def list(self) -> list[TodoItem]:
        """当前清单快照(与 Go ``List`` 一样返回副本)。"""
        with self._lock:
            return list(self._items)

    def replace(self, items: list[TodoItem]) -> None:
        """整体替换清单(与 Go ``TodoStore.set`` 一致)。"""
        with self._lock:
            self._items = list(items)


#: task_id → 待办清单(Go 的 ``Planner.todos map[int64]*TodoStore``)。
_TODO_STORES: dict[str, TodoStore] = {}
_TODO_LOCK = threading.Lock()


def todo_store_for(task_id: Any) -> TodoStore:
    """取任务级待办清单(首次访问时创建)。对应 Go ``todoFor``。"""
    key = str(task_id or "")
    with _TODO_LOCK:
        store = _TODO_STORES.get(key)
        if store is None:
            store = TodoStore()
            _TODO_STORES[key] = store
        return store


def drop_todo_store(task_id: Any) -> None:
    """删除任务级待办(任务删除时可由宿主调用;不调用也只是进程内小泄漏)。"""
    with _TODO_LOCK:
        _TODO_STORES.pop(str(task_id or ""), None)


def _todo_write(todo_store: TodoStore):
    """``TodoWrite``:整体替换待办清单。对应 norma ``tool.TodoStore.Tool``。"""

    def run(payload: dict[str, Any], workdir: str) -> ToolResult:  # noqa: ARG001
        raw_todos = payload.get("todos")
        if not isinstance(raw_todos, list):
            return ToolResult.fail("todos 必须是数组")
        items: list[TodoItem] = []
        for index, raw in enumerate(raw_todos, start=1):
            if not isinstance(raw, dict):
                return ToolResult.fail(f"第 {index} 条待办必须是对象")
            items.append(
                TodoItem(
                    content=str(raw.get("content") or ""),
                    status=str(raw.get("status") or TODO_PENDING),
                )
            )
        todo_store.replace(items)
        return ToolResult.ok(TODO_ACK)

    return run


# ================================================================ 小工具


def _as_int(value: Any) -> int:
    """把 payload 里的 id 归一成 int(容忍字符串);失败返回 0。"""
    if isinstance(value, bool) or value is None:
        return 0
    try:
        return int(value)
    except (TypeError, ValueError):
        return 0


def _int_list(value: Any) -> list[int]:
    """把 ``[1, "2"]`` 这类数组归一成 int 列表(丢弃非法项)。"""
    if not isinstance(value, list):
        return []
    out: list[int] = []
    for item in value:
        number = _as_int(item)
        if number > 0:
            out.append(number)
    return out


def _json_ok(payload: Any) -> ToolResult:
    """紧凑 JSON 结果(等价 Go 的 ``jsonResult``)。"""
    try:
        return ToolResult.ok(
            json.dumps(payload, ensure_ascii=False, separators=(",", ":"), default=str)
        )
    except Exception as exc:  # noqa: BLE001
        return ToolResult.fail(f"序列化工具结果失败: {exc}")


def _notify_runtime(engine: Any, task: Any) -> None:
    """唤醒本任务的 planner(Go 的 ``notify`` / ``notifyHint``)。"""
    runtimes = getattr(engine, "_runtimes", None)
    if not isinstance(runtimes, dict):
        return
    runtime = runtimes.get(str(getattr(task, "id", "") or ""))
    notify = getattr(runtime, "notify", None)
    if notify is not None:
        try:
            notify.set()
        except Exception:  # noqa: BLE001
            pass


# ================================================================ 写工具实现


def _add_one_intent(store: Any, item: dict[str, Any]) -> int:
    """建一条意图 + 血缘边。对应 Go ``addOneIntent``(tools.go:1032)。"""
    summary = str(item.get("summary") or "").strip()
    if not summary:
        raise _ToolError("summary 不能为空")
    parents = _int_list(item.get("parent_ids"))
    # 先校验锚点(建节点前,避免坏锚点留下孤儿意图)。
    for parent_id in parents:
        node = store.get_node_with_sources(parent_id)
        if node is None:
            raise _ToolError(
                f"parent_id {parent_id} 不存在于本任务或直接关联任务：parent_ids 必须是"
                "已存在的【事实(fact)/发现(finding)】节点 id；顶层全新方向请留空 parent_ids"
            )
        kind = str(getattr(node, "kind", "") or "")
        if kind not in (KIND_FACT, KIND_FINDING):
            raise _ToolError(
                f'parent_id {parent_id} 是 "{kind}" 节点，不能作为意图锚点：意图只能锚在'
                "已确认的【事实(fact)/发现(finding)】上，不能挂在意图/目标/提示上；"
                "顶层全新方向请留空 parent_ids"
            )
    priority = _as_int(item.get("priority"))
    if priority == 0:
        priority = DEFAULT_INTENT_PRIORITY
    anchors = _int_list(item.get("asset_ids"))
    payload: dict[str, Any] = {"summary": summary}
    if anchors:
        payload["asset_ids"] = anchors
    # worker 三分：planner 可显式指定执行角色；缺省由 AgentLoop 按文本推断。
    role = str(item.get("role") or "").strip().lower()
    if role:
        if role not in _WORKER_ROLES:
            raise _ToolError(
                "role 只能是 %s" % " / ".join(sorted(_WORKER_ROLES))
            )
        payload["agent_role"] = role
    intent_id = int(store.add_intent(payload, priority, anchors or None, "planner"))
    for parent_id in parents:
        try:
            store.link(parent_id, REL_DERIVED_FROM, intent_id)
        except Exception:  # noqa: BLE001 - 血缘边失败不阻断建意图(与 Go 忽略错误一致)
            pass
    if not parents:
        # 顶层全新方向连到 origin fact,保证每条意图都能追到一条事实。
        try:
            origin = int(store.origin_fact_id())
        except Exception:  # noqa: BLE001
            origin = 0
        if origin > 0:
            try:
                store.link(origin, REL_DERIVED_FROM, intent_id)
            except Exception:  # noqa: BLE001
                pass
    return intent_id


def _add_intent(store: Any, state: PlannerToolState, engine: Any = None, task: Any = None):
    """``add_intent``:单条 / 批量(``intents`` 数组)写入探索方向。"""

    def run(payload: dict[str, Any], workdir: str) -> ToolResult:  # noqa: ARG001
        items = payload.get("intents")
        batch = isinstance(items, list) and bool(items)
        if batch:
            batch_items = [item if isinstance(item, dict) else {} for item in items]
        else:
            batch_items = [
                {
                    "summary": payload.get("summary"),
                    "asset_ids": payload.get("asset_ids"),
                    "parent_ids": payload.get("parent_ids"),
                    "priority": payload.get("priority"),
                    "role": payload.get("role"),
                }
            ]
        # 队列上限：只控制入口，不改取任务逻辑。批量按「批量后总数」判断。
        try:
            db = getattr(getattr(engine, "manager", None), "pg", None)
            if db is not None:
                from .scheduling import pending_open_intents, queue_max

                limit = queue_max(db)
                current = pending_open_intents(db, getattr(task, "id", 0))
                if current + len(batch_items) > limit:
                    return ToolResult.fail(
                        "意图队列已满（%d/%d，跑完的会释放），等 worker 消化后再派；"
                        "或调大 set workers.queue_max" % (current, limit)
                    )
        except Exception:  # noqa: BLE001 - 限额查询失败不阻断派单
            pass
        ids: list[int] = []
        errors: dict[str, str] = {}
        for index, item in enumerate(batch_items):
            try:
                intent_id = _add_one_intent(store, item)
            except _ToolError as exc:
                ids.append(0)
                errors[str(index)] = str(exc)
            except Exception as exc:  # noqa: BLE001
                ids.append(0)
                errors[str(index)] = str(exc)
            else:
                ids.append(intent_id)
                state.created_intents.append(intent_id)
        if not batch:
            if errors:
                return ToolResult.fail(errors["0"])
            return ToolResult.ok(f"intent created: {ids[0]}")
        out: dict[str, Any] = {"ids": ids}
        if errors:
            out["errors"] = errors
        return _json_ok(out)

    return run


def _prove_goal(store: Any, state: PlannerToolState):
    """``prove_goal``:证据连到目标并标记 met(所有目标 met 时自动收官)。"""

    def run(payload: dict[str, Any], workdir: str) -> ToolResult:  # noqa: ARG001
        goal_id = _as_int(payload.get("goal_id"))
        evidence_id = _as_int(payload.get("evidence_id"))
        if goal_id <= 0 or evidence_id <= 0:
            return ToolResult.fail("goal_id 和 evidence_id 必填")
        goal = store.get_node(goal_id)
        if goal is None or str(getattr(goal, "kind", "") or "") != KIND_GOAL:
            return ToolResult.fail("goal_id 必须是本任务的目标节点（关联任务目标只读）")
        evidence = store.get_node_with_sources(evidence_id)
        evidence_kind = "" if evidence is None else str(getattr(evidence, "kind", "") or "")
        if evidence is None or evidence_kind not in (KIND_FACT, KIND_FINDING):
            return ToolResult.fail(
                "evidence_id 必须是本任务或直接关联任务的事实/漏洞节点"
            )
        try:
            store.link(evidence_id, REL_PROVES, goal_id)
            store.set_node_state(goal_id, "met")
        except Exception as exc:  # noqa: BLE001
            return ToolResult.fail(f"标记目标失败: {exc}")
        # 每标记一个目标就检查是否【所有目标】都已 met —— 是则自动判定任务完成。
        try:
            goals = list(store.list_by_kind(KIND_GOAL, MAX_GOALS_SCAN))
        except Exception:  # noqa: BLE001
            goals = []
        if goals and all(str(getattr(goal, "state", "") or "") == "met" for goal in goals):
            state.goal_met = True
            state.reason = f"所有 {len(goals)} 个目标均已 met（最后由 goal {goal_id} 触发）"
            return ToolResult.ok(
                f"goal {goal_id} marked met；本任务所有目标均已达成，任务自动判定完成"
            )
        return ToolResult.ok(f"goal {goal_id} marked met")

    return run


def _goal_met(state: PlannerToolState):
    """``goal_met``:绕过逐个证明、直接判定整个任务完成。"""

    def run(payload: dict[str, Any], workdir: str) -> ToolResult:  # noqa: ARG001
        reason = str(payload.get("reason") or "").strip()
        if not reason:
            return ToolResult.fail("reason 必填")
        state.goal_met = True
        state.reason = reason
        return ToolResult.ok("acknowledged: goal marked met")

    return run


def _kill_work(engine: Any, store: Any):
    """``kill_work``:终止一条正在运行的意图。"""

    def run(payload: dict[str, Any], workdir: str) -> ToolResult:  # noqa: ARG001
        intent_id = _as_int(payload.get("intent_id"))
        if intent_id <= 0:
            return ToolResult.fail("intent_id 必填")
        node = store.get_node(intent_id)
        if node is None or str(getattr(node, "kind", "") or "") != KIND_INTENT:
            return ToolResult.fail("intent_id 必须是本任务的意图（关联任务意图只读）")
        control = getattr(engine, "control_work", None)
        if not callable(control):
            return ToolResult.fail("kill_work 当前不可用")
        try:
            control(intent_id, "cancel")
        except Exception as exc:  # noqa: BLE001
            return ToolResult.fail(str(exc))
        return ToolResult.ok(f"已向意图 {intent_id} 的 work 发送终止信号")

    return run


def _steer_work(engine: Any, store: Any):
    """``steer_work``:给运行中的意图注入纠偏指令(不打断)。"""

    def run(payload: dict[str, Any], workdir: str) -> ToolResult:  # noqa: ARG001
        intent_id = _as_int(payload.get("intent_id"))
        message = str(payload.get("message") or "").strip()
        if intent_id <= 0:
            return ToolResult.fail("intent_id 必填")
        node = store.get_node(intent_id)
        if node is None or str(getattr(node, "kind", "") or "") != KIND_INTENT:
            return ToolResult.fail("intent_id 必须是本任务的意图（关联任务意图只读）")
        if not message:
            return ToolResult.fail("message 必填")
        steer = getattr(engine, "steer_work", None)
        if not callable(steer):
            return ToolResult.fail("steer_work 当前不可用")
        try:
            steer(intent_id, message)
        except Exception as exc:  # noqa: BLE001
            return ToolResult.fail(str(exc))
        return ToolResult.ok(f"已向意图 {intent_id} 的 work 注入纠偏指令（下一步生效）")

    return run


def _add_one_hint(store: Any, item: dict[str, Any]) -> int:
    """写一条 hint。对应 Go ``addOneHint``(tools.go:1415)。"""
    text = str(item.get("text") or "").strip()
    if not text:
        raise _ToolError("text 不能为空")
    anchors = _int_list(item.get("asset_ids"))
    payload: dict[str, Any] = {"text": text}
    refs = item.get("traffic_refs")
    if isinstance(refs, list) and refs:
        payload["traffic_refs"] = refs
    return int(store.add_node(KIND_HINT, payload, 0, "active", "human", anchors or None))


def _add_hint(store: Any, state: PlannerToolState, engine: Any, task: Any):
    """``add_hint``:把战略提示挂到探索图(单条 / 批量)。"""

    def run(payload: dict[str, Any], workdir: str) -> ToolResult:  # noqa: ARG001
        hints = payload.get("hints")
        batch = isinstance(hints, list) and bool(hints)
        if batch:
            items = [item if isinstance(item, dict) else {} for item in hints]
        else:
            items = [
                {
                    "text": payload.get("text"),
                    "asset_ids": payload.get("asset_ids"),
                    "traffic_refs": payload.get("traffic_refs"),
                }
            ]
        ids: list[int] = []
        errors: dict[str, str] = {}
        added = 0
        for index, item in enumerate(items):
            try:
                hint_id = _add_one_hint(store, item)
            except _ToolError as exc:
                ids.append(0)
                errors[str(index)] = str(exc)
            except Exception as exc:  # noqa: BLE001
                ids.append(0)
                errors[str(index)] = str(exc)
            else:
                ids.append(hint_id)
                state.hints.append(hint_id)
                added += 1
        if added:
            # 整批只唤醒一次 planner(与 Go 的 notifyHint 口径一致)。
            _notify_runtime(engine, task)
        if not batch:
            if errors:
                return ToolResult.fail(errors["0"])
            return ToolResult.ok(f"hint added: {ids[0]}")
        out: dict[str, Any] = {"ids": ids}
        if errors:
            out["errors"] = errors
        return _json_ok(out)

    return run


# ================================================================ 工具表


class _HostAdapter:
    """``agent_query_tools`` 需要 ``server.pg()`` / ``server.manager`` 的最小适配。"""

    def __init__(self, manager: Any) -> None:
        self.manager = manager
        self.db = getattr(manager, "pg", None)

    def pg(self) -> Any:
        return self.db


def _read_tools(engine: Any, task: Any) -> list[CustomTool]:
    """复用 t4 的只读工具;导入/构造失败时降级为「只有写工具」。"""
    try:
        from .agent_query_tools import main_agent_tools
    except Exception:  # noqa: BLE001
        return []
    try:
        host = _HostAdapter(getattr(engine, "manager", None))
        return list(main_agent_tools(host, getattr(task, "id", 0)))
    except Exception:  # noqa: BLE001
        return []


def planner_tools(
    engine: Any, task: Any, store: Any
) -> tuple[list[CustomTool], PlannerToolState]:
    """构造 planner 的工具集(写工具 + 可复用的读工具)与副作用状态。

    ``engine`` 用于 ``kill_work`` / ``steer_work`` 的回调与唤醒;为 ``None`` 时
    这两个工具会明确返回「当前不可用」,而不是假装成功。
    """
    state = PlannerToolState()
    tools: list[CustomTool] = [
        CustomTool(
            name="add_intent",
            description=(
                "生成【探索方向】写入 frontier，并连入探索链路。意图是开放的探索方向，"
                "不是固定类型——用 summary 一句话自由描述要探索/验证/利用什么。\n"
                "★优先批量：一轮筛出的多个新方向放进 intents 数组一次提交（比逐条调用"
                "省往返）。返回 ids 数组，与 intents 等长同序（失败项 id=0，详情见 errors）。"
                "单条则省略 intents 直接给顶层 summary。"
            ),
            input_schema={
                "type": "object",
                "properties": {
                    "intents": {
                        "type": "array",
                        "description": (
                            "【优先用这个】要新增的探索方向数组，按顺序处理。每个元素字段同"
                            "下方顶层字段（summary/asset_ids/parent_ids/priority）。返回 ids "
                            "与本数组等长、同序。"
                        ),
                        "items": {
                            "type": "object",
                            "properties": {
                                "summary": {"type": "string"},
                                "asset_ids": {"type": "array", "items": {"type": "integer"}},
                                "parent_ids": {"type": "array", "items": {"type": "integer"}},
                                "priority": {"type": "integer"},
                                "role": {
                                    "type": "string",
                                    "enum": sorted(_WORKER_ROLES),
                                    "description": "执行该意图的 worker 角色（可选，缺省按文本推断）",
                                },
                            },
                        },
                    },
                    "summary": {
                        "type": "string",
                        "description": (
                            "[单条] 一句话描述这个探索方向：做什么+为什么。已写清方向即可，"
                            "不依赖资产 id。"
                        ),
                    },
                    "asset_ids": {
                        "type": "array",
                        "items": {"type": "integer"},
                        "description": (
                            "本方向要测试/攻击的【目标资产 id】（尽量传，0/1/多个；是 "
                            "list_assets 返回的资产 id，不是探索节点 id）。"
                        ),
                    },
                    "parent_ids": {
                        "type": "array",
                        "items": {"type": "integer"},
                        "description": (
                            "上游锚点 id（可选，0/1/多个）：本方向由哪些【已确认的事实(fact)/"
                            "发现(finding)】综合得出。只能填已存在的 fact/finding 节点 id，"
                            "不能填意图/目标/提示；顶层全新侦察方向请留空。"
                        ),
                    },
                    "priority": {"type": "integer", "description": "优先级 0-10，默认5"},
                    "role": {
                        "type": "string",
                        "enum": sorted(_WORKER_ROLES),
                        "description": "执行该意图的 worker 角色（可选，缺省按 summary 文本推断）",
                    },
                },
            },
            fn=_add_intent(store, state, engine, task),
        ),
        CustomTool(
            name="prove_goal",
            description=(
                "当你判断某个发现/事实证明了某个目标达成时调用：把证据节点连到目标节点，"
                "并标记目标 met。"
            ),
            input_schema={
                "type": "object",
                "properties": {
                    "goal_id": {"type": "integer", "description": "目标节点 id"},
                    "evidence_id": {"type": "integer", "description": "证明它的发现/事实节点 id"},
                    "reason": {"type": "string", "description": "为什么这个证据满足该目标"},
                },
                "required": ["goal_id", "evidence_id"],
            },
            fn=_prove_goal(store, state),
        ),
        CustomTool(
            name="goal_met",
            description=(
                "【立即结束整个任务】——仅当你确认任务的【全部目标都已真正达成、整体收官】"
                "时才调（注意是任务【整体】完成；仅仅达成了其中某一个目标/某一个 flag/"
                "某一个漏洞【不算】——那种情况用 prove_goal 标记该目标即可）。⚠️它不是用来"
                "“结束本轮规划”的：本轮没有新意图要派、或在等 worker 产出，都【直接结束本轮"
                "即可，不要调本工具】（0 个意图是完全正常的）。正常判定优先用 prove_goal "
                "逐个证明目标；goal_met 只是绕过逐个证明、直接从全局收官的手段。"
            ),
            input_schema={
                "type": "object",
                "properties": {
                    "reason": {
                        "type": "string",
                        "description": (
                            "达成理由（必须是目标真正达成的证据，不能是“本轮无新方向”这类"
                            "结束本轮的理由）"
                        ),
                    }
                },
                "required": ["reason"],
            },
            fn=_goal_met(state),
        ),
        CustomTool(
            name="kill_work",
            description=(
                "终止一条正在运行的意图(work)。用于叫停跑偏/无意义的探索；被终止的意图"
                "标记为 stopped，不再自动重领。先用 get_worker_output 看看它在干嘛再决定。"
            ),
            input_schema={
                "type": "object",
                "properties": {
                    "intent_id": {
                        "type": "integer",
                        "description": "要终止的意图 id（= work 句柄）",
                    }
                },
                "required": ["intent_id"],
            },
            fn=_kill_work(engine, store),
        ),
        CustomTool(
            name="steer_work",
            description=(
                "给一条正在运行的意图(work)实时注入纠偏指令，不打断它、不丢已有进展："
                "worker 会在下一步动作前收到你的指令并据此调整。用于'别再走 X、聚焦 Y'"
                "这类【意图内】纠偏；若方向整个错了应改用 kill_work 再下新意图。建议先用 "
                "get_worker_output 看它在干嘛。"
            ),
            input_schema={
                "type": "object",
                "properties": {
                    "intent_id": {"type": "integer", "description": "要纠偏的意图 id（= work 句柄）"},
                    "message": {
                        "type": "string",
                        "description": "给 worker 的纠偏指令，明确让它停止什么、转向什么",
                    },
                },
                "required": ["intent_id", "message"],
            },
            fn=_steer_work(engine, store),
        ),
        CustomTool(
            name="add_hint",
            description=(
                "把人类/主 agent 的战略提示挂到探索图，规划者下次生成意图时会读到它。\n"
                "★优先批量：多条提示放进 hints 数组一次提交（比逐条调用省往返）。返回 ids "
                "数组，与 hints 等长同序（失败项 id=0，详情见 errors）。单条则省略 hints "
                "直接给顶层 text。"
            ),
            input_schema={
                "type": "object",
                "properties": {
                    "hints": {
                        "type": "array",
                        "description": (
                            "【优先用这个】要新增的提示数组，按顺序处理。每个元素字段同下方"
                            "顶层字段（text/asset_ids/traffic_refs）。"
                        ),
                        "items": {
                            "type": "object",
                            "properties": {
                                "text": {"type": "string"},
                                "asset_ids": {"type": "array", "items": {"type": "integer"}},
                                "traffic_refs": {"type": "array"},
                            },
                        },
                    },
                    "text": {"type": "string", "description": "[单条] 提示内容，如'重点挖认证后接口'"},
                    "traffic_refs": {"type": "array"},
                    "asset_ids": {
                        "type": "array",
                        "items": {"type": "integer"},
                        "description": "锚定的资产 id（可选，0/1/多个）",
                    },
                },
            },
            fn=_add_hint(store, state, engine, task),
        ),
        CustomTool(
            name="TodoWrite",
            description=(
                "Records and updates a structured todo list for the current task. "
                "Use it to plan multi-step work and to mark progress — replace the "
                "whole list each call, marking exactly one item in_progress while working."
            ),
            input_schema={
                "type": "object",
                "properties": {
                    "todos": {
                        "type": "array",
                        "items": {
                            "type": "object",
                            "properties": {
                                "content": {"type": "string"},
                                "status": {
                                    "type": "string",
                                    "enum": ["pending", "in_progress", "completed"],
                                },
                            },
                            "required": ["content", "status"],
                        },
                    }
                },
                "required": ["todos"],
            },
            fn=_todo_write(todo_store_for(getattr(task, "id", ""))),
        ),
    ]
    tools.extend(_read_tools(engine, task))
    return tools, state


def tool_names(tools: list[CustomTool]) -> list[str]:
    """工具名列表(下发 ``KernelRequest.tools`` 用)。"""
    return [tool.name for tool in tools]


def _trigger_parts(event: Any) -> tuple[str, list[Any]]:
    if isinstance(event, dict):
        kind = str(event.get("kind") or "")
        values = [event.get("texts"), event.get("text"), event.get("detail")]
        return kind, values
    if isinstance(event, (tuple, list)):
        if not event:
            return "", []
        return str(event[0] or ""), list(event[1:])
    return str(event or ""), []


def _trigger_texts(values: Any) -> list[str]:
    if isinstance(values, str):
        return [values] if values else []
    if isinstance(values, (list, tuple)):
        return [str(v) for v in values if str(v or "").strip()]
    return []


def render_triggers(store: Any, triggers: list[Any] | None) -> str:
    """把 Task.pending_triggers 渲染成 planner 的「本轮实际变动」块。

    对应 Go ``agent/planner.go:renderTriggers``。只做文本渲染，不改变 store；
    hint/goal 是主 agent 人工介入最主要的两种触发，必须原样带进 prompt。
    """
    if not triggers:
        return ""
    lines: list[str] = ["\n\n【本次触发本轮的实际变动（先看这里，再决定是否补方向）】："]
    for event in triggers:
        kind, args = _trigger_parts(event)
        if kind == "hint":
            texts = _trigger_texts(args[0] if args else [])
            if not texts:
                continue
            if len(texts) == 1:
                lines.append(
                    f"\n- 人（主 agent）新增了一条战略提示：{texts[0]}"
                    " —— 已挂到探索图上，请据此调整/补充探索方向（若尚无对应意图）。"
                )
            else:
                lines.append(
                    f"\n- 人（主 agent）新增了 {len(texts)} 条战略提示："
                    + "；".join(texts)
                    + " —— 均已挂到探索图上，请逐一据此调整/补充探索方向。"
                )
        elif kind == "goal":
            texts = _trigger_texts(args[0] if args else [])
            if not texts:
                continue
            if len(texts) == 1:
                lines.append(
                    f"\n- 人（主 agent）新增了一个目标：{texts[0]}"
                    " —— 新的待达成目标，请据此补充探索方向（若尚无对应意图）。"
                )
            else:
                lines.append(
                    f"\n- 人（主 agent）新增了 {len(texts)} 个目标："
                    + "；".join(texts)
                    + " —— 均为新的待达成目标，请逐一为尚无对应意图的目标补充探索方向。"
                )
        elif kind == "goal_deleted":
            detail = str(args[0] if args else "")
            lines.append(f"\n- 人删除了该目标：{detail} —— 请据此重判剩余目标/方向（不必再为它派意图）。")
        elif kind == "goal_edited":
            old = str(args[0] if args else "")
            new = str(args[1] if len(args) > 1 else "")
            lines.append(
                f"\n- 人修改了目标，由「{old}」变为「{new}」"
                " —— 请据新目标调整探索方向（原方向若已不适用请停派）。"
            )
        elif kind == "finding":
            iid = args[0] if args else 0
            detail = str(args[1] if len(args) > 1 else "")
            lines.append(f"\n- 意图 #{iid} 的 worker 报告了一个 finding：{detail}")
        elif kind == "cancelled":
            iid = args[0] if args else 0
            summary = str(args[1] if len(args) > 1 else "")
            reason = str(args[2] if len(args) > 2 else "")
            lines.append(
                f"\n- 意图 #{iid} 由用户删除，意图内容是：{summary}、删除原因是：{reason}。"
                "该意图已删除（不再执行）；请据此重新规划。"
            )
        elif kind == "done":
            iid = args[0] if args else 0
            lines.append(f"\n- 意图 #{iid} 的 worker 已结束，结果已写入探索图。")
        else:
            detail = str(args[0] if args else "")
            if detail:
                lines.append(f"\n- 触发事件 {kind or 'unknown'}：{detail}")
    if len(lines) == 1:
        return ""
    lines.append("\n（完整细节可 node_detail / get_worker_output / list_findings 再查。）")
    return "".join(lines)


def build_planner_wakeup(
    store: Any, task: Any, triggers: list[Any] | None = None
) -> str:
    """拼本轮 user 输入:开场白 + 触发变动 + 态势快照 + 收尾判定。

    对应 Go ``planner.go:452-462``。Python 侧没有跨唤醒 todo,所以省掉
    ``renderPlannerTodos``；triggers 由引擎每轮开头从 Task.pending_triggers
    drain 后传入（hint/goal/done/finding...）。
    """
    situation = ""
    try:
        from ..agent.graph_overview import graph_overview_data
        from ..agent.planner_render import render_graph_overview

        data = graph_overview_data(store, task_id=_as_int(getattr(task, "id", 0)))
        situation = render_graph_overview(data)
    except Exception:  # noqa: BLE001 - 态势预取失败不阻断规划
        situation = ""
    if not situation:
        situation = ""
    try:
        active = bool(store.has_active_intent())
    except Exception:  # noqa: BLE001
        active = True
    if triggers:
        lead = "刚有具体变动（见下面的【本次触发本轮的实际变动】），据此规划下一步："
    else:
        lead = PLANNER_LEAD_NO_TRIGGER if active else PLANNER_LEAD_IDLE_NO_ACTIVE
    trigger_text = render_triggers(store, triggers)
    # Go:lead + situational + judgment + renderPlannerTodos(todos);待办跨唤醒保留。
    todos_text = ""
    try:
        from ..agent.planner_render import render_planner_todos

        todos_text = render_planner_todos(todo_store_for(getattr(task, "id", "")).list())
    except Exception:  # noqa: BLE001 - 渲染失败不能阻断规划
        todos_text = ""
    return lead + trigger_text + situation + PLANNER_JUDGMENT + todos_text


__all__ = [
    "DEFAULT_INTENT_PRIORITY",
    "KIND_FACT",
    "KIND_FINDING",
    "KIND_GOAL",
    "KIND_HINT",
    "KIND_INTENT",
    "MAX_GOALS_SCAN",
    "PLANNER_JUDGMENT",
    "PLANNER_LEAD_IDLE_NO_ACTIVE",
    "PLANNER_LEAD_NO_TRIGGER",
    "PLANNER_MAX_TURNS",
    "PlannerToolState",
    "TODO_ACK",
    "TODO_COMPLETED",
    "TODO_IN_PROGRESS",
    "TODO_PENDING",
    "TODO_STATUSES",
    "TodoItem",
    "TodoStore",
    "build_planner_wakeup",
    "drop_todo_store",
    "planner_tools",
    "render_triggers",
    "todo_store_for",
    "tool_names",
]