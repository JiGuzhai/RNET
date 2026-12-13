""""含直接来源"的读侧辅助:把当前探索与其直接来源任务的图/活动/资产引用合并。

**只展开直接来源,不展开"来源的来源"**。每次调用都重新查关系——来源任务被删后
关系就消失了,继承上下文不能留着过期行。
"""

from __future__ import annotations

from dataclasses import dataclass

from .exploration import Activity, AssetRef, ExplorationStore, Node
from .task_context import TaskSource

#: 任务/意图终态(继承的意图只暴露终态)。
_TERMINAL_INTENT_STATES = ("done", "blocked", "exhausted", "stopped")


@dataclass(slots=True)
class DirectSourceStore:
    """把一个直接相关的任务绑定到它的探索 store。

    刻意是**读侧**辅助:调用方对图的所有变更、frontier 查询、意图领取仍用
    接收者自己的 store。
    """

    task: TaskSource | None = None
    store: ExplorationStore | None = None


def inherited_intent_terminal(state: str) -> bool:
    """意图是否终态。"""
    return state in _TERMINAL_INTENT_STATES


def mark_inherited_node(node: Node | None, task_id: int) -> Node | None:
    """给继承节点打上来源任务标记。"""
    if node is None:
        return None
    node.source_task_id = task_id
    node.inherited = True
    return node


def mark_inherited_activities(activities: list[Activity], task_id: int) -> list[Activity]:
    """给继承活动打上来源任务标记。"""
    for activity in activities:
        activity.source_task_id = task_id
        activity.inherited = True
    return activities


def _direct_source_stores(self: ExplorationStore) -> list[DirectSourceStore]:
    """解析本探索的**存活**直接任务关系。"""
    rows = self.db.fetch_all(
        """
SELECT source.id, source.exploration_id, source.description, source.goal, source.status
FROM tasks owner
JOIN task_relations relation ON relation.task_id=owner.id
JOIN tasks source ON source.id=relation.source_task_id AND source.deleted_at IS NULL
WHERE owner.exploration_id=%s AND owner.deleted_at IS NULL
ORDER BY relation.created_at, source.id""",
        (self.exp_id,),
    )
    out: list[DirectSourceStore] = []
    for row in rows:
        source = TaskSource(
            task_id=int(row[0]),
            exploration_id=int(row[1]),
            description=str(row[2] or ""),
            goal=str(row[3] or ""),
            status=str(row[4] or ""),
        )
        out.append(
            DirectSourceStore(task=source, store=self.db.exploration(source.exploration_id))
        )
    return out


def _task_id(self: ExplorationStore) -> int:
    """绑定到本探索的存活任务 id;没有则 0。"""
    row = self.db.fetch_one(
        "SELECT id FROM tasks WHERE exploration_id=%s AND deleted_at IS NULL", (self.exp_id,)
    )
    return 0 if row is None else int(row[0])


def _list_by_kind_with_sources(
    self: ExplorationStore, kind: str, limit: int
) -> list[Node]:
    """本探索的节点在前,各直接来源的节点按关系顺序在后。

    limit 仍按**每个探索**生效,保证一个大会话不能把另一个来源的继承上下文全挡掉。
    """
    out = self.list_by_kind(kind, limit)
    for source in _direct_source_stores(self):
        if source.store is None or source.task is None:
            continue
        for node in source.store.list_by_kind(kind, limit):
            if kind == "intent" and not inherited_intent_terminal(node.state):
                continue
            out.append(mark_inherited_node(node, source.task.task_id))
    return out


def _list_by_kind_page_with_sources(
    self: ExplorationStore, kind: str, before: int = 0, limit: int = 0, q: str = ""
) -> tuple[list[Node], bool, int]:
    """跨本探索与直接来源的分页(最新在前)。

    返回 (本页, 是否还有更多, 过滤后的总数)。节点 id 全局唯一,所以把各 store
    自己的页合并后按 id 倒序重排就是真正的全局页;每个 store 取 limit+1 保证合并
    后的前 limit 条完整。
    """
    size = limit if limit > 0 else 20
    own = self._list_by_kind_page_filtered(kind, before, size, q)
    merged = list(own)
    total = self.count_by_kind_filtered(kind, q)

    for source in _direct_source_stores(self):
        if source.store is None or source.task is None:
            continue
        page = source.store._list_by_kind_page_filtered(kind, before, size, q)
        for node in page:
            merged.append(mark_inherited_node(node, source.task.task_id))
        total += source.store.count_by_kind_filtered(kind, q)

    merged.sort(key=lambda node: node.id, reverse=True)
    has_more = len(merged) > size
    if has_more:
        merged = merged[:size]
    return merged, has_more, total


def _get_node_with_sources(self: ExplorationStore, node_id: int) -> Node | None:
    """只有当节点属于本探索或直接来源时才返回。

    继承节点会被打标,让工具调用方保持只读并展示出处。
    """
    node = self.get_node(node_id)
    if node is not None:
        return node
    for source in _direct_source_stores(self):
        if source.store is None or source.task is None:
            continue
        node = source.store.get_node(node_id)
        if node is not None:
            if node.kind == "intent" and not inherited_intent_terminal(node.state):
                continue
            return mark_inherited_node(node, source.task.task_id)
    return None


def _finding_intents_with_sources(self: ExplorationStore) -> dict[int, int]:
    """合并本探索与各直接来源的 finding 血缘。"""
    out = self.finding_intents()
    for source in _direct_source_stores(self):
        if source.store is None:
            continue
        out.update(source.store.finding_intents_terminal())
    return out


def _activity_trace_with_sources(
    self: ExplorationStore, node_id: int, limit: int = 0
) -> list[Activity]:
    """工作轨迹(意图属于本探索或直接来源)。"""
    activities = self.activity_trace(node_id, limit)
    if activities:
        return activities
    for source in _direct_source_stores(self):
        if source.store is None or source.task is None:
            continue
        node = source.store.get_node(node_id)
        if node is None or node.kind != "intent":
            continue
        activities = source.store.activity_trace_for_terminal_intent(node_id, limit)
        if activities:
            return mark_inherited_activities(activities, source.task.task_id)
    return []


def _activity_list_with_sources(
    self: ExplorationStore, node_id: int, since_id: int = 0, limit: int = 0
) -> tuple[list[Activity], int]:
    """``get_worker_output`` 用的来源感知版本。"""
    node = self.get_node(node_id)
    if node is not None:
        return self.activity_list(node_id, since_id, limit)
    for source in _direct_source_stores(self):
        if source.store is None or source.task is None:
            continue
        node = source.store.get_node(node_id)
        if node is None or node.kind != "intent":
            continue
        activities, cursor = source.store.activity_list_for_terminal_intent(
            node_id, since_id, limit
        )
        return mark_inherited_activities(activities, source.task.task_id), cursor
    return [], since_id


def _activity_detail_with_sources(self: ExplorationStore, activity_id: int) -> str:
    """活动详情。

    本地查找保留旧行为(含本地 thinking 行);继承详情只允许**终态 worker 意图**
    的行——来源的 planner/main 行没有 node id,绝不能进入继承上下文。
    """
    detail = self.activity_detail(activity_id)
    if detail:
        return detail
    activities = self.activity_by_ids_with_sources([activity_id])
    if not activities:
        return ""
    return activities[0].detail


def _activity_trace_search_with_sources(
    self: ExplorationStore, node_id: int, q: str, limit: int = 0
) -> list[Activity]:
    """``get_worker_trace`` 用的作用域搜索。"""
    activities = self.activity_trace_search(node_id, q, limit)
    if activities:
        return activities
    for source in _direct_source_stores(self):
        if source.store is None or source.task is None:
            continue
        node = source.store.get_node(node_id)
        if node is None or node.kind != "intent":
            continue
        activities = source.store.activity_trace_search_for_terminal_intent(node_id, q, limit)
        if activities:
            return mark_inherited_activities(activities, source.task.task_id)
    return []


def _activity_trace_search_all_with_sources(
    self: ExplorationStore, exclude_node_id: int, q: str, limit: int = 0
) -> list[Activity]:
    """搜本地 worker 轨迹 + 每个直接来源。"""
    size = limit if limit > 0 else 100
    out = self.activity_trace_search_excluding(exclude_node_id, q, size)
    for source in _direct_source_stores(self):
        if source.store is None or source.task is None:
            continue
        activities = source.store.activity_trace_search_terminal_intents(q, size)
        out.extend(mark_inherited_activities(activities, source.task.task_id))
    out.sort(key=lambda activity: activity.id)
    return out[:size] if len(out) > size else out


def _activity_by_ids_with_sources(
    self: ExplorationStore, ids: list[int]
) -> list[Activity]:
    """按 id 取步骤详情。

    对直接来源只返回挂在**终态意图**上的行,防止任意全局活动 id 暴露来源的
    planner/main transcript。
    """
    out = list(self.activity_by_ids(ids))
    for source in _direct_source_stores(self):
        if source.store is None or source.task is None:
            continue
        activities = source.store.activity_by_ids_for_terminal_intents(ids)
        out.extend(mark_inherited_activities(activities, source.task.task_id))
    out.sort(key=lambda activity: activity.id)
    return out


def _asset_refs_with_sources(self: ExplorationStore, asset_id: int) -> list[AssetRef]:
    """本探索与各直接来源的锚定节点。"""
    out = list(self.asset_refs(asset_id))
    for source in _direct_source_stores(self):
        if source.store is None or source.task is None:
            continue
        for ref in source.store.asset_refs(asset_id):
            if ref.kind == "intent" and not inherited_intent_terminal(ref.state):
                continue
            ref.source_task_id = source.task.task_id
            ref.inherited = True
            out.append(ref)
    out.sort(key=lambda ref: ref.id, reverse=True)
    return out


ExplorationStore.direct_source_stores = _direct_source_stores  # type: ignore[attr-defined]
ExplorationStore.task_id = _task_id  # type: ignore[attr-defined]
ExplorationStore.list_by_kind_with_sources = _list_by_kind_with_sources  # type: ignore[attr-defined]
ExplorationStore.list_by_kind_page_with_sources = _list_by_kind_page_with_sources  # type: ignore[attr-defined]
ExplorationStore.get_node_with_sources = _get_node_with_sources  # type: ignore[attr-defined]
ExplorationStore.finding_intents_with_sources = _finding_intents_with_sources  # type: ignore[attr-defined]
ExplorationStore.activity_trace_with_sources = _activity_trace_with_sources  # type: ignore[attr-defined]
ExplorationStore.activity_list_with_sources = _activity_list_with_sources  # type: ignore[attr-defined]
ExplorationStore.activity_detail_with_sources = _activity_detail_with_sources  # type: ignore[attr-defined]
ExplorationStore.activity_trace_search_with_sources = _activity_trace_search_with_sources  # type: ignore[attr-defined]
ExplorationStore.activity_trace_search_all_with_sources = _activity_trace_search_all_with_sources  # type: ignore[attr-defined]
ExplorationStore.activity_by_ids_with_sources = _activity_by_ids_with_sources  # type: ignore[attr-defined]
ExplorationStore.asset_refs_with_sources = _asset_refs_with_sources  # type: ignore[attr-defined]