"""图概览:规划者每轮唤醒看到的"当前战况快照"(对应 ``agent/tools.go`` 的
``graphOverviewData`` 与 ``agent/tools_digest.go`` 的两个辅助)。

规划者每轮都是**全新上下文**,所以每轮开头直接喂态势,省掉一次工具调用。字段即设计:
``goals`` / ``hints`` / ``open_intents``(前 30 条,带 parents/yields)/
``frontier_open``(真实总数)/ ``done_intents_total`` / ``recent_done_intents`` /
``finding_list`` / ``recent_facts``(含否定结论)/ ``cold_digests``(冷区唯一出口)/
``related_tasks`` / ``coverage``。

三个自描述设计:``frontier_open`` 与 ``open_intents`` 并排(否则把"没显示"当成"没派过"
而重复派活);``done_intents_total`` 与 ``recent_done_intents`` 同理;被截断的冷摘要 id
放 ``cold_digests_more``,仍可用 ``expand_digest`` 展开。

渲染期每轮重算 ``hot_set()``:成员**被覆盖且仍然冷**才隐藏 —— 折叠后又变热的节点必须
重新出现。Go 的 nil map 零值陷阱:``loadColdGraph`` 失败时所有 covered 成员都被隐藏,
Python 用 ``hot.get(id, False)`` 复刻。"""

from __future__ import annotations

from typing import Any, Callable

from .compaction import load_cold_graph
from ._util import node_payload
from .overview import compact_intents, compact_node

#: graph_overview 里 open_intents 的条数上限。
OPEN_INTENTS_CAP = 30

#: 读全部意图时的上限(用于筛 running / recent done)。
ALL_INTENTS_LIMIT = 300

#: graph_overview 里 finding_list 的条数上限。
FINDING_LIST_CAP = 10

#: graph_overview 里 recent_facts 的条数上限。
RECENT_FACTS_CAP = 20

#: graph_overview 里 recent_done_intents 的条数上限。
RECENT_DONE_CAP = 12

#: graph_overview 里 cold_digests 的条数上限。
COLD_DIGESTS_CAP = 15

#: 读目标 / 提示 / 漏洞 / 事实时的上限。
GOALS_LIMIT = 100
HINTS_LIMIT = 50
FINDINGS_LIMIT = 1000
FACTS_LIMIT = 1000

#: 读边时的上限。
EDGES_LIMIT = 5000

#: 覆盖度说明文案。
COVERAGE_NOTE = (
    "coverage资产测试覆盖度（包括接口等各种相关资产），粗略估计、仅供参考："
    "包含当前任务与直接关联任务的 scope、事实锚点；关联 scope 只读。"
    "容器型资产/大量枚举会让它偏低，勿据此认为已测完；"
    "可用 add_task_scope 增补本任务范围、list_untested_assets 看未测资产"
    "【通常不调用list_untested_assets，按照任务推进即可】；"
)

#: 已结束的意图状态(用于筛 recent_done)。
FINISHED_INTENT_STATES: frozenset[str] = frozenset({"done", "blocked", "exhausted"})


def cold_digests_recent(store: Any, cap: int) -> tuple[list[dict[str, Any]], list[int]]:
    """把一个 store 的活跃摘要摊平成 graph_overview 用的冷区。对应 ``coldDigestsRecent``。

    按**最新成员 id** 降序(近似"最近变冷的节点"),最多 ``cap`` 条。
    溢出的摘要 id 单独返回,让它们仍可被 ``expand_digest`` 展开 ——
    冷区是折叠节点的**唯一出口**。

    返回 ``(shown, more_ids)``。
    """
    try:
        digests = store.active_digests()
    except Exception:  # noqa: BLE001
        return [], []
    if not digests:
        return [], []

    items: list[tuple[int, dict[str, Any], int]] = []   # (id, entry, freshness)
    for digest in digests:
        body = node_payload(digest).get("body")
        try:
            members = store.digest_members(int(getattr(digest, "id", 0) or 0))
        except Exception:  # noqa: BLE001
            members = []
        freshness = int(members[-1]) if members else 0
        items.append(
            (
                int(getattr(digest, "id", 0) or 0),
                {
                    "id": int(getattr(digest, "id", 0) or 0),
                    "body": body if isinstance(body, str) else "",
                    "member_count": len(members),
                },
                freshness,
            )
        )

    items.sort(key=lambda item: item[2], reverse=True)

    shown: list[dict[str, Any]] = []
    more_ids: list[int] = []
    for index, (digest_id, entry, _freshness) in enumerate(items):
        if index < cap:
            shown.append(entry)
        else:
            more_ids.append(digest_id)
    return shown, more_ids


def hidden_members_for(store: Any) -> Callable[[int], bool]:
    """返回一个判断"这个成员是否被隐藏"的谓词。对应 ``hiddenMembersFor``。

    **隐藏 = 被活跃摘要覆盖 且 仍然冷。**

    复活(变热)的被覆盖成员**不隐藏** —— 见模块文档的"渲染期复活检查"。

    store 没有摘要时返回一个**永不隐藏**的谓词。
    """
    try:
        covered = store.covered_members()
    except Exception:  # noqa: BLE001
        return lambda _node_id: False
    if not covered:
        return lambda _node_id: False

    hot: dict[int, bool] = {}
    try:
        graph, _by_id = load_cold_graph(
            store.nodes(1 << 30), store.edges(1 << 30)
        )
        hot = {node_id: True for node_id in graph.hot_set()}
    except Exception:  # noqa: BLE001
        hot = {}

    def _hidden(node_id: int) -> bool:
        # Go 的 nil map 语义:hot 为空时所有 covered 成员都算"仍然冷"
        return node_id in covered and not hot.get(node_id, False)

    return _hidden


def graph_overview_data(
    store: Any,
    asset_store: Any = None,
    task_id: int = 0,
    coverage_disabled: bool = False,
    related_overviews: Callable[[], list[dict[str, Any]]] | None = None,
) -> dict[str, Any]:
    """算出规划者每轮看到的战况快照。对应 ``graphOverviewData``。

    参数对应 Go 的 ``ToolSet`` 字段:

    - ``store`` → ``t.ts``(必须有)
    - ``asset_store`` → ``t.as``(可空,空则不出覆盖度块)
    - ``task_id`` → ``t.taskID``(``0`` 表示非任务上下文)
    - ``coverage_disabled`` → ``t.coverageDisabled``
    - ``related_overviews`` → ``t.relatedTaskOverviews()``(可空)
    """
    out: dict[str, Any] = {}

    # ---- 目标与提示(折进来,规划者不必每轮再调 list_goals)
    goals = _safe(lambda: store.list_by_kind("goal", GOALS_LIMIT), [])
    out["goals"] = [
        {
            "id": int(getattr(goal, "id", 0) or 0),
            "state": str(getattr(goal, "state", "") or ""),
            "text": node_payload(goal).get("text"),
        }
        for goal in goals
    ]

    hints = _safe(lambda: store.list_by_kind("hint", HINTS_LIMIT), [])
    hint_entries: list[dict[str, Any]] = []
    for hint in hints:
        payload = node_payload(hint)
        entry: dict[str, Any] = {
            "id": int(getattr(hint, "id", 0) or 0),
            "state": str(getattr(hint, "state", "") or ""),
            "text": payload.get("text"),
        }
        if payload.get("traffic_refs") is not None:
            entry["traffic_refs"] = payload.get("traffic_refs")
        hint_entries.append(entry)
    out["hints"] = hint_entries

    # ---- 关系层:父 / 产出 / 事实来源
    edges = _safe(lambda: store.edges(EDGES_LIMIT), [])
    parents_of: dict[int, list[int]] = {}
    yields_of: dict[int, list[int]] = {}
    fact_from: dict[int, int] = {}
    for edge in edges:
        rel = str(getattr(edge, "rel", "") or "")
        from_id = int(getattr(edge, "from_id", 0) or 0)
        to_id = int(getattr(edge, "to_id", 0) or 0)
        if rel in ("derived_from", "spawns"):
            parents_of.setdefault(to_id, []).append(from_id)
        elif rel == "yields":
            yields_of.setdefault(from_id, []).append(to_id)
            fact_from[to_id] = from_id

    # ---- 冷区:哪些成员被折进摘要了
    covered: dict[int, int] = _safe(lambda: store.covered_members(), {})

    hot_at_render: set[int] = set()
    try:
        graph, _by_id = load_cold_graph(
            store.nodes(1 << 30), store.edges(1 << 30)
        )
        hot_at_render = graph.hot_set()
    except Exception:  # noqa: BLE001
        hot_at_render = set()

    def hidden(node_id: int) -> bool:
        # 被覆盖 **且 仍然冷** 才隐藏(复活检查)
        return node_id in covered and node_id not in hot_at_render

    # ---- 待办意图(前 N 条)+ 真实总数
    frontier = _safe(lambda: store.frontier(OPEN_INTENTS_CAP), [])
    out["open_intents"] = compact_intents(frontier, parents_of, yields_of)

    all_intents = _safe(lambda: store.list_by_kind("intent", ALL_INTENTS_LIMIT), [])
    running: list[Any] = []
    recent_done: list[Any] = []
    for intent in all_intents:
        state = str(getattr(intent, "state", "") or "")
        if state == "running":
            running.append(intent)
        elif state in FINISHED_INTENT_STATES:
            if hidden(int(getattr(intent, "id", 0) or 0)):
                continue   # 在摘要里且仍冷 —— 通过 cold_digests 展示
            recent_done.append(intent)

    out["running_intents"] = compact_intents(running, parents_of, yields_of)

    finished_total = _safe(lambda: store.count_finished_intents(), None)
    if finished_total is not None:
        out["done_intents_total"] = int(finished_total)

    open_total = _safe(lambda: store.count_open_intents(), None)
    out["frontier_open"] = int(open_total) if open_total is not None else len(frontier)

    # ---- 漏洞与事实
    finding_nodes = _safe(lambda: store.list_by_kind("finding", FINDINGS_LIMIT), [])
    fact_nodes = _safe(lambda: store.list_by_kind("fact", FACTS_LIMIT), [])
    out["findings_total"] = len(finding_nodes)
    out["facts"] = len(fact_nodes)

    finding_list: list[dict[str, Any]] = []
    for node in finding_nodes:
        if len(finding_list) >= FINDING_LIST_CAP:
            break
        entry = {
            "id": int(getattr(node, "id", 0) or 0),
            "summary": node_payload(node).get("summary"),
        }
        node_id = int(getattr(node, "id", 0) or 0)
        source = fact_from.get(node_id, 0)
        if source > 0:
            entry["from_intent"] = source
        finding_list.append(entry)
    out["finding_list"] = finding_list

    recent_facts: list[dict[str, Any]] = []
    for node in fact_nodes:
        if len(recent_facts) >= RECENT_FACTS_CAP:
            break
        node_id = int(getattr(node, "id", 0) or 0)
        if hidden(node_id):
            continue   # 已折进摘要且仍冷
        entry = compact_node(node)
        source = fact_from.get(node_id, 0)
        if source > 0:
            entry["from_intent"] = source
        confidence = node_payload(node).get("confidence")
        if isinstance(confidence, str) and confidence:
            entry["confidence"] = confidence
        recent_facts.append(entry)
    out["recent_facts"] = recent_facts

    # ---- 已结束意图的最新一窗
    if len(recent_done) > RECENT_DONE_CAP:
        recent_done = recent_done[:RECENT_DONE_CAP]
    out["recent_done_intents"] = compact_intents(recent_done, parents_of, yields_of)

    # ---- 冷区摘要(唯一出口)
    shown, more_ids = cold_digests_recent(store, COLD_DIGESTS_CAP)
    if shown:
        out["cold_digests"] = shown
        if more_ids:
            out["cold_digests_more"] = more_ids

    # ---- 原始任务(根),不只分解后的目标
    try:
        description, goal = store.root()
        out["task"] = {"description": description, "goal": goal}
    except Exception:  # noqa: BLE001
        pass

    # ---- 关联任务的黑板视图(只读)
    if related_overviews is not None:
        try:
            out["related_tasks"] = related_overviews()
        except Exception:  # noqa: BLE001
            out["related_tasks"] = []

    # ---- 覆盖度(仅任务上下文)
    if asset_store is not None and store is not None and task_id > 0:
        block: dict[str, Any] = {}
        if not coverage_disabled:
            coverage = _safe(lambda: asset_store.task_coverage_with_sources(task_id), None)
            if coverage is not None:
                block["denominator"] = getattr(coverage, "denominator", 0)
                block["tested"] = getattr(coverage, "tested", 0)
                block["by_type"] = getattr(coverage, "by_type", None)
                block["note"] = COVERAGE_NOTE
                if getattr(coverage, "denominator", 0) == 0:
                    block["pct"] = None
                    block["status"] = "范围未锚定"
                else:
                    block["pct"] = getattr(coverage, "pct", None)
        hosts = _safe(lambda: asset_store.hosts_by_task_with_sources(task_id), None)
        if hosts is not None:
            block["host_count"] = len(hosts)
        if block:
            out["coverage"] = block

    return out


def _safe(call: Callable[[], Any], default: Any) -> Any:
    """调用一个可能失败的 store 方法,失败时返回默认值。

    Go 的代码里全是 ``x, _ := store.X()`` —— 概览是**尽力而为**的,
    任何一个子查询失败都不该让整份快照消失。
    """
    try:
        result = call()
    except Exception:  # noqa: BLE001
        return default
    return default if result is None else result


__all__ = [
    "ALL_INTENTS_LIMIT",
    "COLD_DIGESTS_CAP",
    "COVERAGE_NOTE",
    "EDGES_LIMIT",
    "FACTS_LIMIT",
    "FINDING_LIST_CAP",
    "FINDINGS_LIMIT",
    "FINISHED_INTENT_STATES",
    "GOALS_LIMIT",
    "HINTS_LIMIT",
    "OPEN_INTENTS_CAP",
    "RECENT_DONE_CAP",
    "RECENT_FACTS_CAP",
    "cold_digests_recent",
    "graph_overview_data",
    "hidden_members_for",
]