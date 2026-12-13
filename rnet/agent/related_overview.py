"""跨任务黑板书概览:文本预算 + 只读源任务视图(对应 ``agent/tools.go`` 的跨任务部分)。

任务可以**一层**继承另一个任务的探索成果(``task_sources``),源任务的源任务不参与。概览
把每个源任务的黑板(目标/提示/事实/漏洞/意图结果/冷摘要/范围/覆盖度)塞进当前任务提示词,
风险是源任务多了爆提示词,所以有文本预算。

``TextBudget.take`` 五个细节:①空值不扣预算;②预算耗尽返回空串并标 ``truncated``(整个
字段消失,半个字段没意义);③``limit == 1`` 时是纯省略号;④扣减的是**截断后**长度(含
省略号);⑤``truncated`` 只置 True。

预算公平分配:``48000 // 源数量``,单源上限 8000 —— 保证每个源都有份,第一个源不能吃光
全部。Go 的 ``recentDoneRaw[:0]`` 原地过滤在 Python 里写成列表推导,语义相同但更安全。"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Callable

from .graph_overview import cold_digests_recent, hidden_members_for
from ..db.tasks import MAX_TASK_SOURCE_COUNT
from .overview import (
    RELATED_OVERVIEW_MAX_DIGESTS_PER_SOURCE,
    RELATED_OVERVIEW_MAX_FACTS_PER_SOURCE,
    RELATED_OVERVIEW_MAX_FINDINGS_PER_TASK,
    RELATED_OVERVIEW_MAX_GOALS_PER_SOURCE,
    RELATED_OVERVIEW_MAX_HINTS_PER_SOURCE,
    RELATED_OVERVIEW_MAX_INTENTS_PER_TASK,
    RELATED_OVERVIEW_MAX_SCOPE_PER_SOURCE,
    RELATED_OVERVIEW_MAX_TEXT_PER_SOURCE,
    RELATED_OVERVIEW_TOTAL_TEXT_RUNES,
    compact_finding,
    compact_intents,
    compact_node,
    inherited_intent_summary_state,
    inherited_map,
)

#: 分页读意图时的批大小。
INTENT_PAGE_BATCH = 300

#: 目标文本的字段上限。
GOAL_TEXT_LIMIT = 400

#: 提示文本的字段上限。
HINT_TEXT_LIMIT = 400

#: 事实/漏洞摘要的字段上限。
SUMMARY_LIMIT = 400

#: 意图结果摘要的字段上限。
RESULT_SUMMARY_LIMIT = 800

#: 任务描述/目标的字段上限。
TASK_TEXT_LIMIT = 800

#: 范围行的 source 字段上限。
SCOPE_SOURCE_LIMIT = 300

#: 范围行的 value 字段上限。
SCOPE_VALUE_LIMIT = 400

#: 意图结果活动读取上限。
INTENT_ACTIVITY_LIMIT = 20

#: 已结束的意图状态。
TERMINAL_STATES: frozenset[str] = frozenset({"done", "blocked", "exhausted", "stopped"})


@dataclass(slots=True)
class TextBudget:
    """限制继承文本的预算,同时给每个源保留公平的一份。对应 ``overviewTextBudget``。

    完整证据仍可通过按需读取工具拿到 —— 这里的截断**不丢弃持久化的黑板数据**。
    """

    remaining: int = 0
    truncated: bool = False

    def take(self, value: Any, field_limit: int) -> str:
        """取一段文本,超预算时截断并标记。对应 ``take``。

        五个细节见模块文档。返回空串表示"这个字段不该出现"。
        """
        if value is None:
            return ""
        if isinstance(value, str):
            text = value.strip()
        else:
            text = str(value).strip()
        if not text:
            return ""   # 空值不消耗预算

        if self.remaining <= 0 or field_limit <= 0:
            self.truncated = True
            return ""

        limit = field_limit
        if limit > self.remaining:
            limit = self.remaining

        if len(text) > limit:
            self.truncated = True
            # **已知冗余**:``limit == 1`` 的特殊分支与通用分支等价 ——
            # ``text[:0] + "…"`` 就是 ``"…"``。Go 的原实现也有这个分支
            # (``runes[:limit-1]`` 在 ``limit==1`` 时是空切片),同样冗余。
            # 保留它是因为逐字对照更易核对;变异测试证实删掉它测试仍全绿。
            if limit == 1:
                text = "…"
            else:
                text = text[: limit - 1] + "…"

        # 扣减的是**截断后**的长度(已含省略号)
        self.remaining -= len(text)
        return text


def related_overview_budget_for_sources(
    source_count: int, max_sources: int = MAX_TASK_SOURCE_COUNT
) -> int:
    """算每个源任务的文本预算。对应 ``relatedOverviewBudgetForSources``。

    ``total // count``,再被单源上限钳制。``count <= 0`` 时返回 0。
    """
    if source_count <= 0:
        return 0
    count = source_count
    if count > max_sources:
        count = max_sources
    per_source = RELATED_OVERVIEW_TOTAL_TEXT_RUNES // count
    if per_source > RELATED_OVERVIEW_MAX_TEXT_PER_SOURCE:
        per_source = RELATED_OVERVIEW_MAX_TEXT_PER_SOURCE
    return per_source


def recent_terminal_intents(store: Any, limit: int, batch: int = INTENT_PAGE_BATCH) -> list[Any]:
    """分页查找最近的已结束意图。对应 ``recentTerminalIntents``。

    为什么要分页:一个长任务有几千条意图,而 ``list_by_kind(300)``
    可能**全是 open 状态**,拿不到任何已结束的。所以必须一直翻页
    直到凑够 ``limit`` 条或没有更多。

    返回按 store 的返回顺序(通常是 id 降序 = 最新在前)。
    """
    if limit <= 0:
        return []

    out: list[Any] = []
    cursor = 0
    while len(out) < limit:
        try:
            page, more = store.list_by_kind_page("intent", cursor, batch)
        except Exception:  # noqa: BLE001
            break
        if not page:
            break
        for intent in page:
            state = str(getattr(intent, "state", "") or "")
            if state in TERMINAL_STATES:
                out.append(intent)
            if len(out) >= limit:
                break
        if not more:
            break
        cursor = int(getattr(page[-1], "id", 0) or 0)
    return out


def related_task_overviews(
    current_store: Any,
    asset_store: Any = None,
    max_sources: int = MAX_TASK_SOURCE_COUNT,
) -> list[dict[str, Any]]:
    """汇总直接源任务的黑板视图。对应 ``relatedTaskOverviews``。

    **只读一层**:读每个源任务**自己**的 store 方法,绝不读它的源任务。

    每个源返回一条 dict,含:

    ``source_task_id`` / ``inherited`` / ``task`` / ``goals`` / ``hints`` /
    ``facts`` / ``findings`` / ``recent_findings`` / ``recent_facts`` /
    ``recent_intent_results`` / ``cold_digests`` / ``node_stats`` /
    ``asset_scope`` / ``asset_coverage`` / ``summary_truncated``
    """
    try:
        sources = current_store.direct_source_stores()
    except Exception:  # noqa: BLE001
        return []
    if not sources:
        return []

    if len(sources) > max_sources:
        sources = sources[:max_sources]

    per_source_budget = related_overview_budget_for_sources(len(sources), max_sources)
    out: list[dict[str, Any]] = []

    for source in sources:
        store = getattr(source, "store", None)
        task = getattr(source, "task", None)
        if store is None or task is None:
            continue
        task_id = int(getattr(task, "task_id", 0) or 0)

        hidden = hidden_members_for(store)
        budget = TextBudget(remaining=per_source_budget)

        item: dict[str, Any] = {
            "source_task_id": task_id,
            "inherited": True,
            "task": {
                "description": budget.take(getattr(task, "description", ""), TASK_TEXT_LIMIT),
                "goal": budget.take(getattr(task, "goal", ""), TASK_TEXT_LIMIT),
                "status": getattr(task, "status", ""),
            },
        }

        stats = _safe(lambda: store.stats(), None)

        # ---- 关系层
        edges = _safe(lambda: store.edges(5000), [])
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

        # ---- 目标
        goals = _safe(lambda: store.list_by_kind("goal", RELATED_OVERVIEW_MAX_GOALS_PER_SOURCE), [])
        item["goals"] = [
            inherited_map(
                {
                    "id": int(getattr(goal, "id", 0) or 0),
                    "state": str(getattr(goal, "state", "") or ""),
                    "text": budget.take(_payload_value(goal, "text"), GOAL_TEXT_LIMIT),
                },
                task_id,
            )
            for goal in goals
        ]

        # ---- 提示
        hints = _safe(lambda: store.list_by_kind("hint", RELATED_OVERVIEW_MAX_HINTS_PER_SOURCE), [])
        item["hints"] = [
            inherited_map(
                {
                    "id": int(getattr(hint, "id", 0) or 0),
                    "state": str(getattr(hint, "state", "") or ""),
                    "text": budget.take(_payload_value(hint, "text"), HINT_TEXT_LIMIT),
                },
                task_id,
            )
            for hint in hints
        ]

        # ---- 计数(优先用 stats 的真实总数)
        facts = _safe(lambda: store.list_by_kind("fact", RELATED_OVERVIEW_MAX_FACTS_PER_SOURCE), [])
        findings = _safe(lambda: store.list_by_kind("finding", RELATED_OVERVIEW_MAX_FINDINGS_PER_TASK), [])
        item["facts"] = len(facts)
        item["findings"] = len(findings)

        if stats is not None:
            item["facts"] = int(stats.get("fact", 0))
            item["findings"] = int(stats.get("finding", 0))
            if (
                int(stats.get("goal", 0)) > len(goals)
                or int(stats.get("hint", 0)) > len(hints)
                or int(stats.get("fact", 0)) > len(facts)
                or int(stats.get("finding", 0)) > len(findings)
            ):
                budget.truncated = True

        # ---- 意图状态索引(只用于判断 from_intent 是否已结束)
        intent_nodes = _safe(lambda: store.list_by_kind("intent", 300), [])
        terminal_intent = {
            int(getattr(intent, "id", 0) or 0): inherited_intent_summary_state(
                str(getattr(intent, "state", "") or "")
            )
            for intent in intent_nodes
        }

        # ---- 漏洞
        recent_findings: list[dict[str, Any]] = []
        for finding in findings:
            entry = inherited_map(compact_finding(finding), task_id)
            entry["summary"] = budget.take(entry.get("summary"), SUMMARY_LIMIT)
            recent_findings.append(entry)
        item["recent_findings"] = recent_findings

        # ---- 事实
        recent_facts: list[dict[str, Any]] = []
        for fact in facts:
            fact_id = int(getattr(fact, "id", 0) or 0)
            if hidden(fact_id):
                continue   # 已折进该源的冷摘要
            entry = inherited_map(compact_node(fact), task_id)
            entry["summary"] = budget.take(entry.get("summary"), SUMMARY_LIMIT)
            source_intent = fact_from.get(fact_id, 0)
            if source_intent > 0 and terminal_intent.get(source_intent, False):
                entry["from_intent"] = source_intent
            confidence = _payload_value(fact, "confidence")
            if isinstance(confidence, str) and confidence:
                entry["confidence"] = confidence
            recent_facts.append(entry)
        item["recent_facts"] = recent_facts

        # ---- 已结束意图的结果
        recent_done_raw = recent_terminal_intents(store, RELATED_OVERVIEW_MAX_INTENTS_PER_TASK)
        recent_done = [
            intent
            for intent in recent_done_raw
            if not hidden(int(getattr(intent, "id", 0) or 0))
        ]
        for intent in recent_done:
            _mark_inherited(intent, task_id)

        intent_results = compact_intents(recent_done, parents_of, yields_of)
        for index, intent in enumerate(recent_done):
            if index >= len(intent_results):
                break
            intent_results[index]["summary"] = budget.take(
                intent_results[index].get("summary"), SUMMARY_LIMIT
            )
            result_summary = _intent_result_summary(store, int(getattr(intent, "id", 0) or 0))
            if result_summary:
                intent_results[index]["result_summary"] = budget.take(
                    result_summary, RESULT_SUMMARY_LIMIT
                )
        item["recent_intent_results"] = intent_results

        # ---- 冷摘要(只读)
        shown, more_ids = cold_digests_recent(store, RELATED_OVERVIEW_MAX_DIGESTS_PER_SOURCE)
        if shown:
            for digest_entry in shown:
                digest_entry["inherited"] = True
                digest_entry["source_task_id"] = task_id
            item["cold_digests"] = shown
            if more_ids:
                item["cold_digests_more"] = more_ids

        if stats is not None:
            item["node_stats"] = stats

        # ---- 资产范围与覆盖度
        if asset_store is not None:
            _attach_asset_sections(item, asset_store, task_id, budget)

        if budget.truncated:
            item["summary_truncated"] = True

        out.append(item)

    return out


def _attach_asset_sections(
    item: dict[str, Any], asset_store: Any, task_id: int, budget: TextBudget
) -> None:
    """挂上 ``asset_scope`` / ``asset_coverage`` 两块(仅在有 asset store 时)。"""
    try:
        scope_rows = asset_store.list_task_scope(task_id)
    except Exception:  # noqa: BLE001
        scope_rows = []
    if scope_rows:
        scope = scope_rows
        if len(scope) > RELATED_OVERVIEW_MAX_SCOPE_PER_SOURCE:
            scope = scope[:RELATED_OVERVIEW_MAX_SCOPE_PER_SOURCE]
            budget.truncated = True

        entries: list[dict[str, Any]] = []
        for row in scope:
            entry: dict[str, Any] = {
                "kind": getattr(row, "kind", ""),
                "source": budget.take(getattr(row, "source", ""), SCOPE_SOURCE_LIMIT),
            }
            domain = getattr(row, "domain", "") or ""
            network = getattr(row, "net", "") or ""
            value = getattr(row, "value", "") or ""
            company_id = getattr(row, "company_id", None)
            if domain:
                entry["value"] = budget.take(domain, SCOPE_VALUE_LIMIT)
            elif network:
                entry["value"] = budget.take(network, SCOPE_VALUE_LIMIT)
            elif value:
                entry["value"] = budget.take(value, SCOPE_VALUE_LIMIT)
            elif company_id is not None:
                entry["company_id"] = company_id
            entries.append(entry)
        item["asset_scope"] = entries
        item["asset_scope_count"] = len(scope_rows)

    coverage = _safe(lambda: asset_store.task_coverage(task_id, 0), None)
    if coverage is not None:
        item["asset_coverage"] = {
            "denominator": getattr(coverage, "denominator", 0),
            "tested": getattr(coverage, "tested", 0),
            "pct": getattr(coverage, "pct", None),
            "by_type": getattr(coverage, "by_type", None),
        }


def _intent_result_summary(store: Any, intent_id: int) -> str:
    """取一个已结束意图的结果摘要。对应 ``ActivityPageForTerminalIntent`` 循环。

    优先 ``result`` 类型活动的 summary;没有则回落到**最后一个** ``text``。
    Go 的循环是顺序覆盖,所以 ``text`` 取的是最后一个。
    """
    try:
        activities = store.activity_page_for_terminal_intent(intent_id, 0, INTENT_ACTIVITY_LIMIT)
    except Exception:  # noqa: BLE001
        return ""
    if isinstance(activities, tuple):
        activities = activities[0] if activities else []

    result_summary = ""
    text_fallback = ""
    for activity in activities or []:
        kind = str(getattr(activity, "kind", "") or "")
        if kind == "result":
            result_summary = str(getattr(activity, "summary", "") or "")
        elif kind == "text":
            text_fallback = str(getattr(activity, "summary", "") or "")
    return result_summary or text_fallback


def _mark_inherited(node: Any, task_id: int) -> None:
    """给节点打上继承标记(Go 是原地改 ``intent.Inherited``)。"""
    try:
        node.inherited = True
        node.source_task_id = task_id
    except (AttributeError, TypeError):
        pass


def _payload_value(node: Any, key: str) -> Any:
    """从节点载荷里取一个值。"""
    payload = getattr(node, "payload", None)
    if isinstance(payload, dict):
        return payload.get(key)
    if isinstance(payload, (bytes, bytearray)) or isinstance(payload, str):
        import json

        try:
            raw = payload.decode("utf-8", "replace") if isinstance(payload, (bytes, bytearray)) else payload
            parsed = json.loads(raw)
        except (ValueError, UnicodeDecodeError):
            return None
        return parsed.get(key) if isinstance(parsed, dict) else None
    return None


def _safe(call: Callable[[], Any], default: Any) -> Any:
    """调用可能失败的 store 方法,失败时返回默认值。"""
    try:
        result = call()
    except Exception:  # noqa: BLE001
        return default
    return default if result is None else result


__all__ = [
    "GOAL_TEXT_LIMIT",
    "MAX_TASK_SOURCE_COUNT",
    "HINT_TEXT_LIMIT",
    "INTENT_ACTIVITY_LIMIT",
    "INTENT_PAGE_BATCH",
    "RESULT_SUMMARY_LIMIT",
    "SCOPE_SOURCE_LIMIT",
    "SCOPE_VALUE_LIMIT",
    "SUMMARY_LIMIT",
    "TASK_TEXT_LIMIT",
    "TERMINAL_STATES",
    "TextBudget",
    "recent_terminal_intents",
    "related_overview_budget_for_sources",
    "related_task_overviews",
]