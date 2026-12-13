"""主 Agent 的领域查询工具(只读)。

对应 ARTEX ``agent/tools.go`` 的 ``graph_overview`` / ``list_findings`` /
``list_facts`` / ``get_worker_output`` 与 ``agent/tools_insert.go`` 的
``list_assets``。主 Agent 靠它们「观察」战况并决定怎么操舵;没有这些工具,
ARTEX 原文提示词会让模型去调不存在的工具。

全部是**查询**:

- 返回给模型的是 JSON 文本(与 Go 的 ``jsonResult`` 一样紧凑);
- 只读当前任务及直接来源任务(``*_with_sources``),不写库、不越权;
- 任何异常都转成 ``ToolResult.fail``,绝不让内核循环崩掉。
"""

from __future__ import annotations

import json
import logging
from typing import Any

from ..agent.graph_overview import graph_overview_data
from ..agent.overview import compact_finding, compact_node, inherited_map
from ..agent.related_overview import related_task_overviews
from ..kernel.tools.custom import CustomTool
from ..kernel.types import ToolResult

log = logging.getLogger(__name__)

#: 与 Go ``factsPageSize`` 一致。
FACTS_PAGE_SIZE = 20
#: 与 Go ``factSummaryMax`` 一致(按字符数截断)。
FACT_SUMMARY_MAX = 160
#: 与 Go ``list_findings`` 的 500 上限一致。
FINDINGS_LIMIT = 500


def _json_ok(payload: Any) -> ToolResult:
    """紧凑 JSON 结果(等价 Go 的 ``jsonResult``)。"""
    try:
        return ToolResult.ok(
            json.dumps(payload, ensure_ascii=False, separators=(",", ":"), default=str)
        )
    except Exception as exc:  # noqa: BLE001
        return ToolResult.fail(f"序列化查询结果失败: {exc}")


def _db_of(server: Any) -> Any:
    """取数据库句柄(``server.pg()`` 优先,其次 ``server.db``)。"""
    getter = getattr(server, "pg", None)
    db = None
    if callable(getter):
        try:
            db = getter()
        except Exception:  # noqa: BLE001
            db = None
    if db is None:
        db = getattr(server, "db", None)
    return db


def _resolve_task(server: Any, task_id: int) -> Any:
    """从任务注册表取运行时 Task;找不到返回 None。"""
    manager = getattr(server, "manager", None)
    if manager is None:
        return None
    try:
        task, ok = manager.task(str(int(task_id)))
    except Exception:  # noqa: BLE001
        return None
    return task if ok and task is not None else None


def _store_of(server: Any, task_id: int) -> Any:
    """解析任务专属的探索 store(注册表优先,库里兜底)。"""
    task = _resolve_task(server, task_id)
    if task is not None:
        store = getattr(task, "store", None)
        if store is not None:
            return store
    db = _db_of(server)
    if db is not None and task_id > 0:
        try:
            db_task = db.get_task(int(task_id))
        except Exception:  # noqa: BLE001
            db_task = None
        if db_task is not None:
            try:
                return db.exploration(int(getattr(db_task, "exploration_id", 0) or 0))
            except Exception:  # noqa: BLE001
                return None
    return None


def _asset_store_of(server: Any) -> Any:
    db = _db_of(server)
    if db is None:
        return None
    getter = getattr(db, "assets", None)
    if not callable(getter):
        return None
    try:
        return getter()
    except Exception:  # noqa: BLE001
        return None


def _int_param(payload: dict[str, Any], key: str, default: int = 0) -> int:
    raw = payload.get(key)
    if raw is None or isinstance(raw, bool):
        return default
    try:
        return int(raw)
    except (TypeError, ValueError):
        return default


def _compact_fact(node: Any) -> dict[str, Any]:
    """``compactNode`` + 摘要截断(对应 Go ``compactFact``)。"""
    entry = compact_node(node)
    summary = entry.get("summary")
    if isinstance(summary, str) and len(summary) > FACT_SUMMARY_MAX:
        entry["summary"] = summary[:FACT_SUMMARY_MAX] + "…"
        entry["summary_truncated"] = True
    return entry


def _tool_error(prefix: str, exc: BaseException) -> ToolResult:
    log.warning("[agent-query] %s: %s", prefix, exc)
    return ToolResult.fail(f"{prefix}: {exc}")


def main_agent_tools(server: Any, task_id: Any) -> list[CustomTool]:
    """构造主 agent 的 6 个领域查询工具(只读,闭包绑定任务;含 node_detail)。"""
    bound_task_id = int(task_id or 0)

    # ---------------------------------------------------------------- overview
    def _graph_overview(payload: dict[str, Any], workdir: str) -> ToolResult:
        store = _store_of(server, bound_task_id)
        if store is None:
            return ToolResult.fail("任务存储不可用，无法读取图谱概览")
        asset_store = _asset_store_of(server)
        coverage_disabled = False
        if asset_store is not None and bound_task_id > 0:
            try:
                coverage_disabled = not bool(asset_store.coverage_enabled(bound_task_id))
            except Exception:  # noqa: BLE001
                coverage_disabled = False
        try:
            data = graph_overview_data(
                store,
                asset_store,
                bound_task_id,
                coverage_disabled,
                lambda: related_task_overviews(store, asset_store),
            )
        except Exception as exc:  # noqa: BLE001
            return _tool_error("生成图谱概览失败", exc)
        return _json_ok(data)

    # ---------------------------------------------------------------- findings
    def _list_findings(payload: dict[str, Any], workdir: str) -> ToolResult:
        store = _store_of(server, bound_task_id)
        if store is None:
            return ToolResult.fail("任务存储不可用，无法列出漏洞")
        try:
            nodes = store.list_by_kind_with_sources("finding", FINDINGS_LIMIT)
        except Exception as exc:  # noqa: BLE001
            return _tool_error("读取漏洞失败", exc)
        db = _db_of(server)
        populate = getattr(db, "populate_finding_traffic_ids", None)
        if callable(populate):
            try:
                populate(nodes)
            except Exception as exc:  # noqa: BLE001
                return _tool_error("补全漏洞流量信息失败", exc)
        try:
            intent_of = store.finding_intents_with_sources()
        except Exception:  # noqa: BLE001
            intent_of = {}
        current_task_id = bound_task_id
        if current_task_id <= 0:
            getter = getattr(store, "task_id", None)
            if callable(getter):
                try:
                    current_task_id = int(getter() or 0)
                except Exception:  # noqa: BLE001
                    current_task_id = 0
        out: list[dict[str, Any]] = []
        for node in nodes:
            entry = compact_finding(node)
            node_id = int(getattr(node, "id", 0) or 0)
            finding_id = int(getattr(node, "finding_id", 0) or 0)
            if finding_id > 0:
                entry["finding_id"] = finding_id
                entry["finding_node_id"] = node_id
                entry["traffic_count"] = int(getattr(node, "traffic_count", 0) or 0)
            entry["task_id"] = (
                int(getattr(node, "source_task_id", 0) or 0)
                if bool(getattr(node, "inherited", False))
                else current_task_id
            )
            intent_id = intent_of.get(node_id)
            if intent_id:
                entry["intent_id"] = int(intent_id)
            out.append(entry)
        return _json_ok(out)

    # ------------------------------------------------------------------- facts
    def _list_facts(payload: dict[str, Any], workdir: str) -> ToolResult:
        store = _store_of(server, bound_task_id)
        if store is None:
            return ToolResult.fail("任务存储不可用，无法列出事实")
        limit = _int_param(payload, "limit", FACTS_PAGE_SIZE)
        if limit <= 0:
            limit = FACTS_PAGE_SIZE
        if limit > 100:
            limit = 100
        before = _int_param(payload, "before", 0)
        query = str(payload.get("q") or "").strip()
        try:
            nodes, has_more, total = store.list_by_kind_page_with_sources(
                "fact", before, limit, query
            )
        except Exception as exc:  # noqa: BLE001
            return _tool_error("读取事实失败", exc)
        facts = [_compact_fact(node) for node in nodes]
        result: dict[str, Any] = {
            "facts": facts,
            "total": int(total),
            "has_more": bool(has_more),
        }
        if has_more and nodes:
            result["next_before"] = int(getattr(nodes[-1], "id", 0) or 0)
        return _json_ok(result)

    # ----------------------------------------------------------------- assets
    def _list_assets(payload: dict[str, Any], workdir: str) -> ToolResult:
        asset_store = _asset_store_of(server)
        if asset_store is None:
            return ToolResult.fail("list_assets 未启用: AssetStore 未初始化")
        dsl = str(payload.get("dsl") or "").strip()
        asset_type = str(payload.get("type") or "").strip()
        single_id = _int_param(payload, "id", 0)
        ids: list[int] = []
        raw_ids = payload.get("ids")
        if isinstance(raw_ids, (list, tuple)):
            for item in raw_ids:
                parsed = _int_param({"id": item}, "id", 0)
                if parsed > 0:
                    ids.append(parsed)
        limit = _int_param(payload, "limit", 10)
        if limit <= 0:
            limit = 10
        offset = _int_param(payload, "offset", 0)
        try:
            if single_id > 0:
                assets = asset_store.get_by_ids_in_scope(bound_task_id, [single_id])
            elif ids:
                assets = asset_store.get_by_ids_in_scope(bound_task_id, ids)
            elif dsl:
                assets = asset_store.query_dsl_in_scope(
                    dsl, asset_type, bound_task_id, limit, offset
                )
            else:
                return ToolResult.fail(
                    "未传 id/ids 时 dsl 不能为空：不允许无条件查询全部资产，请提供查询条件"
                )
        except Exception as exc:  # noqa: BLE001
            return ToolResult.fail(f"DSL 错误: {exc}")
        items: list[Any] = []
        for asset in assets:
            to_dict = getattr(asset, "to_dict", None)
            items.append(to_dict() if callable(to_dict) else asset)
        return _json_ok({"count": len(items), "assets": items})

    # ---------------------------------------------------------- worker output
    def _get_worker_output(payload: dict[str, Any], workdir: str) -> ToolResult:
        store = _store_of(server, bound_task_id)
        if store is None:
            return ToolResult.fail("任务存储不可用，无法读取 worker 输出")
        intent_id = _int_param(payload, "intent_id", 0)
        if intent_id <= 0:
            return ToolResult.fail("intent_id 必填")
        try:
            node = store.get_node_with_sources(intent_id)
        except Exception as exc:  # noqa: BLE001
            return _tool_error("读取意图失败", exc)
        if node is None or str(getattr(node, "kind", "")) != "intent":
            return ToolResult.fail("intent_id 不属于本任务或其直接关联任务")
        try:
            activities, _cursor = store.activity_list_with_sources(intent_id, 0, 1000)
        except Exception as exc:  # noqa: BLE001
            return _tool_error("读取 worker 活动失败", exc)
        chosen: Any = None
        fallback: Any = None
        for activity in activities:
            kind = str(getattr(activity, "kind", "") or "")
            if kind == "result":
                chosen = activity
                fallback = activity
            elif kind == "text":
                fallback = activity
        pick = chosen if chosen is not None else fallback
        inherited = bool(getattr(node, "inherited", False))
        if pick is None:
            if inherited:
                return _json_ok(
                    inherited_map(
                        {"intent_id": intent_id, "final_text": "（该 work 尚无任何输出）"},
                        int(getattr(node, "source_task_id", 0) or 0),
                    )
                )
            return ToolResult.ok("（该 work 尚无任何输出）")
        detail = ""
        try:
            detail = store.activity_detail_with_sources(int(getattr(pick, "id", 0) or 0))
        except Exception:  # noqa: BLE001
            detail = ""
        if not detail:
            detail = str(getattr(pick, "summary", "") or "")
        result: dict[str, Any] = {
            "intent_id": intent_id,
            "final_text": detail,
            "summary": str(getattr(pick, "summary", "") or ""),
            "is_error": bool(getattr(pick, "is_error", False)),
        }
        if inherited:
            inherited_map(result, int(getattr(node, "source_task_id", 0) or 0))
        return _json_ok(result)

    # ---------------------------------------------------------------- node detail
    def _node_detail(payload: dict[str, Any], workdir: str) -> ToolResult:
        node_id = _int_param(payload, "id", 0)
        if node_id <= 0:
            return ToolResult.fail("id 必填")
        store = _store_of(server, bound_task_id)
        if store is None:
            return ToolResult.fail("任务存储不可用，无法读取节点详情")
        try:
            node = store.get_node_with_sources(node_id)
        except Exception as exc:  # noqa: BLE001
            return _tool_error("读取节点详情失败", exc)
        if node is None:
            return ToolResult.fail(
                f"未找到探索节点 {node_id}。若你想查的是资产，请用 list_assets / "
                "asset_neighbors（资产与探索节点是不同的 id 空间，资产 id 不能传给 node_detail）。"
            )
        # finding 节点补 finding_id / traffic_count(与 list_findings 同一口径)。
        db = _db_of(server)
        populate = getattr(db, "populate_finding_traffic_ids", None)
        if callable(populate):
            try:
                populate([node])
            except Exception as exc:  # noqa: BLE001
                return _tool_error("补全漏洞流量信息失败", exc)
        try:
            data = node.to_dict() if hasattr(node, "to_dict") else {}
        except Exception as exc:  # noqa: BLE001
            return _tool_error("序列化节点详情失败", exc)
        if not isinstance(data, dict) or not data:
            return ToolResult.fail("节点详情序列化失败")
        return _json_ok(data)

    return [
        CustomTool(
            name="graph_overview",

            description=(
                "(探索链路图)探索态势蒸馏摘要：资产计数、无接口的站点、frontier、"
                "发现、hints(人类/主 agent 的战略提示，生成意图时须纳入)。"
                "规划时先调它。"
            ),
            input_schema={"type": "object", "properties": {}},
            fn=_graph_overview,
        ),
        CustomTool(
            name="list_findings",
            description=(
                "列本任务及直接关联任务的【确认漏洞】(紧凑：id+task_id+intent_id+"
                "vulnclass+severity+摘要+状态)。关联任务条目带 source_task_id/"
                "inherited=true 且只读。这里只含漏洞；普通探索事实用 list_facts，"
                "详情用 node_detail(id)。"
            ),
            input_schema={"type": "object", "properties": {}},
            fn=_list_findings,
        ),
        CustomTool(
            name="list_facts",
            description=(
                "分页列本任务及直接关联任务的【探索事实/结论】，最新在前(紧凑："
                "id+摘要+状态，摘要过长会截断，全文用 node_detail(id))。参数均可选："
                "limit(默认 20，上限 100)、before(游标，传上一页返回的 next_before "
                "取更旧的一页；省略/0=最新一页)、q(按摘要关键词过滤)。返回 "
                "{facts, total, has_more, next_before}：total 是过滤后的总数，"
                "has_more=true 时用 next_before 继续翻页。关联任务条目带 "
                "source_task_id/inherited=true 且只读。漏洞看 list_findings。"
            ),
            input_schema={
                "type": "object",
                "properties": {
                    "limit": {"type": "integer", "description": "返回条数，默认 20，上限 100"},
                    "before": {
                        "type": "integer",
                        "description": "分页游标：只返回 id 小于该值的更旧事实；省略或 0 = 最新一页",
                    },
                    "q": {
                        "type": "string",
                        "description": "按事实摘要关键词过滤（不区分大小写）；省略 = 不过滤",
                    },
                },
            },
            fn=_list_facts,
        ),
        CustomTool(
            name="node_detail",
            description=(
                "按 id 取本任务或直接关联任务的【探索图节点】完整内容。继承节点带 "
                "source_task_id/inherited=true 且只读。仅限 list_facts/list_findings/"
                "graph_overview 返回的探索节点 id；资产请用 list_assets/asset_neighbors。"
            ),
            input_schema={
                "type": "object",
                "properties": {"id": {"type": "integer", "description": "探索图节点 id(非资产 id)"}},
                "required": ["id"],
            },
            fn=_node_detail,
        ),
        CustomTool(
            name="list_assets",

            description=(
                "查询资产库：DSL 表达式搜索，或按 id/ids 直取；支持分页。只返回"
                "【本任务及直接关联任务】测试范围内的资产。\n"
                "DSL：field=value 模糊(ILIKE) | field==value 精确 | field!=value 排除 | "
                "数字字段支持 > >= < <= | 裸词=全文模糊；AND/OR 组合(AND 优先级高)，"
                "可用括号分组。资产类型用独立 type 参数，不写进 DSL。\n"
                "未传 id/ids 时 dsl 必须非空（不允许无条件全量查询）。\n"
                "可用字段：domain(根/子/服务域名)、root_domain、ip、url、page_title、"
                "icp、service_name、app_name、method(如 GET/POST)、service_type"
                "(http|other)、record_type(如 A/CNAME)、technology(数组，=模糊 "
                "==精确)、port/status_code/company_id(整数)。\n"
                "示例：status_code>=400 AND technology=shiro ；"
                "(port==80 OR port==443) AND technology=nginx"
            ),
            input_schema={
                "type": "object",
                "properties": {
                    "dsl": {
                        "type": "string",
                        "description": "DSL 查询表达式（语法/字段见工具描述）。未传 id/ids 时必须非空。",
                    },
                    "type": {
                        "type": "string",
                        "description": "资产类型过滤：root_domain|ip|subdomain|app|service|endpoint"
                        "（独立字段，可与 dsl 叠加；单独 type 不足以查询，仍需 dsl）",
                    },
                    "id": {"type": "integer", "description": "直接按单个资产 id 取（可选，与 dsl/type 互斥）"},
                    "ids": {
                        "type": "array",
                        "items": {"type": "integer"},
                        "description": "直接按多个资产 id 取（可选，与 dsl/type 互斥）",
                    },
                    "limit": {"type": "integer", "description": "返回上限，默认 10（可选）"},
                    "offset": {"type": "integer", "description": "分页偏移，默认 0（可选）"},
                },
            },
            fn=_list_assets,
        ),
        CustomTool(
            name="get_worker_output",
            description=(
                "取本任务或直接关联任务某条意图(work)的最终输出结论。关联任务结果带 "
                "source_task_id/inherited=true 且只读。正常结束返回其总结；被终止"
                "(stopped)/异常的 work 返回其截至中止时的最后输出。"
            ),
            input_schema={
                "type": "object",
                "properties": {
                    "intent_id": {"type": "integer", "description": "意图 id（= work 句柄）"}
                },
                "required": ["intent_id"],
            },
            fn=_get_worker_output,
        ),
    ]


__all__ = ["FACT_SUMMARY_MAX", "FACTS_PAGE_SIZE", "FINDINGS_LIMIT", "main_agent_tools"]