"""按 DB 绑定装配 agent 的 CustomTool。

ARTEX 是**绑定驱动**的:``tools.agents`` 是 JSONB 字符串数组,内核装配时按
agent_key 过滤(``ToolResolve``),用户在 UI 里改绑定立刻生效。Python 之前把
"reporter 拿 8 个工具"写死,自定义 agent 即使绑了工具也看不到任何东西。

本模块把现有的工具工厂登记成 **KEY → 分组工厂** 注册表:

============  ==========================================================
分组           工具 key
============  ==========================================================
agent_query   graph_overview / list_findings / list_facts / node_detail /
              list_assets / get_worker_output
worker        report_finding
traffic       traffic_search / traffic_get / traffic_blob
reporter      get_finding_traffic / update_finding_report / get_task_* /
              list_task_findings / list_task_worker_traces /
              search_task_worker_traces
goal          set_goals / set_constraints / add_task_scope
planner       add_intent / prove_goal / goal_met / kill_work / steer_work /
              add_hint / TodoWrite
shell         shell_open / shell_send / shell_read / shell_close / shell_list
platform      create_skill / update_skill_file / create_custom_tool /
              update_custom_tool / create_mcp / update_mcp /
              delete_assets_by_host
============  ==========================================================

``Read`` / ``Write`` / ``Bash`` 等是内核内置工具,不是 ``CustomTool``:注册表
不装配它们,调用方需要自己保留在 ``request.tools`` 里。

未知 key 或工厂异常 → 记日志并跳过,绝不让整个 run 崩掉。
"""

from __future__ import annotations

import logging
from typing import Any, Callable, Iterable

from ..kernel.tools.custom import CustomTool

log = logging.getLogger(__name__)

#: 内核内置工具:不进 CustomTool 作用域。
BUILTIN_TOOL_NAMES: frozenset[str] = frozenset(
    {
        "Read",
        "Write",
        "LS",
        "Glob",
        "Grep",
        "Bash",
        "Skill",
        "TaskOutput",
        "TaskStop",
        "TaskList",
        "Monitor",
    }
)

#: reporter 的 8 个工具。旧实现写死这 8 个,resolver 对 reporter 保留该行为
#: (ARTEX 的 seedReporterAgent + seedFindingTrafficTools 绑的也正是这 8 个)。
REPORTER_TOOL_NAMES: tuple[str, ...] = (
    "get_finding_traffic",
    "update_finding_report",
    "get_task_node_detail",
    "list_task_findings",
    "get_task_graph",
    "get_task_worker_trace",
    "list_task_worker_traces",
    "search_task_worker_traces",
)

#: 每个分组包含的工具名(顺序 = 工具列表里的对外顺序)。
GROUP_NAMES: dict[str, tuple[str, ...]] = {
    "agent_query": (
        "graph_overview",
        "list_findings",
        "list_facts",
        "node_detail",
        "list_assets",
        "get_worker_output",
    ),
    "worker": ("report_finding",),
    "fact": ("record_fact",),
    "asset": ("insert_assets", "list_untested_assets"),
    "company": ("add_company_scope", "list_companies"),
    "trace": ("get_worker_trace", "list_worker_traces", "search_all_worker_traces"),
    "goal_query": ("list_goals",),
    "retest": ("get_finding_retest_context", "record_finding_retest_result"),
    "traffic": ("traffic_search", "traffic_get", "traffic_blob"),
    "goal": ("set_goals", "set_constraints", "add_task_scope"),
    "planner": (
        "add_intent",
        "prove_goal",
        "goal_met",
        "kill_work",
        "steer_work",
        "add_hint",
        "TodoWrite",
    ),
    "shell": (
        "shell_open",
        "shell_send",
        "shell_read",
        "shell_close",
        "shell_list",
    ),
    "platform": (
        "create_skill",
        "update_skill_file",
        "create_custom_tool",
        "update_custom_tool",
        "create_mcp",
        "update_mcp",
        "delete_assets_by_host",
    ),
}

#: 分组装配顺序(同一 agent 绑了多组时结果按此顺序排列)。
GROUP_ORDER: tuple[str, ...] = (
    "agent_query",
    "worker",
    "fact",
    "asset",
    "company",
    "trace",
    "goal_query",
    "retest",
    "reporter",
    "traffic",
    "goal",
    "planner",
    "shell",
    "platform",
)


# ---------------------------------------------------------------- 分组工厂
def _build_agent_query(db: Any, server: Any, task_id: Any) -> list[CustomTool]:
    from .agent_query_tools import main_agent_tools

    return main_agent_tools(server, task_id)


def _build_fact(db: Any, server: Any, task_id: Any) -> list[CustomTool]:
    from .fact_tools import record_fact_tool

    tool = record_fact_tool(server, int(task_id or 0))
    return [tool] if tool is not None else []


def _build_asset(db: Any, server: Any, task_id: Any) -> list[CustomTool]:
    from .asset_tools import asset_tools

    return asset_tools(server, int(task_id or 0))


def _build_company(db: Any, server: Any, task_id: Any) -> list[CustomTool]:
    from .company_tools import company_tools

    return company_tools(server)


def _build_trace(db: Any, server: Any, task_id: Any) -> list[CustomTool]:
    from .trace_tools import trace_tools

    tools = trace_tools(server, int(task_id or 0))
    if int(task_id or 0) == 0:
        # 无任务探针只暴露可安全读空图的 list_worker_traces；其它 trace 工具
        # 需要真实 work 上下文，不在这里伪造。
        return [tool for tool in tools if tool.name == "list_worker_traces"]
    return tools


def _build_goal_query(db: Any, server: Any, task_id: Any) -> list[CustomTool]:
    from .goal_query_tools import list_goals_tool

    tool = list_goals_tool(server, int(task_id or 0))
    return [tool] if tool is not None else []


def _build_retest(db: Any, server: Any, task_id: Any) -> list[CustomTool]:
    from .retest_tools import retest_tools

    conversation_id = 0
    for attr in ("conversation_id", "conv_id", "chat_conversation_id"):
        try:
            conversation_id = int(getattr(server, attr, 0) or 0)
        except Exception:  # noqa: BLE001
            conversation_id = 0
        if conversation_id:
            break
    return retest_tools(server, conversation_id)


def _build_worker(db: Any, server: Any, task_id: Any) -> list[CustomTool]:
    from .worker_tools import worker_tools

    return worker_tools(server, int(task_id or 0))


def _build_traffic(db: Any, server: Any, task_id: Any) -> list[CustomTool]:
    from .traffic_tools import traffic_tools

    return traffic_tools(server, task_id)


def _build_goal(db: Any, server: Any, task_id: Any) -> list[CustomTool]:
    from .goal_tools import goal_split_tools

    return list(goal_split_tools(server, int(task_id or 0)))


def _build_planner(db: Any, server: Any, task_id: Any) -> list[CustomTool]:
    from .planner_tools import planner_tools

    if db is None:
        raise RuntimeError("planner 工具需要 DB 才能解析任务")
    task_id_int = int(task_id or 0)
    task = db.get_task(task_id_int)
    if task is None:
        if task_id_int != 0:
            raise ValueError(f"task 不存在: {task_id}")
        # task_id=0 的装配探针：用空 task/store 构造，只暴露不依赖真实任务的
        # goal_met；真实运行一定带 task_id。
        from types import SimpleNamespace

        task = SimpleNamespace(id=0, goal="", description="", exploration_id=0)
        store = db.exploration(0)
    else:
        store = db.exploration(int(getattr(task, "exploration_id", 0) or 0))
    # Engine 触发 run 时 server 就是 Engine；Console/TUI 的宿主是 Runtime，
    # 真正的 Engine 挂在 runtime.engine 上。两种形态都取到 Engine 后再构造，
    # 这样 kill_work / steer_work 不会因为宿主类型而退化成“当前不可用”。
    engine = server if hasattr(server, "_drain_steer") else getattr(server, "engine", None)
    if engine is not None and not hasattr(engine, "_drain_steer"):
        engine = None
    tools, _state = planner_tools(engine, task, store)
    if task_id_int == 0:
        # 无任务探针不暴露 add_intent/prove_goal 等会写真实 exploration 的工具。
        return [tool for tool in tools if tool.name == "goal_met"]
    return tools


def _build_shell(db: Any, server: Any, task_id: Any) -> list[CustomTool]:
    from .shell_tools import shell_session_tools

    return shell_session_tools(server, int(task_id or 0))


def _build_platform(db: Any, server: Any, task_id: Any) -> list[CustomTool]:
    from .platform_tools import platform_tools

    return platform_tools(server, db)


_BUILDERS: dict[str, Callable[[Any, Any, Any], list[CustomTool]]] = {
    "agent_query": _build_agent_query,
    "worker": _build_worker,
    "fact": _build_fact,
    "asset": _build_asset,
    "company": _build_company,
    "trace": _build_trace,
    "goal_query": _build_goal_query,
    "retest": _build_retest,
    "traffic": _build_traffic,
    "goal": _build_goal,
    "planner": _build_planner,
    "shell": _build_shell,
    "platform": _build_platform,
}


# ---------------------------------------------------------------- DB 查询
def bound_tool_keys(db: Any, agent_key: str) -> set[str]:
    """返回绑定给该 agent 且启用的工具 key 集合。"""
    key = str(agent_key or "").strip()
    if not key or db is None:
        return set()
    try:
        query = getattr(db, "list_tools_for_agent", None)
        if callable(query):
            rows = query(key)
        else:
            # 测试替身/旧 DB:退回全量列表过滤(与 SQL 的 agents ? key 等价)。
            rows = getattr(db, "list_tools", lambda: [])() or []
            rows = [
                row
                for row in rows
                if key in (getattr(row, "agents", None) or [])
            ]
    except Exception as exc:  # noqa: BLE001
        log.warning("[resolver] 读取 agent %s 的工具绑定失败: %s", key, exc)
        return set()
    out: set[str] = set()
    for row in rows:
        name = str(getattr(row, "key", "") or "").strip()
        if not name:
            continue
        if not bool(getattr(row, "enabled", True)):
            continue
        out.add(name)
    return out


# ---------------------------------------------------------------- web 工具
def _with_web_tools(
    tools: list[CustomTool], server: Any, task_id: Any
) -> list[CustomTool]:
    """追加网络工具。

    ``WebFetch`` 恒定注入 —— ARTEX 给四类 agent 都设了 ``EnableWebFetch: true``，
    且它走记录代理，抓来的页面会进流量证据。``web_search`` 由
    ``web_search_enabled`` 门控（见 ``web_tools.web_tools``）。
    """
    try:
        from .web_tools import web_tools as build_web_tools

        extra = build_web_tools(server, task_id)
    except Exception as exc:  # noqa: BLE001 - 网络工具装配失败不该拖垮 agent
        log.warning("[resolver] web 工具装配失败: %s", exc)
        return tools
    have = {str(tool.name) for tool in tools}
    for tool in extra:
        if str(tool.name) not in have:
            tools.append(tool)
    return tools


# ---------------------------------------------------------------- 装配
def _resolve_reporter(server: Any, task_id: Any) -> list[CustomTool]:
    """reporter 保留旧行为:固定 8 个工具。

    旧 ``triggers_tokens._custom_tools_for`` 写死 reporter == 8 个,而现有库的
    ``tools.agents`` 里 reporter 绑定并不完整(缺 get_finding_traffic 等),严格
    按绑定过滤会退化。ARTEX 的 seedReporterAgent + seedFindingTrafficTools 最终
    绑的也是这 8 个,所以这里以代码默认值兜底;等 DB 绑定齐全后可以删掉特判。
    """
    try:
        from .reporter_tools import reporter_tools

        tools = reporter_tools(server, task_id)
    except Exception as exc:  # noqa: BLE001
        log.warning("[resolver] 装配 reporter 工具失败: %s", exc)
        return []
    by_name = {str(tool.name): tool for tool in tools}
    resolved = [by_name[name] for name in REPORTER_TOOL_NAMES if name in by_name]
    # agent_traffic_binding 开启时,reporter 额外拿到 bind_finding_traffic,
    # 可在写报告前给已登记的漏洞补绑流量证据(ARTEX finding_workflow.go 同语义)。
    try:
        from .finding_evidence import _db_of, bind_finding_traffic_tool

        db = _db_of(server)
        if db is not None and db.get_bool("agent_traffic_binding", False):
            tool = bind_finding_traffic_tool(server, task_id)
            if tool is not None:
                resolved.append(tool)
    except Exception as exc:  # noqa: BLE001 - 补绑工具装配失败不该影响 reporter
        log.warning("[resolver] bind_finding_traffic 装配失败: %s", exc)
    return _with_web_tools(resolved, server, task_id)


def resolve_bound_tools(
    db: Any, server: Any, agent_key: str, task_id: Any
) -> list[CustomTool]:
    """按 ``tools.agents`` 绑定装配某个 agent 的 ``CustomTool`` 列表。

    - ``db``:DB 句柄(有 ``list_tools_for_agent``;测试替身可只实现 ``list_tools``);
    - ``server``:工具闭包需要的宿主(Server / Engine / ``_TriggerServer``);
    - ``task_id``:当前任务 id(0 表示无任务上下文);
    - reporter 特殊:保留旧的固定 8 个工具,见 :func:`_resolve_reporter`。

    未知 key、内置 key、工厂异常都不会抛;内置 key 由调用方自己保留。
    """
    key = str(agent_key or "").strip()
    if not key:
        return []
    if key.lower() == "reporter":
        return _resolve_reporter(server, task_id)

    bound = bound_tool_keys(db, key)
    # ARTEX 的 platformToolKeys 默认绑定 auto;Python 的 mainagent 也是平台操作入口,
    # 两者即使 DB 里还没有 tools 行也必须拿到这 7 个工具(与 ARTEX 出厂绑定一致)。
    if key.lower() in ("mainagent", "auto"):
        bound |= set(GROUP_NAMES["platform"])
    if not bound:
        return []

    result: list[CustomTool] = []
    produced: set[str] = set()
    for group in GROUP_ORDER:
        names = GROUP_NAMES.get(group)
        if not names:
            continue
        wanted = bound.intersection(names)
        if not wanted:
            continue
        builder = _BUILDERS.get(group)
        if builder is None:
            continue
        try:
            tools = builder(db, server, task_id)
        except Exception as exc:  # noqa: BLE001
            log.warning("[resolver] 装配 %s 工具失败: %s", group, exc)
            continue
        index = {str(tool.name): tool for tool in tools}
        for name in names:
            if name in wanted and name in index and name not in produced:
                result.append(index[name])
                produced.add(name)

    for name in sorted(bound - produced - BUILTIN_TOOL_NAMES):
        log.warning("[resolver] 未知工具 key,已跳过: %s (agent=%s)", name, key)
    return _with_web_tools(result, server, task_id)


def resolve_tools_by_names(
    db: Any, server: Any, task_id: Any, names: Iterable[str]
) -> list[CustomTool]:
    """按**显式工具名**装配工具（不看 DB ``tools.agents`` 绑定）。

    角色白名单（如 retester 的只读图工具）需要补一批 DB 未绑定的工具时用。
    未知/无工厂的名字静默跳过；``WebFetch``/``web_search`` 走 web 工具工厂。
    """
    wanted = {str(name) for name in names or []}
    if not wanted:
        return []
    result: list[CustomTool] = []
    produced: set[str] = set()
    for group in GROUP_ORDER:
        group_names = GROUP_NAMES.get(group) or ()
        selected = wanted.intersection(group_names)
        if not selected:
            continue
        builder = _BUILDERS.get(group)
        if builder is None:
            continue
        try:
            tools = builder(db, server, task_id)
        except Exception as exc:  # noqa: BLE001
            log.warning("[resolver] 按名装配 %s 失败: %s", group, exc)
            continue
        index = {str(tool.name): tool for tool in tools}
        for name in group_names:
            if name in selected and name in index and name not in produced:
                result.append(index[name])
                produced.add(name)
    if wanted.intersection({"WebFetch", "web_search"}) - produced:
        result = _with_web_tools(result, server, task_id)
        result = [tool for tool in result if str(tool.name) in wanted]
    return result


__all__ = [
    "BUILTIN_TOOL_NAMES",
    "GROUP_NAMES",
    "GROUP_ORDER",
    "REPORTER_TOOL_NAMES",
    "bound_tool_keys",
    "resolve_bound_tools",
    "resolve_tools_by_names",
]