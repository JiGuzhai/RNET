"""工具健康检查：验证每个工具真的能装配出来。

移植过程中最容易犯的错是「DB 里 seed 了工具、代码里没有 builder」——
模型看不到这个工具，于是整条能力静默缺失（``record_fact`` 就是这么漏掉的）。

这个模块提供两条检查：

    matrix()     DB 里的工具 × agent 绑定矩阵（谁该拿到什么）
    selftest()   逐个 group 真的构造一遍，报告异常与版本信息

两者都不改库、不跑 LLM。
"""

from __future__ import annotations

from typing import Any

from .agent_tool_resolver import (
    BUILTIN_TOOL_NAMES,
    GROUP_NAMES,
    GROUP_ORDER,
    _BUILDERS,
)


def implemented_names() -> set[str]:
    """代码里已经实现的工具名集合。"""
    names = set(BUILTIN_TOOL_NAMES)
    for group_names in GROUP_NAMES.values():
        names.update(group_names)
    return names


def matrix(db: Any) -> dict[str, Any]:
    """返回 ``{tools: [...], agents: [...], cells: {(tool, agent): bool}}``。"""
    if db is None:
        return {"error": "没有数据库"}
    try:
        rows = db.fetch_all("SELECT key, agents, enabled FROM tools ORDER BY key") or []
    except Exception as exc:  # noqa: BLE001
        return {"error": "读取工具表失败: " + str(exc)[:160]}

    implemented = implemented_names()
    tools = []
    agents: set[str] = set()
    for key, bound_agents, enabled in rows:
        bound = list(bound_agents or [])
        agents.update(str(a) for a in bound)
        tools.append(
            {
                "key": str(key),
                "enabled": bool(enabled),
                "implemented": str(key) in implemented,
                "agents": sorted(str(a) for a in bound),
            }
        )
    return {
        "tools": tools,
        "agents": sorted(agents),
        "missing": [t["key"] for t in tools if not t["implemented"]],
        "unbound": [t["key"] for t in tools if not t["agents"]],
    }


def render_matrix(db: Any) -> str:
    data = matrix(db)
    if "error" in data:
        return data["error"]
    tools = data["tools"]
    agents = data["agents"]
    if not tools:
        return "no tools"

    # 表头：工具名 + 每个 agent 一列。工具名完整展示，不截断；
    # 列宽按最长工具名动态计算，避免长名字（record_finding_retest_result）丢字。
    width = max(24, max(len(str(tool["key"])) for tool in tools))
    head = "%-*s %-4s %s" % (
        width,
        "tool",
        "impl",
        " ".join("%-3s" % a[:3] for a in agents),
    )
    lines = [head, "-" * len(head)]
    for tool in tools:
        marks = []
        for agent in agents:
            marks.append("%-3s" % ("+" if agent in tool["agents"] else "."))
        lines.append(
            "%-*s %-4s %s"
            % (
                width,
                tool["key"],
                "ok" if tool["implemented"] else "MISS",
                " ".join(marks),
            )
        )
    lines.append("")
    lines.append("agents: " + ", ".join(agents))
    if data["missing"]:
        lines.append("MISSING: " + ", ".join(data["missing"]))
    else:
        lines.append("missing: none")
    if data["unbound"]:
        lines.append("未绑定任何 agent: " + ", ".join(data["unbound"]))
    return "\n".join(lines)


def selftest(server: Any, task_id: int = 0) -> dict[str, Any]:
    """逐个 group 构造工具；返回每个 group 的结果。"""
    results = []
    for group in GROUP_ORDER:
        names = GROUP_NAMES.get(group)
        builder = _BUILDERS.get(group)
        if not names or builder is None:
            continue
        entry: dict[str, Any] = {"group": group, "expected": list(names)}
        try:
            tools = builder(server.db if hasattr(server, "db") else None, server, int(task_id or 0))
        except Exception as exc:  # noqa: BLE001
            entry["ok"] = False
            entry["error"] = "%s: %s" % (type(exc).__name__, str(exc)[:200])
            results.append(entry)
            continue
        produced = []
        bad_schema = []
        for tool in tools or []:
            name = str(getattr(tool, "name", "") or "")
            produced.append(name)
            schema = getattr(tool, "input_schema", None)
            if not isinstance(schema, dict) or schema.get("type") != "object":
                bad_schema.append(name)
        entry["ok"] = True
        entry["produced"] = produced
        entry["missing"] = [n for n in names if n not in produced]
        if bad_schema:
            entry["bad_schema"] = bad_schema
        results.append(entry)
    ok = all(item.get("ok") for item in results)
    missing_total: list[str] = []
    for item in results:
        missing_total.extend(item.get("missing") or [])
    return {"ok": ok, "groups": results, "missing": missing_total}


def render_selftest(report: dict[str, Any]) -> str:
    lines = ["tool selftest: " + ("OK" if report.get("ok") else "FAIL"), ""]
    for item in report.get("groups", []):
        group = item["group"]
        if not item.get("ok"):
            lines.append("  %-12s FAIL  %s" % (group, item.get("error", "")))
            continue
        produced = item.get("produced") or []
        missing = item.get("missing") or []
        mark = "ok" if not missing else "MISS"
        lines.append("  %-12s %-4s produced=%d expected=%d" % (group, mark, len(produced), len(item["expected"])))
        if missing:
            lines.append("       missing: " + ", ".join(missing))
        if item.get("bad_schema"):
            lines.append("       bad schema: " + ", ".join(item["bad_schema"]))
    if report.get("missing"):
        lines.append("")
        lines.append("总计缺失: " + ", ".join(sorted(set(report["missing"]))))
    return "\n".join(lines)


__all__ = [
    "implemented_names",
    "matrix",
    "render_matrix",
    "render_selftest",
    "selftest",
]